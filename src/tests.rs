use super::*;
use std::io::Cursor;
use std::thread;

fn rrq(name: &str, mode: &str, options: &[(&str, &str)]) -> Vec<u8> {
    let mut packet = vec![0, 1];
    for field in [name, mode]
        .into_iter()
        .chain(options.iter().flat_map(|(k, v)| [*k, *v]))
    {
        packet.extend_from_slice(field.as_bytes());
        packet.push(0);
    }
    packet
}

fn error_code(packet: &[u8]) -> u16 {
    parse_request(packet, 42).unwrap_err().0
}

#[test]
fn ordinary_request_uses_protocol_defaults() {
    let packet = rrq("firmware.bin", "octet", &[]);
    let request = parse_request(&packet, 42).unwrap();
    assert_eq!(request.filename, "firmware.bin");
    assert_eq!(request.block_size, 512);
    assert_eq!(request.timeout, Duration::from_secs(2));
    assert_eq!(request.oack, [0, 6]);
}

#[test]
fn mode_and_option_names_are_case_insensitive() {
    let packet = rrq(
        "File.bin",
        "OcTeT",
        &[("BLKSIZE", "1024"), ("TimeOut", "005"), ("TSIZE", "0")],
    );
    let request = parse_request(&packet, 12345).unwrap();
    assert_eq!(request.filename, "File.bin");
    assert_eq!(request.block_size, 1024);
    assert_eq!(request.timeout, Duration::from_secs(5));
    assert_eq!(
        request.oack,
        b"\0\x06blksize\x001024\0timeout\x00005\0tsize\x0012345\0"
    );
}

#[test]
fn block_size_accepts_both_boundaries() {
    for size in [8, 65464] {
        let value = size.to_string();
        let packet = rrq("f", "octet", &[("blksize", &value)]);
        assert_eq!(parse_request(&packet, 0).unwrap().block_size, size);
    }
}

#[test]
fn timeout_accepts_both_boundaries() {
    for seconds in [1, 255] {
        let value = seconds.to_string();
        let packet = rrq("f", "octet", &[("timeout", &value)]);
        assert_eq!(
            parse_request(&packet, 0).unwrap().timeout.as_secs(),
            seconds
        );
    }
}

#[test]
fn tsize_handles_empty_and_large_files() {
    for size in [0, u64::MAX] {
        let packet = rrq("f", "octet", &[("tsize", "0")]);
        let expected = format!("\0\x06tsize\0{size}\0");
        assert_eq!(
            parse_request(&packet, size).unwrap().oack,
            expected.as_bytes()
        );
    }
}

#[test]
fn unsupported_options_are_omitted() {
    let packet = rrq("f", "octet", &[("windowsize", "invalid"), ("tsize", "0")]);
    assert_eq!(
        parse_request(&packet, 42).unwrap().oack,
        b"\0\x06tsize\x0042\0"
    );
    let packet = rrq("f", "octet", &[("windowsize", "4")]);
    assert_eq!(parse_request(&packet, 42).unwrap().oack, [0, 6]);
}

#[test]
fn duplicate_options_are_rejected_including_unknown_ones() {
    for key in ["blksize", "timeout", "tsize", "unknown"] {
        let upper = key.to_ascii_uppercase();
        let value = match key {
            "blksize" => "512",
            "timeout" => "1",
            _ => "0",
        };
        assert_eq!(
            error_code(&rrq("f", "octet", &[(key, value), (&upper, value)])),
            8
        );
    }
}

#[test]
fn numeric_options_reject_overflow_signs_whitespace_and_non_digits() {
    for key in ["blksize", "timeout", "tsize"] {
        for value in [
            "18446744073709551616",
            "-1",
            "+1",
            " 1",
            "1 ",
            "1.0",
            "0x10",
            "abc",
        ] {
            assert_eq!(
                error_code(&rrq("f", "octet", &[(key, value)])),
                8,
                "{key}={value}"
            );
        }
    }
}

#[test]
fn out_of_range_options_are_rejected() {
    for (key, value) in [
        ("blksize", "0"),
        ("blksize", "7"),
        ("blksize", "65465"),
        ("timeout", "0"),
        ("timeout", "256"),
        ("tsize", "1"),
    ] {
        assert_eq!(error_code(&rrq("f", "octet", &[(key, value)])), 8);
    }
}

#[test]
fn requests_must_have_complete_nonempty_fields() {
    for packet in [
        b"".as_slice(),
        b"\0",
        b"\0\x01",
        b"\0\x01f\0",
        b"\0\x01f\0octet",
        b"\0\x01\0octet\0",
        b"\0\x01f\0\0",
        b"\0\x01f\0octet\0blksize\0",
        b"\0\x01f\0octet\0blksize\0\0",
        b"\0\x01f\0octet\0\0v\0",
    ] {
        assert_eq!(error_code(packet), 4, "{packet:?}");
    }
}

#[test]
fn request_length_is_limited_to_512_bytes() {
    let maximum = rrq(&"x".repeat(503), "octet", &[]);
    assert_eq!(maximum.len(), 512);
    assert!(parse_request(&maximum, 0).is_ok());
    assert_eq!(error_code(&rrq(&"x".repeat(504), "octet", &[])), 4);
}

#[test]
fn filenames_are_utf8_and_preserve_case() {
    let packet = rrq("\u{65e5}\u{672c}.BIN", "octet", &[]);
    assert_eq!(
        parse_request(&packet, 0).unwrap().filename,
        "\u{65e5}\u{672c}.BIN"
    );
    assert_eq!(error_code(b"\0\x01\xff\0octet\0"), 4);
}

#[test]
fn non_octet_modes_and_other_opcodes_are_rejected() {
    for mode in ["netascii", "mail", "binary"] {
        assert_eq!(error_code(&rrq("f", mode, &[])), 4);
    }
    for opcode in [0, 2, 3, 4, 5, 6, 255] {
        let mut packet = rrq("f", "octet", &[]);
        packet[1] = opcode;
        assert_eq!(error_code(&packet), if opcode == 2 { 2 } else { 4 });
    }
}

#[test]
fn arbitrary_datagrams_do_not_panic() {
    let mut seed = 0x12345678u32;
    for len in 0..=1024 {
        let mut packet = vec![0; len];
        for byte in &mut packet {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            *byte = seed as u8;
        }
        let _ = parse_request(&packet, u64::MAX);
        if len >= 3 {
            packet[..2].copy_from_slice(&[0, 1]);
            packet[len - 1] = 0;
            let _ = parse_request(&packet, u64::MAX);
        }
    }
}

fn socket_pair() -> (UdpSocket, UdpSocket) {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    (server, client)
}

#[test]
fn retry_limit_sends_exactly_six_packets() {
    let (server, client) = socket_pair();
    let peer = client.local_addr().unwrap();
    let worker = thread::spawn(move || {
        send_and_wait(&server, peer, &[0, 3, 0, 1], 1, Duration::from_millis(30))
    });
    let mut buffer = [0; 16];
    for _ in 0..6 {
        let (len, _) = client.recv_from(&mut buffer).unwrap();
        assert_eq!(&buffer[..len], &[0, 3, 0, 1]);
    }
    assert_eq!(
        worker.join().unwrap().unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    client
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    assert!(client.recv_from(&mut buffer).is_err());
}

#[test]
fn wrong_acks_cannot_extend_retry_deadlines() {
    let (server, client) = socket_pair();
    let peer = client.local_addr().unwrap();
    let server_addr = server.local_addr().unwrap();
    let started = Instant::now();
    let worker = thread::spawn(move || {
        send_and_wait(&server, peer, &[0, 3, 0, 1], 1, Duration::from_millis(30))
    });
    while !worker.is_finished() && started.elapsed() < Duration::from_secs(2) {
        client.send_to(&[0, 4, 0, 0], server_addr).unwrap();
        thread::sleep(Duration::from_millis(1));
    }
    assert!(
        worker.is_finished(),
        "Unrelated ACKs extended the retry budget"
    );
    assert_eq!(
        worker.join().unwrap().unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
}

struct ShortReader {
    data: Cursor<Vec<u8>>,
    interrupted: bool,
}

impl Read for ShortReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.interrupted = !self.interrupted;
        if self.interrupted {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let len = output.len().min(3);
        self.data.read(&mut output[..len])
    }
}

impl Seek for ShortReader {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.data.seek(position)
    }
}

#[test]
fn short_and_interrupted_reads_do_not_end_transfers_early() {
    let (server, client) = socket_pair();
    let peer = client.local_addr().unwrap();
    let worker = thread::spawn(move || {
        let mut buffer = [0; 1024];
        let mut received = Vec::new();
        for block in 1..=3u16 {
            let (len, source) = client.recv_from(&mut buffer).unwrap();
            assert_eq!(&buffer[..4], &[0, 3, 0, block as u8]);
            assert_eq!(len - 4, if block == 3 { 1 } else { 8 });
            received.extend_from_slice(&buffer[4..len]);
            client.send_to(&[0, 4, 0, block as u8], source).unwrap();
        }
        received
    });
    let content: Vec<u8> = (0..17).collect();
    let mut reader = ShortReader {
        data: Cursor::new(content.clone()),
        interrupted: false,
    };
    reader.data.set_position(10);
    let request = Request {
        filename: "f",
        block_size: 8,
        timeout: Duration::from_secs(1),
        oack: vec![0, 6],
    };
    assert_eq!(transfer(&server, peer, &mut reader, &request).unwrap(), 17);
    assert_eq!(worker.join().unwrap(), content);
}

struct BrokenReader;

impl Read for BrokenReader {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("Read failed"))
    }
}

impl Seek for BrokenReader {
    fn seek(&mut self, _: SeekFrom) -> io::Result<u64> {
        Ok(0)
    }
}

#[test]
fn read_errors_abort_the_transfer() {
    let (server, client) = socket_pair();
    let request = parse_request(b"\0\x01f\0octet\0", 0).unwrap();
    let result = transfer(
        &server,
        client.local_addr().unwrap(),
        &mut BrokenReader,
        &request,
    );
    assert_eq!(result.unwrap_err().to_string(), "Read failed");
}
