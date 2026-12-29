mod common;

use common::*;
use std::fs;
use std::net::UdpSocket;
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[test]
fn repeated_downloads_keep_the_server_running() {
    let data: Vec<u8> = (0..1283).map(|i| i as u8).collect();
    let mut server = Server::new(&data);
    for _ in 0..3 {
        assert_eq!(server.download(&[], 512), data);
    }
    assert!(server.process.try_wait().unwrap().is_none());
}

#[test]
fn only_the_selected_basename_is_served() {
    let server = Server::new(b"content");
    fs::write(server.directory().join("secret.bin"), b"private").unwrap();
    for name in [
        "secret.bin",
        "../firmware.bin",
        "./firmware.bin",
        "FIRMWARE.BIN",
        server.file.to_str().unwrap(),
    ] {
        server.error(&request(name, "octet", &[]), 1);
    }
    assert_eq!(server.download(&[], 512), b"content");
}

#[test]
fn uploads_cannot_modify_or_create_files() {
    let server = Server::new(b"original");
    for name in ["firmware.bin", "new.bin"] {
        let mut packet = request(name, "octet", &[]);
        packet[1] = 2;
        server.error(&packet, 2);
    }
    assert_eq!(fs::read(&server.file).unwrap(), b"original");
    assert!(!server.directory().join("new.bin").exists());
    assert_eq!(server.download(&[], 512), b"original");
}

#[test]
fn non_binary_modes_are_rejected_without_stopping_the_server() {
    let server = Server::new(b"content");
    for mode in ["netascii", "mail"] {
        server.error(&request("firmware.bin", mode, &[]), 4);
    }
    assert_eq!(server.download(&[], 512), b"content");
}

#[test]
fn malformed_datagrams_do_not_stop_the_server() {
    let server = Server::new(b"content");
    for packet in [
        b"".as_slice(),
        b"\0",
        b"\0\x01f\0octet",
        b"\0\x01\xff\0octet\0",
        b"\0\x01f\0octet\0extra\0",
    ] {
        server.error(packet, 4);
    }
    server.error(&vec![0; 60000], 4);
    server.error(&request("firmware.bin", "octet", &[("timeout", "0")]), 8);
    assert_eq!(server.download(&[], 512), b"content");
}

#[test]
fn stray_responses_on_the_listener_are_ignored() {
    let server = Server::new(b"content");
    let client = server.client();
    for opcode in [3, 4, 5, 6] {
        client
            .send_to(&[0, opcode, 0, 0, 0], server.address)
            .unwrap();
        assert_silent(&client);
    }
    assert_eq!(server.download(&[], 512), b"content");
}

#[test]
fn empty_files_and_exact_block_multiples_have_a_final_short_packet() {
    for size in [0, 1, 511, 512, 513, 1024] {
        let content = vec![0xa5; size];
        let server = Server::new(&content);
        assert_eq!(server.download(&[], 512), content);
    }
}

#[test]
fn negotiated_block_sizes_include_both_boundaries() {
    for size in [8, 1468, 65464] {
        let content = vec![0x5a; size];
        let server = Server::new(&content);
        assert_eq!(
            server.download(&[("blksize", &size.to_string())], size),
            content
        );
    }
}

#[test]
fn option_acknowledgment_is_retransmitted_until_ack_zero() {
    let server = Server::new(b"content");
    let client = server.client();
    let options = [
        ("BLKSIZE", "1468"),
        ("timeout", "1"),
        ("tsize", "0"),
        ("windowsize", "4"),
    ];
    let (packet, peer) = server.start_request(&client, &options);
    assert_eq!(packet, b"\0\x06blksize\x001468\0timeout\x001\0tsize\x007\0");
    assert_eq!(receive(&client), (packet, peer));
    client.send_to(&ack(0), peer).unwrap();
    assert_eq!(receive(&client), (b"\0\x03\0\x01content".to_vec(), peer));
    client.send_to(&ack(1), peer).unwrap();
    server.completed();
}

#[test]
fn unsupported_options_fall_back_to_standard_data_packets() {
    let content = vec![0x5a; 1024];
    let server = Server::new(&content);
    assert_eq!(server.download(&[("windowsize", "4")], 512), content);
}

#[test]
fn lost_final_ack_causes_identical_data_retransmission() {
    let server = Server::new(b"content");
    let client = server.client();
    let (packet, peer) = server.start_request(&client, &[]);
    assert_eq!(packet, b"\0\x03\0\x01content");
    assert_eq!(receive(&client), (packet, peer));
    client.send_to(&ack(1), peer).unwrap();
    server.completed();
    assert_eq!(server.download(&[], 512), b"content");
}

#[test]
fn duplicate_and_future_acks_neither_resend_nor_advance_data() {
    let server = Server::new(&vec![0x5a; 1025]);
    let client = server.client();
    let (_, peer) = server.start_request(&client, &[]);
    client.send_to(&ack(1), peer).unwrap();
    let (second, sender) = receive(&client);
    assert_eq!(sender, peer);
    assert_eq!(&second[..4], &[0, 3, 0, 2]);
    for block in [1, 3] {
        client.send_to(&ack(block), peer).unwrap();
        assert_silent(&client);
    }
    client.send_to(&ack(2), peer).unwrap();
    assert_eq!(receive(&client), (vec![0, 3, 0, 3, 0x5a], peer));
    client.send_to(&ack(3), peer).unwrap();
    server.completed();
}

#[test]
fn wrong_transfer_id_cannot_acknowledge_or_abort_a_transfer() {
    let server = Server::new(b"content");
    let client = server.client();
    let (_, peer) = server.start_request(&client, &[]);
    let stranger = server.client();
    stranger.send_to(&ack(1), peer).unwrap();
    let (error, sender) = receive(&stranger);
    assert_eq!(sender, peer);
    assert_eq!(&error[..4], &[0, 5, 0, 5]);
    stranger.send_to(b"\0\x05\0\0abort\0", peer).unwrap();
    assert_silent(&stranger);
    assert_silent(&client);
    client.send_to(&ack(1), peer).unwrap();
    server.completed();
}

#[test]
fn client_abort_releases_the_server_for_another_request() {
    let server = Server::new(b"content");
    let client = server.client();
    let (_, peer) = server.start_request(&client, &[]);
    client.send_to(b"\0\x05\0\0abort\0", peer).unwrap();
    assert!(server.next_log().contains("Client aborted transfer"));
    assert_eq!(server.download(&[], 512), b"content");
}

#[test]
fn malformed_acks_abort_only_the_current_transfer() {
    let server = Server::new(b"content");
    for packet in [
        b"".as_slice(),
        b"\0\x04\0",
        b"\0\x04\0\x01extra",
        b"\0\x03\0\x01",
    ] {
        let client = server.client();
        let (_, peer) = server.start_request(&client, &[]);
        client.send_to(packet, peer).unwrap();
        let (error, sender) = receive(&client);
        assert_eq!(sender, peer);
        assert_eq!(&error[..4], &[0, 5, 0, 4]);
        assert!(server.next_log().contains("Expected ACK"));
    }
    assert_eq!(server.download(&[], 512), b"content");
}

#[test]
fn retry_exhaustion_returns_to_the_listener() {
    let server = Server::new(b"content");
    let client = server.client();
    let (packet, peer) = server.start_request(&client, &[("timeout", "1")]);
    for _ in 0..5 {
        assert_eq!(receive(&client), (packet.clone(), peer));
    }
    assert!(server.next_log().contains("ACK retry limit reached"));
    assert_silent(&client);
    assert_eq!(server.download(&[], 512), b"content");
}

#[test]
fn a_second_client_waits_for_the_first_transfer() {
    let server = Server::new(b"content");
    let first = server.client();
    let (packet, peer) = server.start_request(&first, &[]);
    let second = server.client();
    second
        .send_to(&request("firmware.bin", "octet", &[]), server.address)
        .unwrap();
    assert_silent(&second);
    first.send_to(&ack(1), peer).unwrap();
    server.completed();
    let (next, next_peer) = receive(&second);
    assert_eq!(next, packet);
    second.send_to(&ack(1), next_peer).unwrap();
    server.completed();
}

#[test]
fn block_number_wraps_from_65535_to_zero() {
    let content: Vec<u8> = (0..8 * 65536 + 3).map(|i| (i % 251) as u8).collect();
    let server = Server::new(&content);
    assert_eq!(server.download(&[("blksize", "8")], 8), content);
}

#[test]
fn ipv6_transfers_use_the_requested_address() {
    let server = Server::start("[::1]:0", "firmware.bin", b"ipv6");
    assert_eq!(server.download(&[], 512), b"ipv6");
}

#[test]
fn filenames_with_spaces_unicode_and_leading_dashes_work() {
    for name in [
        "firmware image.bin",
        "\u{65e5}\u{672c}.bin",
        "-firmware.bin",
    ] {
        let server = Server::start("127.0.0.1:0", name, b"content");
        assert_eq!(server.download(&[], 512), b"content");
    }
}

#[cfg(unix)]
#[test]
fn replacing_the_path_does_not_change_the_open_file() {
    let server = Server::new(b"original");
    fs::rename(&server.file, server.directory().join("old.bin")).unwrap();
    fs::write(&server.file, b"replacement").unwrap();
    assert_eq!(server.download(&[], 512), b"original");
}

#[cfg(unix)]
#[test]
fn ctrl_c_stops_the_server_during_a_transfer() {
    use std::os::unix::process::ExitStatusExt;
    let mut server = Server::new(b"content");
    let client = server.client();
    server.start_request(&client, &[]);
    let status = Command::new("kill")
        .args(["-INT", &server.process.id().to_string()])
        .status()
        .unwrap();
    assert!(status.success());
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(status) = server.process.try_wait().unwrap() {
            assert_eq!(status.signal(), Some(2));
            break;
        }
        assert!(Instant::now() < deadline, "Ctrl+C did not stop the server");
        thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn curl_can_download_with_and_without_option_negotiation() {
    let content: Vec<u8> = (0..8193).map(|i| i as u8).collect();
    let server = Server::new(&content);
    let url = format!("tftp://{}/firmware.bin", server.address);
    for options in [
        ["--tftp-no-options"].as_slice(),
        ["--tftp-blksize", "1468"].as_slice(),
    ] {
        let result = Command::new("curl")
            .args([
                "--noproxy",
                "*",
                "--silent",
                "--show-error",
                "--max-time",
                "10",
            ])
            .args(options)
            .arg(&url)
            .output()
            .expect("curl with TFTP support is required for interoperability tests");
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(result.stdout, content);
        server.completed();
    }
}

fn cli(args: &[&str]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tftp-server"))
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if child.try_wait().unwrap().is_some() {
            return child.wait_with_output().unwrap();
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("CLI did not exit: {args:?}");
        }
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn help_exits_successfully_without_opening_a_file() {
    for flag in ["--help", "-h"] {
        let output = cli(&[flag]);
        assert!(output.status.success());
        assert!(String::from_utf8_lossy(&output.stdout).contains("Usage: tftp-server"));
        assert!(output.stderr.is_empty());
    }
}

#[test]
fn invalid_cli_arguments_have_a_failure_exit_status() {
    for args in [
        vec![],
        vec!["--bind"],
        vec!["--bind", "invalid", "f"],
        vec!["--bind", "127.0.0.1:65536", "f"],
        vec!["--unknown"],
        vec!["a", "b"],
        vec!["--once", "f"],
    ] {
        let output = cli(&args);
        assert!(!output.status.success(), "{args:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("tftp-server:"));
    }
}

#[test]
fn missing_files_and_directories_are_rejected() {
    let directory = TempDir::new();
    for path in [&directory.0, &directory.0.join("missing.bin")] {
        let output = cli(&[path.to_str().unwrap()]);
        assert!(!output.status.success());
    }
}

#[test]
fn occupied_ports_report_an_error() {
    let listener = UdpSocket::bind("127.0.0.1:0").unwrap();
    let directory = TempDir::new();
    let path = directory.0.join("firmware.bin");
    fs::write(&path, b"content").unwrap();
    let output = cli(&[
        "--bind",
        &listener.local_addr().unwrap().to_string(),
        path.to_str().unwrap(),
    ]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("tftp-server:"));
}
