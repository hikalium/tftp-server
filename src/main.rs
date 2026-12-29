//! A temporary, single-file, read-only TFTP server. No external crates.
use std::env;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::time::{Duration, Instant};

const HELP: &str = "Usage: tftp-server [--bind IP:PORT] FILE

Serve only FILE, requested by its basename, until Ctrl+C.
Default bind: 127.0.0.1:6969. Clients must use the same port.
Use --bind IP:69 for clients that require the standard TFTP port.
Read-only, octet (binary) mode; one transfer at a time.
Supports blksize, timeout and tsize. No external dependencies.";
const RETRIES: usize = 5;

#[derive(Debug)]
struct ProtocolError(u16, &'static str);
type ProtocolResult<T> = Result<T, ProtocolError>;

#[derive(Debug)]
struct Request<'a> {
    filename: &'a str,
    block_size: usize,
    timeout: Duration,
    oack: Vec<u8>,
}

fn number(value: &str) -> ProtocolResult<u64> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProtocolError(8, "Invalid option value"));
    }
    value
        .parse()
        .map_err(|_| ProtocolError(8, "Invalid option value"))
}

fn parse_request(packet: &[u8], file_size: u64) -> ProtocolResult<Request<'_>> {
    if packet.len() < 4 || packet.len() > 512 || packet.last() != Some(&0) {
        return Err(ProtocolError(4, "Malformed request"));
    }
    match &packet[..2] {
        [0, 1] => (),
        [0, 2] => return Err(ProtocolError(2, "Read-only server")),
        _ => return Err(ProtocolError(4, "Expected a read request")),
    }
    let fields: Vec<&str> = packet[2..packet.len() - 1]
        .split(|b| *b == 0)
        .map(|part| std::str::from_utf8(part).map_err(|_| ProtocolError(4, "Invalid UTF-8")))
        .collect::<ProtocolResult<_>>()?;
    if fields.len() < 2 || !fields.len().is_multiple_of(2) || fields.iter().any(|s| s.is_empty()) {
        return Err(ProtocolError(4, "Malformed request"));
    }
    if !fields[1].eq_ignore_ascii_case("octet") {
        return Err(ProtocolError(4, "Only octet mode is supported"));
    }
    let mut request = Request {
        filename: fields[0],
        block_size: 512,
        timeout: Duration::from_secs(2),
        oack: vec![0, 6],
    };
    let mut seen = Vec::new();
    for pair in fields[2..].as_chunks::<2>().0 {
        let key = pair[0].to_ascii_lowercase();
        if seen.contains(&key) {
            return Err(ProtocolError(8, "Duplicate option"));
        }
        seen.push(key.clone());
        let value = match key.as_str() {
            "blksize" => {
                let size = number(pair[1])?;
                if !(8..=65464).contains(&size) {
                    return Err(ProtocolError(8, "Invalid blksize"));
                }
                request.block_size = size as usize;
                size.to_string()
            }
            "timeout" => {
                let seconds = number(pair[1])?;
                if !(1..=255).contains(&seconds) {
                    return Err(ProtocolError(8, "Invalid timeout"));
                }
                request.timeout = Duration::from_secs(seconds);
                pair[1].to_string()
            }
            "tsize" => {
                if number(pair[1])? != 0 {
                    return Err(ProtocolError(8, "Read request tsize must be zero"));
                }
                file_size.to_string()
            }
            _ => continue,
        };
        request.oack.extend_from_slice(key.as_bytes());
        request.oack.push(0);
        request.oack.extend_from_slice(value.as_bytes());
        request.oack.push(0);
    }
    Ok(request)
}

fn send_error(socket: &UdpSocket, peer: SocketAddr, code: u16, message: &str) -> io::Result<()> {
    let mut packet = vec![0, 5];
    packet.extend_from_slice(&code.to_be_bytes());
    packet.extend_from_slice(message.as_bytes());
    packet.push(0);
    socket.send_to(&packet, peer).map(|_| ())
}

fn send_and_wait(
    socket: &UdpSocket,
    peer: SocketAddr,
    packet: &[u8],
    block: u16,
    timeout: Duration,
) -> io::Result<()> {
    let mut reply = [0u8; 65536];
    for _ in 0..=RETRIES {
        socket.send_to(packet, peer)?;
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            // Unrelated or duplicate packets must not extend the deadline.
            socket.set_read_timeout(Some(remaining))?;
            let (len, sender) = match socket.recv_from(&mut reply) {
                Ok(received) => received,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    break
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            if sender != peer {
                // Do not answer an ERROR with another ERROR.
                if len < 2 || reply[..2] != [0, 5] {
                    let _ = send_error(socket, sender, 5, "Unknown transfer ID");
                }
                continue;
            }
            if len == 4 && reply[..2] == [0, 4] {
                if u16::from_be_bytes([reply[2], reply[3]]) == block {
                    return Ok(());
                }
                // Never retransmit immediately on duplicate ACK (Sorcerer's Apprentice).
                continue;
            }
            if len >= 5 && reply[..2] == [0, 5] && reply[len - 1] == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "Client aborted transfer",
                ));
            }
            let _ = send_error(socket, peer, 4, "Expected ACK");
            return Err(io::Error::new(io::ErrorKind::InvalidData, "Expected ACK"));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "ACK retry limit reached",
    ))
}

fn transfer(
    socket: &UdpSocket,
    peer: SocketAddr,
    file: &mut (impl Read + Seek),
    request: &Request<'_>,
) -> io::Result<u64> {
    file.seek(SeekFrom::Start(0))?;
    if request.oack.len() > 2 {
        send_and_wait(socket, peer, &request.oack, 0, request.timeout)?;
    }
    let mut packet = vec![0u8; request.block_size + 4];
    packet[1] = 3;
    let mut block = 1u16;
    let mut total = 0;
    loop {
        packet[2..4].copy_from_slice(&block.to_be_bytes());
        let mut filled = 0;
        while filled < request.block_size {
            match file.read(&mut packet[4 + filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        send_and_wait(socket, peer, &packet[..4 + filled], block, request.timeout)?;
        total += filled as u64;
        // Includes an empty final DATA packet for exact multiples and empty files.
        if filled < request.block_size {
            return Ok(total);
        }
        block = block.wrapping_add(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut bind: SocketAddr = "127.0.0.1:6969".parse()?;
    let mut path = None;
    let mut args = env::args_os().skip(1);
    let mut positional = false;
    while let Some(arg) = args.next() {
        if !positional && (arg == "--help" || arg == "-h") {
            println!("{HELP}");
            return Ok(());
        } else if !positional && arg == "--bind" {
            bind = args
                .next()
                .ok_or("Missing --bind IP:PORT")?
                .to_str()
                .ok_or("Invalid bind address")?
                .parse()?;
        } else if !positional && arg == "--" {
            positional = true;
        } else if !positional && arg.to_string_lossy().starts_with('-') {
            return Err(format!("Unknown option: {}\n{HELP}", arg.to_string_lossy()).into());
        } else if path.replace(PathBuf::from(arg)).is_some() {
            return Err(format!("Specify exactly one file\n{HELP}").into());
        }
    }
    let path = path.ok_or(HELP)?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or("Filename must be UTF-8")?;
    if name.len() > 503 {
        return Err("Filename is too long for a TFTP octet request".into());
    }
    if !path.metadata()?.is_file() {
        return Err("FILE must be a regular file".into());
    }
    // Open once: later requests cannot select another filesystem path.
    let mut file = File::open(&path)?;
    if !file.metadata()?.is_file() {
        return Err("FILE must be a regular file".into());
    }
    let listener = UdpSocket::bind(bind)?;
    let local = listener.local_addr()?;
    eprintln!(
        "Serving {:?} as {:?} on {} (Ctrl+C to stop)",
        path, name, local
    );
    let mut packet = [0u8; 65536];
    loop {
        let (len, peer) = match listener.recv_from(&mut packet) {
            Ok(received) => received,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        // Silently discard stray replies to avoid ERROR-response loops.
        if len >= 2 && matches!(&packet[..2], [0, 3] | [0, 4] | [0, 5] | [0, 6]) {
            continue;
        }
        let request = match parse_request(&packet[..len], file.metadata()?.len()) {
            Ok(request) if request.filename == name => request,
            Ok(_) => {
                let _ = send_error(&listener, peer, 1, "File not found");
                continue;
            }
            Err(ProtocolError(code, message)) => {
                let _ = send_error(&listener, peer, code, message);
                continue;
            }
        };
        // Each transfer uses a new ephemeral UDP port, as required by TFTP.
        let socket = match UdpSocket::bind(SocketAddr::new(local.ip(), 0)) {
            Ok(socket) => socket,
            Err(e) => {
                let _ = send_error(&listener, peer, 0, "Cannot create transfer socket");
                eprintln!("{peer}: {e}");
                continue;
            }
        };
        match transfer(&socket, peer, &mut file, &request) {
            Ok(bytes) => eprintln!("{peer}: sent {bytes} bytes"),
            Err(e) => {
                if !matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::InvalidData
                ) {
                    let _ = send_error(&socket, peer, 0, "Transfer failed");
                }
                eprintln!("{peer}: {e}");
            }
        }
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("tftp-server: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests;
