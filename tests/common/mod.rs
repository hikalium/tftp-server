use std::fs;
use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread::{self, JoinHandle};
use std::time::Duration;

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new() -> Self {
        loop {
            let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("tftp-server-test-{}-{id}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("Cannot create test directory: {error}"),
            }
        }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn request(name: &str, mode: &str, options: &[(&str, &str)]) -> Vec<u8> {
    let mut bytes = vec![0, 1];
    for field in [name, mode]
        .into_iter()
        .chain(options.iter().flat_map(|(k, v)| [*k, *v]))
    {
        bytes.extend_from_slice(field.as_bytes());
        bytes.push(0);
    }
    bytes
}

pub fn ack(block: u16) -> [u8; 4] {
    let [high, low] = block.to_be_bytes();
    [0, 4, high, low]
}

pub fn receive(client: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut bytes = vec![0; 65536];
    let (len, peer) = client.recv_from(&mut bytes).expect("Expected a UDP packet");
    bytes.truncate(len);
    (bytes, peer)
}

pub fn assert_silent(client: &UdpSocket) {
    client
        .set_read_timeout(Some(Duration::from_millis(150)))
        .unwrap();
    let result = client.recv_from(&mut [0; 65536]);
    client
        .set_read_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    assert!(
        matches!(result, Err(ref e) if matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock)),
        "Unexpected reply: {result:?}"
    );
}

pub struct Server {
    pub process: Child,
    pub address: SocketAddr,
    pub file: PathBuf,
    pub name: String,
    pub directory: TempDir,
    logs: Receiver<String>,
    reader: Option<JoinHandle<()>>,
}

impl Server {
    pub fn new(content: &[u8]) -> Self {
        Self::start("127.0.0.1:0", "firmware.bin", content)
    }

    pub fn start(bind: &str, name: &str, content: &[u8]) -> Self {
        let directory = TempDir::new();
        let file = directory.0.join(name);
        fs::write(&file, content).unwrap();
        let mut process = Command::new(env!("CARGO_BIN_EXE_tftp-server"))
            .current_dir(&directory.0)
            .args(["--bind", bind, "--", name])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = process.stderr.take().unwrap();
        let (sender, logs) = mpsc::channel();
        let reader = thread::spawn(move || {
            for line in BufReader::new(stderr).lines() {
                if sender.send(line.unwrap()).is_err() {
                    break;
                }
            }
        });
        let mut server = Self {
            process,
            address: "127.0.0.1:0".parse().unwrap(),
            file,
            name: name.into(),
            directory,
            logs,
            reader: Some(reader),
        };
        let line = server.next_log();
        let address = line
            .rsplit_once(" on ")
            .expect("Missing startup address")
            .1
            .strip_suffix(" (Ctrl+C to stop)")
            .expect("Invalid startup message");
        server.address = address.parse().unwrap();
        server
    }

    pub fn client(&self) -> UdpSocket {
        let address = if self.address.is_ipv6() {
            "[::1]:0"
        } else {
            "127.0.0.1:0"
        };
        let client = UdpSocket::bind(address).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        client
    }

    pub fn next_log(&self) -> String {
        self.logs
            .recv_timeout(Duration::from_secs(10))
            .expect("Server did not report an outcome")
    }

    pub fn completed(&self) {
        let line = self.next_log();
        assert!(
            line.contains(": sent "),
            "Transfer did not complete: {line}"
        );
    }

    pub fn start_request(
        &self,
        client: &UdpSocket,
        options: &[(&str, &str)],
    ) -> (Vec<u8>, SocketAddr) {
        client
            .send_to(&request(&self.name, "octet", options), self.address)
            .unwrap();
        let (packet, peer) = receive(client);
        assert_eq!(peer.ip(), self.address.ip());
        assert_ne!(peer.port(), self.address.port());
        (packet, peer)
    }

    pub fn download(&self, options: &[(&str, &str)], block_size: usize) -> Vec<u8> {
        let client = self.client();
        let (mut packet, peer) = self.start_request(&client, options);
        if packet.starts_with(&[0, 6]) {
            client.send_to(&ack(0), peer).unwrap();
            let (data, sender) = receive(&client);
            assert_eq!(sender, peer);
            packet = data;
        }
        let mut result = Vec::new();
        let mut block = 1u16;
        loop {
            let [high, low] = block.to_be_bytes();
            assert_eq!(&packet[..4], &[0, 3, high, low]);
            assert!(packet.len() <= block_size + 4);
            result.extend_from_slice(&packet[4..]);
            client.send_to(&ack(block), peer).unwrap();
            if packet.len() < block_size + 4 {
                break;
            }
            block = block.wrapping_add(1);
            let (data, sender) = receive(&client);
            assert_eq!(sender, peer);
            packet = data;
        }
        self.completed();
        result
    }

    pub fn error(&self, packet: &[u8], code: u16) {
        let client = self.client();
        client.send_to(packet, self.address).unwrap();
        let (reply, peer) = receive(&client);
        assert_eq!(peer, self.address);
        assert_eq!(&reply[..4], &[0, 5, 0, code as u8]);
        assert_eq!(reply.last(), Some(&0));
    }

    pub fn directory(&self) -> &Path {
        &self.directory.0
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}
