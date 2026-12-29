# tftp-server

A temporary TFTP server that serves one file until Ctrl+C. Written in Rust with
no external dependencies.

## Build

```sh
cargo build --release --locked --offline
```

The Rust version is pinned in `rust-toolchain.toml`. With rustup installed, Cargo
selects that toolchain automatically. Building is offline once it is installed.

## Usage

```sh
./target/release/tftp-server --bind 192.0.2.1:6969 firmware.bin
```

Replace `192.0.2.1` with the server's IP address. The client must request
`firmware.bin` on UDP port 6969. Only the basename of the selected file is
accepted. The server continues accepting requests after each transfer.

Without `--bind`, the server listens on `127.0.0.1:6969`. IPv6 addresses use
brackets, for example `--bind '[::1]:6969'`. On hosts with multiple interfaces,
bind to the specific IP address clients use.

TFTP clients normally use UDP port 69. Either bind the server to that port, with
the required OS permission, or configure the client's destination port. U-Boot
builds with `CONFIG_TFTP_PORT` enabled accept:

```text
setenv tftpdstp 6969
```

The server uses a separate ephemeral UDP port for each transfer. Firewalls must
allow the reply traffic as well as the initial request.

## Supported transfers

- Read requests use `octet` (binary) mode. Uploads and `netascii` are rejected.
- The server negotiates `blksize` (8-65464), `timeout` (1-255 seconds), and `tsize`.
  Unsupported options are ignored.
- The default timeout is two seconds, with at most five retries per packet.
- Transfers run one at a time. Other requests wait until the active transfer ends.
- The file is opened once and streamed from the beginning for each request.
  Keep its contents unchanged while serving it; restart after replacing it.

TFTP has no authentication or encryption. Use the server on a trusted network.

## Development

```sh
cargo fmt --all -- --check
cargo clippy --locked --offline --all-targets -- -D warnings
cargo test --locked --offline
```

Tests use only the Rust standard library. They cover request validation, CLI
errors, real UDP transfers, retransmission, aborts, and block-number rollover.
The Linux integration tests also check Ctrl+C and interoperability with curl;
they require curl with TFTP support.

## License

MIT. See [LICENSE](LICENSE).
