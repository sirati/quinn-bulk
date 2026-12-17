# quinn-bulk

Three Rust libraries for transferring data over lossy networks. They were extracted from [OxSSH](https://github.com/sirati/oxssh) and have no SSH dependencies.

| Crate | Use it for |
| --- | --- |
| [quinn-bulk](https://docs.rs/quinn-bulk) | Sending files or batches over dedicated Quinn connections with selective repair, coding and whole-object verification |
| [oxbulk-core](https://docs.rs/oxbulk-core) | Driving the transfer engine with your own I/O, clock and scheduler |
| [quinn-flaky](https://docs.rs/quinn-flaky) | Adaptive UDP packet duplication and receiver deduplication beneath Quinn, independent of file transfer |

Choose the crate you need. The bulk driver depends on the core engine. Packet redundancy is optional and separate. No daemon or SSH configuration is required.

## Getting started

```sh
cargo add quinn-bulk
# Or, for packet redundancy alone
cargo add quinn-flaky
```

See the [bulk driver](https://github.com/sirati/quinn-bulk/tree/main/crates/quinn-bulk), [packet wrapper](https://github.com/sirati/quinn-bulk/tree/main/crates/quinn-flaky) and [engine](https://github.com/sirati/quinn-bulk/tree/main/crates/oxbulk-core) for examples. The driver expects a compatible peer. Stock QUIC and SSH servers do not implement its transfer protocol.

## Development

Use Rust 2024 and a native build toolchain with CMake for the default AWS-LC and Zstandard builds.

```sh
cargo test --locked --workspace
cargo test --locked --workspace --no-default-features
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --release -p quinn-bulk quinn_350ms_wan_blackout_benchmark -- --ignored --nocapture
```

The WAN tests use a local network simulator. These crates are experimental. The protocol and optional relay encryption have not undergone an independent security audit.

Dual licensed under MIT or Apache-2.0 at your option.
