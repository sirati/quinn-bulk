# oxbulk-core

A sans-I/O bulk transfer engine for lossy networks. It provides scheduling, feedback, path pacing, framing, memory credit and GF(256) erasure coding. Supply your own clock and I/O. There is no dependency on Tokio, Quinn or SSH.

```rust
use oxbulk_core::{PathConfig, PathPacer};

let mut path = PathPacer::new(PathConfig::direct_udp(1, 350_000)); // RTT in µs
path.set_chunk_payload_bytes(1088);
assert_eq!(path.path_id(), 1);
```

The default `zstd` feature enables independent compressed frames. Disable default features for a raw transfer engine. Use authenticated transport and enforce memory limits when accepting manifests from peers.

See [engine tests](https://github.com/sirati/quinn-bulk/blob/main/crates/oxbulk-core/tests/core_suite.rs) or use [quinn-bulk](https://docs.rs/quinn-bulk) for an async Quinn driver.
