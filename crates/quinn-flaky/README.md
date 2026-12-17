# quinn-flaky

Adaptive UDP redundancy and packet deduplication for Quinn. Use it independently of the bulk transfer driver. A five-byte header identifies duplicate copies. Small, latency-sensitive packets can be repeated as loss increases.

```rust
use quinn_flaky::redundancy::SlidingDedupWindow;

let mut window = SlidingDedupWindow::new();
assert!(window.check_and_insert(42));
assert!(!window.check_and_insert(42));
assert!(window.check_and_insert(41)); // reordered, still fresh
```

With the default `runtime` feature, create a socket inside a Tokio runtime.

```rust,no_run
use std::sync::Arc;
use quinn_flaky::{AdaptiveRedundancySocket, RedundancyConfig, flaky_endpoint_config};

fn listen(config: quinn::ServerConfig) -> std::io::Result<quinn::Endpoint> {
    let socket = AdaptiveRedundancySocket::bind(
        ([127, 0, 0, 1], 0).into(), RedundancyConfig::server(),
    )?;
    quinn::Endpoint::new_with_abstract_socket(
        flaky_endpoint_config(), Some(config), socket, Arc::new(quinn::TokioRuntime),
    )
}
```

Use `RedundancyConfig::client()` only with a peer known to support the framing. Server mode learns which peers send wrapped packets. Keep the QUIC fixed bit set for unwrapped traffic. Retain a socket clone and call `spawn_quinn_loss_feeder` with an established connection for live feedback. Duplicates consume bandwidth. The outer header is unauthenticated and must never authorize actions or replace QUIC replay protection.

Disable default features for just the framing, sliding window, controller and metrics. The optional `serde` feature adds metrics serialization.
