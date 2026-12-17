# quinn-bulk

Transfer files and batches over dedicated, authenticated [Quinn](https://docs.rs/quinn) connections. The driver uses QUIC DATAGRAMs with loss feedback, selective repair and forward error correction. It falls back to reliable streams when DATAGRAMs are unavailable. Both endpoints must run a compatible driver.

```rust,no_run
use quinn_bulk::{BulkConfig, BulkSidecarDriver, MemoryBulkSink, MemoryBulkSource};

async fn send(conn: quinn::Connection) -> quinn_bulk::Result<()> {
    let driver = BulkSidecarDriver::from_single(conn, BulkConfig::default());
    let source = MemoryBulkSource::new(1, b"hello".to_vec());
    driver.send_object(42, source).await?;
    Ok(())
}

async fn receive(conn: quinn::Connection) -> quinn_bulk::Result<()> {
    let driver = BulkSidecarDriver::from_single(conn, BulkConfig::default());
    let mut sink = MemoryBulkSink::with_byte_limit(1024 * 1024);
    driver.receive_into_sink(&mut sink).await?;
    assert_eq!(sink.get(1), Some(&b"hello"[..]));
    Ok(())
}
```

Use a dedicated connection because the driver consumes incoming streams and datagrams. Configure transport parameters before connecting with `BulkTransportConfig`. The default `zstd` feature enables frame compression. Disable it at both ends for raw transfers.

For files, choose a trusted staging path. `FileBulkReceiver::create` truncates its destination immediately. Publish the result only after successful verification. Custom sinks must verify the whole-object BLAKE3 digest. For optional relay encryption, use distinct directional keys, never repeat a transfer ID under the same key and cache ciphertext for retransmissions. Direct cipher calls require increasing object and chunk ID pairs.

See the [loopback and lossy transfer examples](https://github.com/sirati/quinn-bulk/blob/main/crates/quinn-bulk/tests/integration_suite.rs). This experimental protocol has not undergone independent security review.
