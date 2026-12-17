//! Error types for `quinn-bulk`.

use thiserror::Error;

/// Result alias for `quinn-bulk`.
pub type Result<T> = std::result::Result<T, QuinnBulkError>;

/// Errors produced by `quinn-bulk` configuration, E2E cryptography, and transfer drivers.
#[derive(Debug, Error)]
pub enum QuinnBulkError {
    #[error("core protocol error: {0}")]
    Core(#[from] oxbulk_core::BulkError),

    #[error("QUIC connection error: {0}")]
    Connection(#[from] quinn::ConnectionError),

    #[error("QUIC stream write error: {0}")]
    Write(#[from] quinn::WriteError),

    #[error("QUIC stream read error: {0}")]
    Read(#[from] quinn::ReadError),

    #[error("QUIC stream read_exact error: {0}")]
    ReadExact(#[from] quinn::ReadExactError),

    #[error("QUIC datagram send error: {0}")]
    SendDatagram(#[from] quinn::SendDatagramError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("E2E cryptographic verification failed: {0}")]
    Crypto(String),

    #[error("integrity mismatch on object {object_id}: expected {expected}, got {actual}")]
    IntegrityMismatch {
        object_id: u32,
        expected: String,
        actual: String,
    },

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("transfer aborted by peer: {0}")]
    Aborted(String),

    #[error("driver closed")]
    Closed,
}
