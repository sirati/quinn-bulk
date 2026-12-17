//! Error types for `oxbulk-core`.

use thiserror::Error;

/// Result alias for `oxbulk-core`.
pub type Result<T> = std::result::Result<T, BulkError>;

/// Errors produced by `oxbulk-core` wire codecs, FEC, compression, and state machines.
#[derive(Debug, Error)]
pub enum BulkError {
    #[error("wire buffer too short: expected at least {expected} bytes, got {actual}")]
    WireTooShort { expected: usize, actual: usize },

    #[error("invalid wire format: {0}")]
    InvalidWireFormat(String),

    #[error("invalid FEC parameters: {0}")]
    FecInvalidParams(String),

    #[error(
        "insufficient FEC rank: need {needed} missing shards covered, only {available} parities available"
    )]
    FecInsufficientRank { needed: usize, available: usize },

    #[error("FEC decoding matrix is singular")]
    FecSingularMatrix,

    #[error("compression error: {0}")]
    Compression(String),

    #[error("decompression bomb detected: output exceeds {limit} bytes")]
    DecompressionBomb { limit: usize },

    #[error("memory budget exceeded")]
    RamBudgetExceeded,

    #[error("invalid state: {0}")]
    InvalidState(String),
}
