#![doc = include_str!("../README.md")]
//! Standalone reusable high-BDP, loss-resilient bulk file transfer crate for `quinn`.
//!
//! Zero OxSSH dependencies, `#![forbid(unsafe_code)]`, and per-cipher synchronization for nonce claims.

#![forbid(unsafe_code)]

pub mod cc;
pub mod config;
mod custody;
pub mod driver;
pub mod e2e_crypto;
pub mod error;
mod pipeline;

pub use cc::{
    CcTelemetryBridge, CcTelemetrySnapshot, LossTolerantBbrController, LossTolerantBbrFactory,
};
pub use config::{
    BULK_DATAGRAM_BUFFER_BYTES, BULK_INITIAL_MTU, BULK_MTU_UPPER_BOUND, BulkConfig,
    BulkTransportConfig, DelayTargetMode,
};
pub use driver::{
    BatchBulkSender, BulkSidecarDriver, BulkSink, BulkSource, FileBulkReceiver, FileBulkSender,
    MemoryBulkSink, MemoryBulkSource, StreamBulkSender, TransferStats,
};
pub use e2e_crypto::{E2E_TAG_LEN, E2eChunkCipher, EXPORTER_E2E_LABEL};
pub use error::{QuinnBulkError, Result};
pub use oxbulk_core::{MemoryBudget, ObjectCompression, ObjectDeliveryMode, PathKind};
