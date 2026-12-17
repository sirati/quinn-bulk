#![doc = include_str!("../README.md")]
//! Pure sans-IO adaptive bulk file transfer engine (`oxbulk-core`).
//!
//! Zero Tokio, Quinn, or OxSSH dependencies. Enforces `#![forbid(unsafe_code)]` and zero locks.

#![forbid(unsafe_code)]

#[cfg(feature = "zstd")]
pub mod compression;
pub mod engine;
pub mod error;
pub mod gf256;
pub mod pacer;
pub mod regime;
pub mod relay;
pub mod wire;

#[cfg(feature = "zstd")]
pub use compression::{CompressedFrame, ZstdFrameConfig, ZstdFramePipeline};
pub use engine::{
    BulkEvent, BulkObjectSpec, BulkReceiver, BulkSender, CreditLedger, DeliveredChunk,
    E2E_CHUNK_TAG_BYTES, MemoryBudget, ReceiverStats, RxHandleOutcome, SenderStats, TransmitCmd,
};
pub use error::{BulkError, Result};
pub use gf256::{
    Gf256Codec, MAX_PARITY_SHARDS, MAX_SOURCE_SHARDS, calc_mds_parity, calc_tail_repeat_k,
};
pub use pacer::{BLACKOUT_PROBE_INTERVAL_US, PacerFeedbackInput, PathConfig, PathKind, PathPacer};
pub use regime::{Regime, RegimeController, RegimeInputs, TailPlan};
pub use relay::{
    RelayCustodyConfig, RelayCustodyEngine, RelayIngressOutcome, RelayStats, RelayTransmitCmd,
};
pub use wire::{
    BToAFeedback, BULK_DATAGRAM_HEADER_LEN, BulkDatagramHeader, BulkFeedback, CommitAck,
    ControlMessage, DEFAULT_CHUNK_PAYLOAD_BYTES, FLAG_IS_COMPRESSED_FRAME, FLAG_IS_E2E_ENCRYPTED,
    FLAG_IS_PARITY, FLAG_IS_PROBE, FLAG_IS_RETX, FLAG_IS_TAIL_BEAT, FrameMeta, GenDescriptor,
    MAX_CONTROL_FRAME_BYTES, MAX_FEEDBACK_NACKS, MAX_HIGH_LEVERAGE_OBJECTS, ObjectCompression,
    ObjectDeliveryMode, ObjectManifest, PARITY_FLAG_CONTIGUOUS, PARITY_SUB_HEADER_LEN,
    ParitySubHeader, RelayFeedback, WireDatagram,
};
