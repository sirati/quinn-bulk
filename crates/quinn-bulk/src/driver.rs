//! Single-owner Tokio bulk transfer driver (`BulkSidecarDriver`), high-level source/sink
//! abstractions (`BulkSource`, `BulkSink`), concrete helpers (`MemoryBulkSource`,
//! `FileBulkSender`, `FileBulkReceiver`, `StreamBulkSender`, `BatchBulkSender`), and
//! transfer statistics (`TransferStats`).
//!
//! Zero locks (`mpsc`/`oneshot` channels + atomics only) and `#![forbid(unsafe_code)]`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};
use tempfile::SpooledTempFile;

use bytes::{BufMut, Bytes, BytesMut};
use oxbulk_core::{
    BULK_DATAGRAM_HEADER_LEN, BulkDatagramHeader, BulkObjectSpec, BulkReceiver, BulkSender,
    CommitAck, ControlMessage, DeliveredChunk, E2E_CHUNK_TAG_BYTES, FLAG_IS_COMPRESSED_FRAME,
    FLAG_IS_E2E_ENCRYPTED, FrameMeta, MAX_CONTROL_FRAME_BYTES, ObjectCompression,
    ObjectDeliveryMode, ObjectManifest, PARITY_SUB_HEADER_LEN, PathConfig, RxHandleOutcome,
    TransmitCmd, WireDatagram,
};
#[cfg(feature = "zstd")]
use oxbulk_core::{ZstdFrameConfig, ZstdFramePipeline};
use tokio::io::AsyncRead;
use tokio::sync::mpsc;

use crate::cc::CcTelemetryBridge;
use crate::config::{BulkConfig, DelayTargetMode};
use crate::e2e_crypto::E2eChunkCipher;
use crate::error::{QuinnBulkError, Result};

const MAX_OBJECTS: usize = 65_536;
/// Maximum datagram envelope overhead, excluding the optional AEAD tag.
const DGRAM_FRAME_OVERHEAD_BASE: usize = 1 + BULK_DATAGRAM_HEADER_LEN + PARITY_SUB_HEADER_LEN;

/// Aggregate transfer performance and correctness statistics.
#[derive(Debug, Clone, Copy, Default)]
pub struct TransferStats {
    /// Total raw application bytes transferred and verified.
    pub bytes_transferred: u64,
    /// Data-path bytes (sender includes estimated QUIC overhead). Excludes feedback and control.
    pub wire_bytes: u64,
    /// Effective application goodput in bits per second (`bytes_transferred * 8 / elapsed_s`).
    pub goodput_bps: f64,
    /// Number of retransmitted chunks.
    pub retransmits: u64,
    /// Number of GF(2^8) MDS parity packets transmitted.
    pub mds_parities_sent: u64,
    /// Number of receiver `RamFull` drops (target: `0`).
    pub ram_drops: u64,
    /// Total wall-clock transfer duration.
    pub elapsed: Duration,
    /// True if peer disabled QUIC DATAGRAMs and transfer ran over `K` parallel uni streams.
    pub used_uni_fallback: bool,
}

/// Abstract readable bulk object source.
pub trait BulkSource: Send {
    fn object_id(&self) -> u32;
    fn total_len(&self) -> u64;
    fn priority(&self) -> u32 {
        0
    }
    fn deps(&self) -> &[u32] {
        &[]
    }
    fn read_at(&mut self, offset: u64, len: usize) -> std::io::Result<Bytes>;
}

/// Abstract writable bulk object sink supporting random-access frame writes and integrity verification.
pub trait BulkSink: Send {
    fn write_at(&mut self, object_id: u32, offset: u64, data: &[u8]) -> std::io::Result<()>;

    /// Whole-object BLAKE3 computation (e.g. from memory buffer or file readback).
    /// Returning `Ok(None)` prevents commitment, including for empty objects.
    fn verify_blake3(&mut self, _object_id: u32) -> std::io::Result<Option<[u8; 32]>> {
        Ok(None)
    }

    fn finish_object(
        &mut self,
        object_id: u32,
        verified_blake3: [u8; 32],
        total_bytes: u64,
    ) -> std::io::Result<()>;
}

/// Zero-copy in-memory [`BulkSource`].
#[derive(Debug, Clone)]
pub struct MemoryBulkSource {
    object_id: u32,
    data: Bytes,
    priority: u32,
    deps: Vec<u32>,
}

impl MemoryBulkSource {
    pub fn new(object_id: u32, data: impl Into<Bytes>) -> Self {
        Self {
            object_id,
            data: data.into(),
            priority: 0,
            deps: Vec::new(),
        }
    }

    pub fn with_priority(mut self, priority: u32) -> Self {
        self.priority = priority;
        self
    }

    pub fn with_deps(mut self, deps: Vec<u32>) -> Self {
        self.deps = deps;
        self
    }
}

impl BulkSource for MemoryBulkSource {
    fn object_id(&self) -> u32 {
        self.object_id
    }

    fn total_len(&self) -> u64 {
        self.data.len() as u64
    }

    fn priority(&self) -> u32 {
        self.priority
    }

    fn deps(&self) -> &[u32] {
        &self.deps
    }

    fn read_at(&mut self, offset: u64, len: usize) -> std::io::Result<Bytes> {
        let start = (offset as usize).min(self.data.len());
        let end = start.saturating_add(len).min(self.data.len());
        Ok(self.data.slice(start..end))
    }
}

/// In-memory [`BulkSink`] collecting reassembled objects and computing exact whole-object BLAKE3.
/// The default aggregate object length limit is 256 MiB, including holes in sparse writes.
#[derive(Debug)]
pub struct MemoryBulkSink {
    remaining_bytes: usize,
    objects: BTreeMap<u32, Vec<u8>>,
    committed: BTreeMap<u32, [u8; 32]>,
}

impl Default for MemoryBulkSink {
    fn default() -> Self {
        Self::with_byte_limit(256 * 1024 * 1024)
    }
}

impl MemoryBulkSink {
    /// Set an aggregate length limit across all retained objects.
    pub fn with_byte_limit(limit: usize) -> Self {
        Self {
            remaining_bytes: limit,
            objects: BTreeMap::new(),
            committed: BTreeMap::new(),
        }
    }

    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, object_id: u32) -> Option<&[u8]> {
        self.objects.get(&object_id).map(Vec::as_slice)
    }

    pub fn into_object(mut self, object_id: u32) -> Option<Vec<u8>> {
        self.objects.remove(&object_id)
    }

    pub fn committed_hash(&self, object_id: u32) -> Option<[u8; 32]> {
        self.committed.get(&object_id).copied()
    }
}

impl BulkSink for MemoryBulkSink {
    fn write_at(&mut self, object_id: u32, offset: u64, data: &[u8]) -> std::io::Result<()> {
        if self.committed.contains_key(&object_id) {
            return Err(std::io::Error::other("object already committed"));
        }
        let start = usize::try_from(offset).map_err(std::io::Error::other)?;
        let end = start
            .checked_add(data.len())
            .ok_or_else(|| std::io::Error::other("sink offset overflow"))?;
        let growth = end.saturating_sub(self.objects.get(&object_id).map_or(0, Vec::len));
        if growth > self.remaining_bytes {
            return Err(std::io::Error::other("memory sink byte limit exceeded"));
        }
        let buf = self.objects.entry(object_id).or_default();
        if growth > 0 {
            buf.try_reserve_exact(growth)
                .map_err(std::io::Error::other)?;
            buf.resize(end, 0);
            self.remaining_bytes -= growth;
        }
        buf[start..end].copy_from_slice(data);
        Ok(())
    }

    fn verify_blake3(&mut self, object_id: u32) -> std::io::Result<Option<[u8; 32]>> {
        let data = self
            .objects
            .get(&object_id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        Ok(Some(*blake3::hash(data).as_bytes()))
    }

    fn finish_object(
        &mut self,
        object_id: u32,
        verified_blake3: [u8; 32],
        total_bytes: u64,
    ) -> std::io::Result<()> {
        if self.committed.contains_key(&object_id)
            || self.verify_blake3(object_id)? != Some(verified_blake3)
        {
            return Err(std::io::Error::other("invalid memory sink commit"));
        }
        let buf = self.objects.entry(object_id).or_default();
        if buf.len() as u64 != total_bytes {
            return Err(std::io::Error::other("object length mismatch"));
        }
        self.committed.insert(object_id, verified_blake3);
        Ok(())
    }
}

/// File-backed [`BulkSource`] reading from disk without loading the entire file into RAM upfront.
pub struct FileBulkSender {
    object_id: u32,
    file: File,
    total_len: u64,
    priority: u32,
    deps: Vec<u32>,
}

impl FileBulkSender {
    pub fn open(object_id: u32, path: impl AsRef<Path>) -> std::io::Result<Self> {
        let file = File::open(path)?;
        let total_len = file.metadata()?.len();
        Ok(Self {
            object_id,
            file,
            total_len,
            priority: 0,
            deps: Vec::new(),
        })
    }

    pub fn with_priority(mut self, priority: u32) -> Self {
        self.priority = priority;
        self
    }

    pub fn with_deps(mut self, deps: Vec<u32>) -> Self {
        self.deps = deps;
        self
    }

    /// Convenience helper sending this single file over `driver`.
    pub async fn send(self, driver: &BulkSidecarDriver, transfer_id: u32) -> Result<TransferStats> {
        driver.send_object(transfer_id, self).await
    }
}

impl BulkSource for FileBulkSender {
    fn object_id(&self) -> u32 {
        self.object_id
    }

    fn total_len(&self) -> u64 {
        self.total_len
    }

    fn priority(&self) -> u32 {
        self.priority
    }

    fn deps(&self) -> &[u32] {
        &self.deps
    }

    fn read_at(&mut self, offset: u64, len: usize) -> std::io::Result<Bytes> {
        self.file.seek(SeekFrom::Start(offset))?;
        let avail = self.total_len.saturating_sub(offset) as usize;
        let to_read = len.min(avail);
        let mut buf = vec![0u8; to_read];
        self.file.read_exact(&mut buf)?;
        Ok(Bytes::from(buf))
    }
}

/// File-backed [`BulkSink`] writing completed frames out of order to disk and flushing on commit.
pub struct FileBulkReceiver {
    object_id: Option<u32>,
    path: PathBuf,
    file: File,
    verified_blake3: Option<[u8; 32]>,
}

impl FileBulkReceiver {
    pub fn create(path: impl AsRef<Path>) -> std::io::Result<Self> {
        let path_buf = path.as_ref().to_path_buf();
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&path_buf)?;
        Ok(Self {
            object_id: None,
            path: path_buf,
            file,
            verified_blake3: None,
        })
    }

    fn bind_object(&mut self, id: u32) -> std::io::Result<()> {
        if self.verified_blake3.is_some() || *self.object_id.get_or_insert(id) != id {
            return Err(std::io::Error::other(
                "unexpected object for single-file sink",
            ));
        }
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn verified_blake3(&self) -> Option<[u8; 32]> {
        self.verified_blake3
    }

    /// Convenience helper receiving a single object into this file over `driver`.
    pub async fn receive(&mut self, driver: &BulkSidecarDriver) -> Result<TransferStats> {
        driver.receive_into_sink(self).await
    }
}

impl BulkSink for FileBulkReceiver {
    fn write_at(&mut self, object_id: u32, offset: u64, data: &[u8]) -> std::io::Result<()> {
        self.bind_object(object_id)?;
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.write_all(data)
    }

    fn verify_blake3(&mut self, object_id: u32) -> std::io::Result<Option<[u8; 32]>> {
        self.bind_object(object_id)?;
        self.file.flush()?;
        self.file.seek(SeekFrom::Start(0))?;
        let mut hasher = blake3::Hasher::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = self.file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        Ok(Some(*hasher.finalize().as_bytes()))
    }

    fn finish_object(
        &mut self,
        object_id: u32,
        verified_blake3: [u8; 32],
        total_bytes: u64,
    ) -> std::io::Result<()> {
        self.bind_object(object_id)?;
        if self.file.metadata()?.len() != total_bytes {
            return Err(std::io::Error::other("object length mismatch"));
        }
        if self.verify_blake3(object_id)? != Some(verified_blake3) {
            return Err(std::io::Error::other("invalid file sink commit"));
        }
        self.verified_blake3 = Some(verified_blake3);
        Ok(())
    }
}

/// Async stream sender wrapping any `tokio::io::AsyncRead` source.
pub struct StreamBulkSender<R> {
    object_id: u32,
    reader: R,
}

impl<R: AsyncRead + Unpin + Send> StreamBulkSender<R> {
    pub fn new(object_id: u32, reader: R) -> Self {
        Self { object_id, reader }
    }

    /// Read the stream and transfer it over `driver` with full BLAKE3 integrity verification.
    pub async fn send(
        mut self,
        driver: &BulkSidecarDriver,
        transfer_id: u32,
    ) -> Result<TransferStats> {
        // The manifest requires an exact length and digest. Keep unknown-length input
        // in an anonymous file rather than retaining the entire stream in memory.
        let mut file = tokio::fs::File::from_std(tempfile::tempfile()?);
        let total_len = tokio::io::copy(&mut self.reader, &mut file).await?;
        let src = FileBulkSender {
            object_id: self.object_id,
            file: file.into_std().await,
            total_len,
            priority: 0,
            deps: Vec::new(),
        };
        driver.send_object(transfer_id, src).await
    }
}

/// Multi-object DAG batch sender transferring multiple [`BulkSource`]s in one transfer.
#[derive(Default)]
pub struct BatchBulkSender {
    sources: Vec<Box<dyn BulkSource>>,
}

impl BatchBulkSender {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, source: impl BulkSource + 'static) {
        self.sources.push(Box::new(source));
    }

    pub async fn send(self, driver: &BulkSidecarDriver, transfer_id: u32) -> Result<TransferStats> {
        driver.send_batch(transfer_id, self.sources).await
    }
}

/// Single-owner Tokio actor driving loss-resilient bulk transfers across 1..N sibling
/// `quinn::Connection`s using `send_datagram_wait`, with automatic `K = 4` unidirectional
/// QUIC stream fallback when DATAGRAMs are disabled.
/// By default transfer one object group at a time. Use [`Self::pipeline`]
/// when both endpoints negotiate concurrent transfer IDs on this connection.
#[derive(Clone)]
pub struct BulkSidecarDriver {
    pipeline: Option<Arc<crate::pipeline::Pipeline>>,
    custody_leg: Option<quinn::Connection>,
    conns: Vec<quinn::Connection>,
    path_kinds: Vec<oxbulk_core::PathKind>,
    path_loss_ppm: Arc<[AtomicU32]>,
    cc_bridges: Vec<Option<Arc<CcTelemetryBridge>>>,
    config: BulkConfig,
    e2e_cipher: Option<Arc<E2eChunkCipher>>,
}

impl BulkSidecarDriver {
    /// Whether this driver can demultiplex simultaneous object transfers.
    /// Custody has a single relay state and stream-only paths have no datagram IDs.
    pub fn supports_pipeline(&self) -> bool {
        self.pipeline.is_none()
            && self.custody_leg.is_none()
            && self.e2e_cipher.is_none()
            && !self.will_use_uni_fallback()
            && self
                .config
                .budget
                .max_rx_bytes
                .min(self.config.budget.max_tx_bytes)
                >= 2 << 20
    }

    /// Start a dedicated transfer router. Both peers must negotiate the same
    /// depth first and use only clones of the resulting driver on these paths.
    /// Each active ID owns an equal share of the original engine credit.
    pub fn pipeline(&self, depth: usize) -> Self {
        let mut driver = self.clone();
        let budget = &mut driver.config.budget;
        let depth = depth
            .min(8)
            .min(budget.max_rx_bytes.min(budget.max_tx_bytes) >> 20);
        if depth > 1 && self.supports_pipeline() {
            driver.pipeline = Some(Arc::new(crate::pipeline::Pipeline::spawn(
                self.conns.clone(),
                depth,
                budget.max_rx_bytes,
            )));
            budget.max_tx_bytes /= depth;
            budget.max_rx_bytes /= depth;
        }
        driver
    }

    /// Maximum number of concurrent operations, counting both directions.
    pub fn pipeline_depth(&self) -> usize {
        self.pipeline.as_ref().map_or(1, |p| p.depth)
    }

    /// Select a separately authenticated hop for opaque, fresh chunks only.
    /// Control, end-to-end acknowledgements, and repairs stay on the original connection.
    pub fn with_custody_leg(mut self, leg: quinn::Connection) -> Self {
        self.custody_leg = Some(leg);
        self
    }

    fn for_stream(&self, stream: quinn::StreamId, id: u32) -> Result<Self> {
        let mut transfer = self.clone();
        let mut key = zeroize::Zeroizing::new([0; 32]);
        self.conns[0]
            .export_keying_material(
                &mut key[..],
                b"EXPORTER-quinn-bulk-custody-v1",
                &u64::from(stream).to_be_bytes(),
            )
            .map_err(|_| QuinnBulkError::Crypto("custody exporter".into()))?;
        transfer.e2e_cipher = Some(Arc::new(E2eChunkCipher::from_exporter_secret(&key[..], id)));
        Ok(transfer)
    }

    /// Create a driver over 1..N sibling `quinn::Connection`s (heterogeneous multipath).
    pub fn new(conns: Vec<quinn::Connection>, config: BulkConfig) -> Result<Self> {
        if conns.is_empty() || conns.len() > usize::from(u16::MAX) {
            return Err(QuinnBulkError::Protocol(
                "BulkSidecarDriver requires 1..=65535 connections".into(),
            ));
        }
        let n = conns.len();
        Ok(Self {
            conns,
            cc_bridges: vec![None; n],
            path_kinds: vec![config.path_kind; n],
            path_loss_ppm: (0..n).map(|_| AtomicU32::new(0)).collect(),
            config,
            e2e_cipher: None,
            custody_leg: None,
            pipeline: None,
        })
    }

    /// Create a driver over a single `quinn::Connection`.
    pub fn from_single(conn: quinn::Connection, config: BulkConfig) -> Self {
        Self {
            conns: vec![conn],
            cc_bridges: vec![None],
            path_kinds: vec![config.path_kind],
            path_loss_ppm: Arc::new([AtomicU32::new(0)]),
            config,
            e2e_cipher: None,
            custody_leg: None,
            pipeline: None,
        }
    }

    /// Override the default path type per sibling, in connection order.
    /// A partial list leaves unspecified siblings on the configured default.
    pub fn with_path_kinds(mut self, kinds: Vec<oxbulk_core::PathKind>) -> Self {
        for (dst, kind) in self.path_kinds.iter_mut().zip(kinds) {
            *dst = kind;
        }
        self
    }

    /// Attach lock-free [`CcTelemetryBridge`]s corresponding to each `quinn::Connection`.
    pub fn with_cc_bridges(mut self, bridges: Vec<Option<Arc<CcTelemetryBridge>>>) -> Self {
        if bridges.len() == self.conns.len() {
            self.cc_bridges = bridges;
        }
        self
    }

    /// Attach an [`E2eChunkCipher`] for exactly one transfer. Never reuse
    /// a key and transfer ID pair, even when retrying a failed transfer.
    pub fn with_e2e_cipher(mut self, cipher: Arc<E2eChunkCipher>) -> Self {
        self.e2e_cipher = Some(cipher);
        self
    }

    /// Configured sender credit and receiver reassembly limits.
    pub fn memory_budget(&self) -> oxbulk_core::MemoryBudget {
        self.config.budget
    }

    /// Number of authenticated connections in the sidecar group.
    pub fn path_count(&self) -> usize {
        self.conns.len()
    }

    /// Current smoothed RTT on the primary sidecar connection.
    pub fn rtt(&self) -> Duration {
        self.conns[0].rtt()
    }

    /// Toggle 25 ms interactive coexistence delay-target mode across all attached CC bridges.
    pub fn set_delay_target_mode(&mut self, mode: DelayTargetMode) {
        self.config.delay_target_mode = mode;
        let enabled = mode == DelayTargetMode::InteractiveCoexistence;
        for bridge in self.cc_bridges.iter().flatten() {
            bridge.set_delay_target_mode(enabled);
        }
    }

    /// Returns `true` if all underlying connections report `max_datagram_size().is_none()`.
    pub fn will_use_uni_fallback(&self) -> bool {
        self.conns.iter().all(|c| c.max_datagram_size().is_none())
    }

    /// Send a single [`BulkSource`] object and wait for end-to-end verified `CommitAck`.
    pub async fn send_object(
        &self,
        transfer_id: u32,
        source: impl BulkSource + 'static,
    ) -> Result<TransferStats> {
        self.send_batch(transfer_id, vec![Box::new(source)]).await
    }

    /// Send a batch of [`BulkSource`] objects (with optional DAG `deps`) and await all `CommitAck`s.
    pub async fn send_batch(
        &self,
        transfer_id: u32,
        mut sources: Vec<Box<dyn BulkSource>>,
    ) -> Result<TransferStats> {
        if sources.is_empty() {
            return Err(QuinnBulkError::Protocol(
                "send_batch requires at least one source".into(),
            ));
        }

        let mut ids = HashSet::new();
        let object_ids: Vec<_> = sources
            .iter()
            .take(MAX_OBJECTS)
            .map(|s| s.object_id())
            .collect();
        if sources.len() > MAX_OBJECTS || object_ids.iter().any(|&id| !ids.insert(id)) {
            return Err(QuinnBulkError::Protocol(
                "duplicate or excessive object IDs".into(),
            ));
        }
        // A custody cipher derived below is already unique to its QUIC stream.
        if let Some(cipher) = &self.e2e_cipher {
            if cipher.transfer_id() != transfer_id {
                return Err(QuinnBulkError::Crypto("E2E transfer ID mismatch".into()));
            }
            cipher.begin_send()?;
        }
        let start = Instant::now();
        let (rx_tx, mut rx_rx) = mpsc::channel::<(u16, Bytes)>(256);
        if let Some(pipeline) = &self.pipeline {
            pipeline.sending(transfer_id, rx_tx.clone()).await?;
        }
        let (mut ctrl_tx, mut ctrl_rx) = self.conns[0].open_bi().await?;
        let derived;
        let driver = if self.custody_leg.is_some() && self.e2e_cipher.is_none() {
            derived = self.for_stream(ctrl_tx.id(), transfer_id)?;
            if let Some(cipher) = &derived.e2e_cipher {
                cipher.begin_send()?;
            }
            &derived
        } else {
            self
        };
        let e2e_encrypted = driver.e2e_cipher.is_some();
        let use_uni_fallback = driver.will_use_uni_fallback();

        let effective_chunk_size = if use_uni_fallback {
            driver.config.chunk_size.clamp(512, 16 * 1024)
        } else {
            let min_dgram = driver
                .conns
                .iter()
                .filter_map(|c| c.max_datagram_size())
                .min()
                .unwrap_or(1200)
                .min(if driver.pipeline.is_some() {
                    crate::pipeline::DATAGRAM_LIMIT
                } else {
                    usize::MAX
                })
                .min(if driver.custody_leg.is_some() {
                    1140
                } else {
                    usize::MAX
                });
            let overhead = DGRAM_FRAME_OVERHEAD_BASE
                + if e2e_encrypted {
                    E2E_CHUNK_TAG_BYTES
                } else {
                    0
                };
            driver
                .config
                .chunk_size
                .min(min_dgram.saturating_sub(overhead))
                .clamp(256, 16_384)
        };

        // Prepare objects: independent zstd framing (if enabled) + E2E encryption (Encrypt-then-Code).
        // Metadata precedes the DATAGRAMs on the reliable stream. Stage wire
        // payloads once in a single bounded spool for the whole batch. Only
        // unacknowledged chunks and one look-ahead chunk enter the engine.
        let mut spool = BufWriter::new(tempfile::spooled_tempfile(
            (driver.config.budget.max_tx_bytes / 8).min(1024 * 1024),
        ));
        let mut prepared = Vec::with_capacity(sources.len());
        let mut total_raw_bytes = 0u64;
        for (src, obj_id) in sources.iter_mut().zip(object_ids) {
            let spec = driver.prepare_source(
                &mut spool,
                src.as_mut(),
                obj_id,
                effective_chunk_size,
                e2e_encrypted,
            )?;
            total_raw_bytes = total_raw_bytes.saturating_add(spec.total_raw_bytes);
            prepared.push(spec);
        }
        drop(sources);
        let mut spool = spool.into_inner().map_err(|e| e.into_error())?;
        spool.rewind()?;
        let mut spool = BufReader::new(spool);

        let init = ControlMessage::TransferInit {
            transfer_id,
            object_count: prepared.len() as u32,
            max_rx_ram_bytes: driver.config.budget.max_rx_bytes as u64,
            chunk_size: effective_chunk_size as u16,
            e2e_encrypted,
            use_uni_fallback,
        };
        write_control_msg(&mut ctrl_tx, &init).await?;

        if use_uni_fallback {
            return driver
                .send_via_uni_fallback(
                    transfer_id,
                    start,
                    total_raw_bytes,
                    (prepared, spool),
                    ctrl_tx,
                    ctrl_rx,
                )
                .await;
        }

        // Build sans-IO BulkSender across all datagram-capable paths.
        let active_paths: Vec<(usize, PathConfig)> = driver
            .conns
            .iter()
            .enumerate()
            .filter(|(_, c)| c.max_datagram_size().is_some())
            .map(|(idx, c)| {
                // Each sibling has its own measured RTT after the sidecar handshake.
                // A shared hint must not hide a fast direct leg next to a slow tunnel.
                let rtt_us = (c.rtt().as_micros() as u64).max(10_000);
                // Seed short successive batches from the live Quinn controller
                // instead of repeatedly starting at 2 MB/s on an established path.
                let bytes_per_second = 1_000_000.0 / rtt_us as f64;
                let estimated = if let Some(bridge) = &driver.cc_bridges[idx] {
                    let cc = bridge.snapshot();
                    let gain = if cc.congested || cc.blackout_frozen {
                        0.5
                    } else {
                        1.0
                    };
                    cc.bw_est_bps as f64 * gain
                } else {
                    // Listeners share a transport config, so use this connection's
                    // own cwnd, not telemetry shared among unrelated clients.
                    let path = c.stats().path;
                    if path.sent_packets < 128 {
                        2_000_000.0
                    } else {
                        path.cwnd as f64 * 0.5 * bytes_per_second
                    }
                };
                let ceiling =
                    driver.config.budget.rx_fresh_credit_cap_bytes() as f64 * bytes_per_second;
                // Startup pacing already probes at 1.75x this estimate.
                // Apply the path cap before splitting the rate, otherwise
                // opening more lanes multiplies the initial probe burst.
                let depth = driver.pipeline_depth() as f64;
                let share = if driver.pipeline.is_some() && c.stats().path.sent_packets < 128 {
                    // Start with at most one initial congestion window per
                    // RTT across all lanes, including the startup gain.
                    let cwnd_rate = c.stats().path.cwnd as f64 * bytes_per_second;
                    estimated.max(cwnd_rate / 1.75)
                } else {
                    estimated
                };
                let initial_bw_bps = Some((share.min(16_000_000.0) / depth).min(ceiling));
                let cfg = PathConfig {
                    path_id: idx as u16,
                    kind: driver.path_kinds[idx],
                    base_rtt_us: rtt_us,
                    initial_bw_bps,
                    has_tcp_mux_leg: driver.path_kinds[idx]
                        == oxbulk_core::PathKind::ReliableUnderlayMux,
                };
                (idx, cfg)
            })
            .collect();

        let path_configs: Vec<PathConfig> = active_paths.iter().map(|(_, c)| *c).collect();
        let mut sender = BulkSender::new(
            transfer_id,
            driver.config.budget,
            path_configs,
            effective_chunk_size,
        )?;
        if driver.custody_leg.is_some() {
            sender.enable_hop_repairs(driver.conns[0].rtt().as_micros() as u64);
        }
        for &(idx, cfg) in &active_paths {
            let ppm = driver.path_loss_ppm[idx].load(Ordering::Relaxed);
            if ppm > 0 {
                sender.seed_path_loss(cfg.path_id, f64::from(ppm) / 1_000_000.0);
            } else if driver.pipeline.is_some() && cfg.base_rtt_us >= 100_000 {
                // Initial flight only. A 1% loss prior plus a three-sigma
                // margin for a 64-packet coding block covers uncertainty
                // until feedback measures pre-repair loss. A clean sample
                // immediately turns this off for subsequent windows.
                sender.seed_path_loss(cfg.path_id, 0.01 + 3.0 * (0.01_f64 * 0.99 / 64.0).sqrt());
            }
        }
        sender.set_delay_target_mode(
            driver.config.delay_target_mode == DelayTargetMode::InteractiveCoexistence,
        );

        let mut expected_manifests: HashMap<u32, ObjectManifest> =
            HashMap::with_capacity(prepared.len());
        for spec in prepared {
            let manifest = sender.register_object(spec)?;
            write_control_msg(
                &mut ctrl_tx,
                &ControlMessage::ObjectManifest(manifest.clone()),
            )
            .await?;
            expected_manifests.insert(manifest.object_id, manifest);
        }

        // Spawn lock-free per-path datagram TX (`send_datagram_wait`) & RX pump tasks.
        let mut tx_channels: HashMap<u16, mpsc::Sender<Bytes>> =
            HashMap::with_capacity(active_paths.len());

        let mut pump_handles = tokio::task::JoinSet::new();

        for &(conn_idx, cfg) in &active_paths {
            let pid = cfg.path_id;
            let (ptx, mut prx) = mpsc::channel::<Bytes>(64);
            tx_channels.insert(pid, ptx);

            let c_tx = driver.conns[conn_idx].clone();
            let leg = driver.custody_leg.clone();
            let offsets: HashMap<u32, u32> = if leg.is_some() {
                expected_manifests
                    .iter()
                    .map(|(id, m)| (*id, m.base_linear_cid))
                    .collect()
            } else {
                HashMap::new()
            };
            let (credit_tx, mut credit_rx) =
                tokio::sync::watch::channel((Instant::now(), usize::MAX));
            if let Some(ref hop) = leg {
                let hop = hop.clone();
                let tx = rx_tx.clone();
                pump_handles.spawn(async move {
                    while let Ok(raw) = hop.read_datagram().await {
                        // Only accept advisory telemetry from a relay. In particular
                        // it must never move the end-to-end acknowledgement frontier.
                        if let Ok(WireDatagram::RelayFeedback(fb)) =
                            WireDatagram::decode(raw.clone())
                            && fb.transfer_id == transfer_id
                        {
                            let _ = credit_tx
                                .send((Instant::now(), fb.relay_free_below_80pct as usize));
                            if tx.send((pid, raw)).await.is_err() {
                                break;
                            }
                        }
                    }
                });
            }
            pump_handles.spawn(async move {
                let mut credit = *credit_rx.borrow_and_update();
                let watchdog = c_tx.rtt().saturating_mul(3).max(Duration::from_secs(1));
                while let Some(pkt) = prx.recv().await {
                    if leg.is_some() && credit_rx.has_changed().unwrap_or(false) {
                        credit = *credit_rx.borrow_and_update();
                    }
                    if let Some(hop) = &leg
                        && credit.0.elapsed() < watchdog
                        && credit.1 >= pkt.len()
                        && let Ok(WireDatagram::Data { header, .. }) =
                            WireDatagram::decode(pkt.clone())
                        && header.is_e2e_encrypted()
                        && !header.is_retx()
                        && !header.is_tail_beat()
                        && let Some(base) = offsets.get(&header.object_id)
                    {
                        let mut buf = BytesMut::with_capacity(pkt.len() + 5);
                        buf.put_u8(0xc1);
                        buf.put_u32(base + header.chunk_id);
                        buf.extend_from_slice(&pkt);
                        if matches!(
                            tokio::time::timeout(
                                Duration::from_millis(100),
                                hop.send_datagram_wait(buf.freeze())
                            )
                            .await,
                            Ok(Ok(()))
                        ) {
                            credit.1 -= pkt.len();
                            continue;
                        }
                    }
                    if c_tx.send_datagram_wait(pkt).await.is_err() {
                        break;
                    }
                }
            });

            if driver.pipeline.is_some() {
                continue;
            }
            let c_rx = driver.conns[conn_idx].clone();
            let rx_tx_c = rx_tx.clone();
            pump_handles.spawn(async move {
                while let Ok(pkt) = c_rx.read_datagram().await {
                    if rx_tx_c.send((pid, pkt)).await.is_err() {
                        break;
                    }
                }
            });
        }
        drop(rx_tx);

        // Spawn control stream reader task for CommitAcks & Abort messages.
        let (ctrl_in_tx, mut ctrl_in_rx) = mpsc::channel::<Result<Option<ControlMessage>>>(64);
        pump_handles.spawn(async move {
            loop {
                match read_control_msg(&mut ctrl_rx).await {
                    Ok(Some(msg)) => {
                        if ctrl_in_tx.send(Ok(Some(msg))).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => {
                        let _ = ctrl_in_tx.send(Ok(None)).await;
                        break;
                    }
                    Err(e) => {
                        let _ = ctrl_in_tx.send(Err(e)).await;
                        break;
                    }
                }
            }
        });

        // Single-owner actor loop.
        let mut committed_objects = 0usize;
        let expected_objects = expected_manifests.len();
        let mut pending_tx: Option<(u16, Bytes)> = None;
        let mut wire_bytes_sent = 0u64;
        let mut result: Result<()> = Ok(());

        // Handle 0-chunk transfer fast path while still awaiting CommitAck.
        while committed_objects < expected_objects {
            let now_us = start.elapsed().as_micros() as u64;

            // Sync lock-free CC telemetry bridges.
            for &(conn_idx, cfg) in &active_paths {
                if let Some(bridge) = &driver.cc_bridges[conn_idx] {
                    if let Some(pacer) = sender.pacer(cfg.path_id) {
                        bridge.set_p_clean(pacer.p_clean());
                    }
                    sender.set_delay_target_mode(bridge.is_delay_target_mode());
                }
            }

            while sender.poll_event().is_some() {}
            // Pump ready transmissions while TX channels have room.
            if pending_tx.is_none() {
                loop {
                    if let Some((id, cid)) = sender.next_needed_chunk() {
                        sender.provide_chunk(id, cid, read_spooled_chunk(&mut spool)?)?;
                    }
                    let Some(cmd) = sender.poll_transmit(now_us) else {
                        break;
                    };
                    let (pid, wire) = encode_transmit_cmd(cmd);
                    wire_bytes_sent = wire_bytes_sent.saturating_add(wire.len() as u64);
                    if let Some(tx) = tx_channels.get(&pid) {
                        match tx.try_send(wire) {
                            Ok(()) => {}
                            Err(mpsc::error::TrySendError::Full(pkt)) => {
                                pending_tx = Some((pid, pkt));
                                break;
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                result = Err(QuinnBulkError::Closed);
                                break;
                            }
                        }
                    }
                }
            }
            if result.is_err() {
                break;
            }

            let wait_dur = sender
                .poll_timeout()
                .map(|t| {
                    Duration::from_micros(t.saturating_sub(now_us)).min(Duration::from_millis(15))
                })
                .unwrap_or(Duration::from_millis(15));

            if let Some((pid, pkt)) = pending_tx.take() {
                let tx = tx_channels[&pid].clone();
                tokio::select! {
                    permit = tx.reserve() => {
                        match permit {
                            Ok(p) => p.send(pkt),
                            Err(_) => {
                                result = Err(QuinnBulkError::Closed);
                                break;
                            }
                        }
                    }
                    maybe_dgram = rx_rx.recv() => {
                        pending_tx = Some((pid, pkt));
                        if let Some((pid,raw)) = maybe_dgram {
                            match WireDatagram::decode(raw) {
                                Ok(WireDatagram::Feedback(fb)) => sender.handle_feedback(start.elapsed().as_micros() as u64, &fb),
                                Ok(WireDatagram::RelayFeedback(fb)) if fb.transfer_id == transfer_id => {
                                    // Advisory credit and NACKs never retire E2E replay data.
                                    sender.handle_hop_report(pid, &fb);
                                }
                                _ => {}
                            }
                        } else {
                            result = Err(QuinnBulkError::Closed);
                            break;
                        }
                    }
                    maybe_ctrl = ctrl_in_rx.recv() => {
                        pending_tx = Some((pid, pkt));
                        match driver.handle_sender_ctrl(maybe_ctrl, &mut sender, &mut expected_manifests, &mut committed_objects) {
                            Ok(true) => {}
                            Ok(false) => {
                                result = Err(QuinnBulkError::Closed);
                                break;
                            }
                            Err(e) => {
                                result = Err(e);
                                break;
                            }
                        }
                    }
                }
            } else {
                tokio::select! {
                    _ = tokio::time::sleep(wait_dur) => {}
                    maybe_dgram = rx_rx.recv() => {
                        if let Some((pid,raw)) = maybe_dgram {
                            match WireDatagram::decode(raw) {
                                Ok(WireDatagram::Feedback(fb)) => sender.handle_feedback(start.elapsed().as_micros() as u64, &fb),
                                Ok(WireDatagram::RelayFeedback(fb)) if fb.transfer_id == transfer_id => {
                                    // Advisory credit and NACKs never retire E2E replay data.
                                    sender.handle_hop_report(pid, &fb);
                                }
                                _ => {}
                            }
                        } else {
                            result = Err(QuinnBulkError::Closed);
                            break;
                        }
                    }
                    maybe_ctrl = ctrl_in_rx.recv() => {
                        match driver.handle_sender_ctrl(maybe_ctrl, &mut sender, &mut expected_manifests, &mut committed_objects) {
                            Ok(true) => {}
                            Ok(false) => {
                                result = Err(QuinnBulkError::Closed);
                                break;
                            }
                            Err(e) => {
                                result = Err(e);
                                break;
                            }
                        }
                    }
                }
            }
        }

        // Retire this transfer's pumps. Pipelined sessions keep the shared reader alive.
        drop(tx_channels);
        pump_handles.shutdown().await;
        if result.is_ok() {
            let _ = write_control_msg(
                &mut ctrl_tx,
                &ControlMessage::TransferComplete { transfer_id },
            )
            .await;
            let _ = ctrl_tx.finish();
        }
        result?;

        let elapsed = start.elapsed();
        let s_stats = sender.stats();
        if s_stats.fresh_sent >= 256 {
            for &(idx, cfg) in &active_paths {
                if let Some(pacer) = sender.pacer(cfg.path_id)
                    && !pacer.is_congested(elapsed.as_micros() as u64)
                    && !pacer.in_blackout()
                    && !pacer.is_reliable_underlay()
                {
                    // Average measurements across concurrent lanes. A short
                    // FEC-protected transfer may finish before even one mature
                    // loss sample arrives. Its low NACK count cannot disprove
                    // the measured loss on previous transfers.
                    let measured = pacer.sampled_loss();
                    let protected = s_stats.mds_parities_sent > s_stats.fresh_sent / 12;
                    let sample = (measured.unwrap_or(pacer.p_clean()) * 1_000_000.0) as u32;
                    #[allow(deprecated, reason = "try_update is newer than our Rust 1.88 MSRV")]
                    let _ = driver.path_loss_ppm[idx].fetch_update(
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                        |prior| {
                            let next = if prior == 0 {
                                sample
                            } else if measured.is_none() && protected && sample < prior {
                                prior * 98 / 100
                            } else {
                                (prior * 3 + sample) / 4
                            };
                            Some(next.min(100_000))
                        },
                    );
                }
            }
        }
        let goodput_bps = (total_raw_bytes as f64 * 8.0) / elapsed.as_secs_f64().max(1e-6);
        Ok(TransferStats {
            bytes_transferred: total_raw_bytes,
            wire_bytes: wire_bytes_sent.max(s_stats.wire_bytes_sent),
            goodput_bps,
            retransmits: s_stats.retransmits,
            mds_parities_sent: s_stats.mds_parities_sent,
            ram_drops: 0,
            elapsed,
            used_uni_fallback: false,
        })
    }

    /// Receive an incoming bulk transfer into `sink`, verifying AEAD (if enabled) and BLAKE3,
    /// and issuing end-to-end [`CommitAck`]s over the reliable control bi-stream.
    pub async fn receive_into_sink(&self, sink: &mut dyn BulkSink) -> Result<TransferStats> {
        self.receive(None, sink).await
    }

    /// Receive a specific transfer, independent of QUIC stream arrival order.
    /// Required with [`Self::pipeline`]. IDs must be unique in both directions.
    pub async fn receive_transfer_into_sink(
        &self,
        id: u32,
        sink: &mut dyn BulkSink,
    ) -> Result<TransferStats> {
        self.receive(Some(id), sink).await
    }

    async fn receive(
        &self,
        expected: Option<u32>,
        sink: &mut dyn BulkSink,
    ) -> Result<TransferStats> {
        let start = Instant::now();
        let capacity = if self.pipeline.is_some() {
            (self.config.budget.max_rx_bytes / 2048).clamp(128, 4096)
        } else {
            512
        };
        let (rx_tx, mut rx_rx) = mpsc::channel::<(u16, Bytes)>(capacity);
        let (mut ctrl_tx, mut ctrl_rx, init) = if let Some(pipeline) = &self.pipeline {
            let id = expected.ok_or_else(|| {
                QuinnBulkError::Protocol("pipelined receive requires a transfer ID".into())
            })?;
            let (tx, rx, msg) = pipeline.receiving(id, rx_tx.clone()).await?;
            (tx, rx, Some(msg))
        } else {
            let (tx, mut rx) = self.conns[0].accept_bi().await?;
            let msg = read_control_msg(&mut rx).await?;
            (tx, rx, msg)
        };

        let (transfer_id, object_count, chunk_size, e2e_encrypted, use_uni_fallback) = match init {
            Some(ControlMessage::TransferInit {
                transfer_id,
                object_count,
                chunk_size,
                e2e_encrypted,
                use_uni_fallback,
                ..
            }) => (
                transfer_id,
                object_count as usize,
                usize::from(chunk_size),
                e2e_encrypted,
                use_uni_fallback,
            ),
            other => {
                return Err(QuinnBulkError::Protocol(format!(
                    "expected TransferInit, got {other:?}"
                )));
            }
        };

        if expected.is_some_and(|id| id != transfer_id) {
            return Err(QuinnBulkError::Protocol("wrong transfer ID".into()));
        }
        if !(1..=MAX_OBJECTS).contains(&object_count) || !(256..=16_384).contains(&chunk_size) {
            return Err(QuinnBulkError::Protocol(
                "invalid transfer dimensions".into(),
            ));
        }
        let mut transfer = self.clone();
        if e2e_encrypted && self.e2e_cipher.is_none() {
            transfer = self.for_stream(ctrl_tx.id(), transfer_id)?;
        } else if !e2e_encrypted {
            // Setup may have failed between target registration and dialing hop A-B.
            transfer.custody_leg = None;
        }
        let driver = &transfer;
        if e2e_encrypted != driver.e2e_cipher.is_some()
            || driver
                .e2e_cipher
                .as_ref()
                .is_some_and(|c| c.transfer_id() != transfer_id)
        {
            let _ = write_control_msg(
                &mut ctrl_tx,
                &ControlMessage::Abort {
                    transfer_id,
                    reason: "E2E cipher negotiation mismatch".into(),
                },
            )
            .await;
            let _ = ctrl_tx.finish();
            return Err(QuinnBulkError::Crypto(
                "E2E cipher negotiation mismatch".into(),
            ));
        }

        if let Some(cipher) = &driver.e2e_cipher {
            cipher.begin_receive()?;
        }

        // Read all declared ObjectManifests upfront.
        let mut manifests = Vec::with_capacity(object_count);
        let mut next_chunk = 0u32;
        let mut metadata_bytes = 0usize;
        let mut ids = HashSet::new();
        for _ in 0..object_count {
            match read_control_msg(&mut ctrl_rx).await? {
                Some(ControlMessage::ObjectManifest(m)) => {
                    metadata_bytes = metadata_bytes.saturating_add(
                        m.frames.len() * size_of::<FrameMeta>() + m.deps.len() * size_of::<u32>(),
                    );
                    if metadata_bytes > MAX_CONTROL_FRAME_BYTES
                        || !ids.insert(m.object_id)
                        || m.transfer_id != transfer_id
                        || m.e2e_encrypted != e2e_encrypted
                        || usize::from(m.chunk_size) != chunk_size
                        || m.base_linear_cid != next_chunk
                    {
                        return Err(QuinnBulkError::Protocol(
                            "invalid manifest binding or batch size".into(),
                        ));
                    }
                    validate_frames(&m, &driver.config)?;
                    next_chunk = next_chunk
                        .checked_add(m.total_chunks)
                        .ok_or_else(|| QuinnBulkError::Protocol("batch too large".into()))?;
                    manifests.push(m);
                }
                Some(ControlMessage::Abort { reason, .. }) => {
                    return Err(QuinnBulkError::Aborted(reason));
                }
                other => {
                    return Err(QuinnBulkError::Protocol(format!(
                        "expected ObjectManifest, got {other:?}"
                    )));
                }
            }
        }

        let path_configs: Vec<PathConfig> = driver
            .conns
            .iter()
            .enumerate()
            .map(|(idx, c)| {
                // Each sibling has its own measured RTT after the sidecar handshake.
                // A shared hint must not hide a fast direct leg next to a slow tunnel.
                let rtt_us = (c.rtt().as_micros() as u64).max(10_000);
                PathConfig {
                    path_id: idx as u16,
                    kind: driver.path_kinds[idx],
                    base_rtt_us: rtt_us,
                    initial_bw_bps: None,
                    has_tcp_mux_leg: driver.path_kinds[idx]
                        == oxbulk_core::PathKind::ReliableUnderlayMux,
                }
            })
            .collect();

        let mut receiver = BulkReceiver::new(transfer_id, driver.config.budget, path_configs)?;
        let mut reassemblers: HashMap<u32, ObjectReassembler> =
            HashMap::with_capacity(manifests.len());
        let mut total_raw_bytes = 0u64;
        let mut completed_objects = 0usize;
        let mut commits = CommitQueue::new(&manifests)?;

        for m in &manifests {
            total_raw_bytes = total_raw_bytes.saturating_add(m.total_raw_bytes);
            receiver.register_object(m.clone())?;
            let reasm = ObjectReassembler::new(m.clone());
            if m.total_chunks == 0 {
                for ready in commits.complete(m.clone()) {
                    driver
                        .finalize_object_and_ack(&ready, sink, &mut ctrl_tx)
                        .await?;
                }
                completed_objects += 1;
            } else {
                reassemblers.insert(m.object_id, reasm);
            }
        }

        #[cfg(feature = "zstd")]
        let mut zstd_pipe = ZstdFramePipeline::new(ZstdFrameConfig::with_frame_size(
            256 * 1024,
            driver.config.max_decompressed_frame_bytes,
        ))?;

        let mut wire_bytes_rx = 0u64;

        if use_uni_fallback {
            let overhead = BULK_DATAGRAM_HEADER_LEN
                + if e2e_encrypted {
                    E2E_CHUNK_TAG_BYTES
                } else {
                    0
                };
            let frame_lengths = (overhead + 1)..=(overhead + chunk_size);
            let (chunk_tx, mut chunk_rx) = mpsc::channel::<(BulkDatagramHeader, Bytes)>(256);
            let mut accept_handles = tokio::task::JoinSet::new();
            for conn in &driver.conns {
                if completed_objects == object_count {
                    break;
                }
                let c = conn.clone();
                let tx_outer = chunk_tx.clone();
                let frame_lengths = frame_lengths.clone();
                accept_handles.spawn(async move {
                    let mut readers = tokio::task::JoinSet::new();
                    while let Ok(mut uni) = c.accept_uni().await {
                        while readers.try_join_next().is_some() {}
                        if readers.len() >= 16 {
                            break;
                        }
                        let tx = tx_outer.clone();
                        let frame_lengths = frame_lengths.clone();
                        readers.spawn(async move {
                            let mut len_buf = [0u8; 4];
                            while uni.read_exact(&mut len_buf).await.is_ok() {
                                let frame_len = u32::from_be_bytes(len_buf) as usize;
                                if !frame_lengths.contains(&frame_len) {
                                    break;
                                }
                                let mut raw = vec![0u8; frame_len];
                                if uni.read_exact(&mut raw).await.is_err() {
                                    break;
                                }
                                let Ok(hdr) = BulkDatagramHeader::decode(&raw) else {
                                    break;
                                };
                                let payload = Bytes::from(raw).slice(BULK_DATAGRAM_HEADER_LEN..);
                                if tx.send((hdr, payload)).await.is_err() {
                                    break;
                                }
                            }
                        });
                    }
                });
            }
            drop(chunk_tx);

            while completed_objects < object_count {
                let (hdr, payload) = tokio::select! {
                    _ = ctrl_rx.read_chunk(1, true) => return Err(QuinnBulkError::Closed),
                    packet = chunk_rx.recv() => packet.ok_or(QuinnBulkError::Closed)?,
                };
                wire_bytes_rx = wire_bytes_rx
                    .saturating_add((4 + BULK_DATAGRAM_HEADER_LEN + payload.len()) as u64);
                let now_us = start.elapsed().as_micros() as u64;
                if receiver.handle_datagram(now_us, 0, &hdr, None, payload, false)?
                    == RxHandleOutcome::RamFull
                {
                    return Err(QuinnBulkError::Protocol(
                        "uni-stream reassembly exceeds memory budget".into(),
                    ));
                }

                while let Some(dc) = receiver.poll_delivered() {
                    let process_res = driver.process_delivered_chunk(
                        dc,
                        &mut reassemblers,
                        sink,
                        #[cfg(feature = "zstd")]
                        &mut zstd_pipe,
                    );
                    match process_res {
                        Ok(Some(done_manifest)) => {
                            completed_objects += 1;
                            if completed_objects == object_count {
                                accept_handles.shutdown().await;
                            }
                            for ready in commits.complete(done_manifest) {
                                driver
                                    .finalize_object_and_ack(&ready, sink, &mut ctrl_tx)
                                    .await?;
                            }
                        }
                        Ok(None) => {}
                        Err(e) => {
                            let _ = write_control_msg(
                                &mut ctrl_tx,
                                &ControlMessage::Abort {
                                    transfer_id,
                                    reason: e.to_string(),
                                },
                            )
                            .await;
                            let _ = ctrl_tx.finish();
                            accept_handles.shutdown().await;
                            return Err(e);
                        }
                    }
                }
            }

            accept_handles.shutdown().await;
        } else {
            // DATAGRAM mode receive loop across 1..N sibling connections.
            let mut tx_channels: Vec<(u16, mpsc::Sender<Bytes>)> =
                Vec::with_capacity(driver.conns.len());

            let mut pump_handles = tokio::task::JoinSet::new();

            for (idx, conn) in driver.conns.iter().enumerate() {
                if completed_objects == object_count {
                    break;
                }
                if conn.max_datagram_size().is_none() {
                    continue;
                }
                let pid = idx as u16;
                let (ptx, mut prx) = mpsc::channel::<Bytes>(64);
                tx_channels.push((pid, ptx));

                let c_tx = conn.clone();
                let leg = driver.custody_leg.clone();
                if let (Some(hop), Some(cipher)) = (leg.clone(), driver.e2e_cipher.clone()) {
                    let ingress = rx_tx.clone();
                    let mut decoder = crate::custody::Decoder::new(
                        cipher,
                        &manifests,
                        driver.config.budget.max_rx_bytes,
                    );
                    pump_handles.spawn(async move {
                        while let Ok(raw) = hop.read_datagram().await {
                            let Some(packets) = decoder.admit(raw) else {
                                hop.close(1u32.into(), b"invalid custody payload");
                                break;
                            };
                            for raw in packets {
                                if ingress.send((pid, raw)).await.is_err() {
                                    return;
                                }
                            }
                        }
                    });
                }
                pump_handles.spawn(async move {
                    while let Some(pkt) = prx.recv().await {
                        if let Some(hop) = &leg {
                            let _ = hop.send_datagram(pkt.clone());
                        }
                        if c_tx.send_datagram_wait(pkt).await.is_err() {
                            break;
                        }
                    }
                });

                if driver.pipeline.is_some() {
                    continue;
                }
                let c_rx = conn.clone();
                let rx_tx_c = rx_tx.clone();
                pump_handles.spawn(async move {
                    while let Ok(pkt) = c_rx.read_datagram().await {
                        if rx_tx_c.send((pid, pkt)).await.is_err() {
                            break;
                        }
                    }
                });
            }
            drop(rx_tx);

            let fb_ms = ((driver.config.rtt_hint.as_millis() as u64) / 10).clamp(10, 30);
            let mut fb_tick = tokio::time::interval(Duration::from_millis(fb_ms));
            fb_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            let mut loop_err: Option<QuinnBulkError> = None;

            while completed_objects < object_count {
                tokio::select! {
                    _ = ctrl_rx.read_chunk(1, true) => return Err(QuinnBulkError::Closed),
                    maybe_pkt = rx_rx.recv() => {
                        let Some((pid, raw)) = maybe_pkt else {
                            loop_err = Some(QuinnBulkError::Closed);
                            break;
                        };
                        wire_bytes_rx = wire_bytes_rx.saturating_add(raw.len() as u64);
                        let now_us = start.elapsed().as_micros() as u64;
                        let Ok(dgram) = WireDatagram::decode(raw) else {
                            continue;
                        };
                        match dgram {
                            WireDatagram::Data { header, payload } => {
                                let _ = receiver.handle_datagram(now_us, pid, &header, None, payload, false);
                            }
                            WireDatagram::Parity { header, sub, payload } => {
                                let _ = receiver.handle_datagram(now_us, pid, &header, Some(sub), payload, false);
                            }
                            WireDatagram::GenDescriptor(desc) => {
                                let _ = receiver.handle_gen_descriptor(now_us, desc);
                            }
                            WireDatagram::Probe { header } => {
                                if let Ok(RxHandleOutcome::ProbeAckNeeded) =
                                    receiver.handle_datagram(now_us, pid, &header, None, Bytes::new(), false)
                                    && let Ok(fb) = receiver.build_feedback(now_us, pid) {
                                        let enc = encode_feedback(fb);
                                        if let Some((_, tx)) = tx_channels.iter().find(|(id, _)| *id == pid) {
                                            let _ = tx.try_send(enc.clone());
                                            let _ = tx.try_send(enc);
                                        }
                                    }
                            }
                            _ => {}
                        }

                        while receiver.poll_event().is_some() {}
                        while let Some(dc) = receiver.poll_delivered() {
                            match driver.process_delivered_chunk(
                                dc,
                                &mut reassemblers,
                                sink,
                                #[cfg(feature = "zstd")]
                                &mut zstd_pipe,
                            ) {
                                Ok(Some(done_manifest)) => {
                                    completed_objects += 1;
                                    if completed_objects == object_count {
                                        // Completion ACK permits immediate reuse, including
                                        // reverse-direction data on this connection.
                                        pump_handles.shutdown().await;
                                    }
                                    for ready in commits.complete(done_manifest) {
                                        if let Err(e) = driver.finalize_object_and_ack(&ready, sink, &mut ctrl_tx).await {
                                            loop_err = Some(e);
                                            break;
                                        }
                                    }
                                }
                                Ok(None) => {}
                                Err(e) => {
                                    let _ = write_control_msg(
                                        &mut ctrl_tx,
                                        &ControlMessage::Abort {
                                            transfer_id,
                                            reason: e.to_string(),
                                        },
                                    ).await;
                                    loop_err = Some(e);
                                    break;
                                }
                            }
                        }
                        if loop_err.is_some() {
                            break;
                        }
                    }
                    _ = fb_tick.tick() => {
                        let now_us = start.elapsed().as_micros() as u64;
                        for (pid, tx) in &tx_channels {
                            if let Ok(fb) = receiver.build_feedback(now_us, *pid) {
                                let copies = if !fb.nacks.is_empty() || fb.all_done { 2 } else { 1 };
                                let enc = encode_feedback(fb);
                                for _ in 0..copies {
                                    let _ = tx.try_send(enc.clone());
                                }
                            }
                        }
                    }
                }
            }

            drop(tx_channels);
            pump_handles.shutdown().await;
            if let Some(e) = loop_err {
                return Err(e);
            }
        }

        let _ = ctrl_tx.finish();
        // The atomic commit is complete locally. Drain only this transfer's
        // reliable stream in the background so the next SFTP request does not
        // pay another WAN RTT. The shared router lives until the final driver drops.
        let drain_timeout =
            (driver.rtt() * 8).clamp(Duration::from_secs(2), Duration::from_secs(30));
        tokio::spawn(async move {
            let _ = tokio::time::timeout(drain_timeout, ctrl_rx.read_to_end(16)).await;
        });

        if completed_objects < object_count {
            return Err(QuinnBulkError::Closed);
        }

        let elapsed = start.elapsed();
        let rx_stats = receiver.stats();
        let goodput_bps = (total_raw_bytes as f64 * 8.0) / elapsed.as_secs_f64().max(1e-6);
        Ok(TransferStats {
            bytes_transferred: total_raw_bytes,
            wire_bytes: wire_bytes_rx,
            goodput_bps,
            retransmits: 0,
            mds_parities_sent: 0,
            ram_drops: rx_stats.ram_full_drops,
            elapsed,
            used_uni_fallback: use_uni_fallback,
        })
    }

    async fn send_via_uni_fallback(
        &self,
        transfer_id: u32,
        start: Instant,
        total_raw_bytes: u64,
        (prepared, mut spool): (Vec<BulkObjectSpec>, BufReader<SpooledTempFile>),
        mut ctrl_tx: quinn::SendStream,
        mut ctrl_rx: quinn::RecvStream,
    ) -> Result<TransferStats> {
        let mut expected_manifests: HashMap<u32, ObjectManifest> =
            HashMap::with_capacity(prepared.len());
        let mut ordered_objects = Vec::with_capacity(prepared.len());
        let mut base_linear = 0u32;

        for spec in prepared {
            let manifest = ObjectManifest {
                transfer_id,
                object_id: spec.object_id,
                base_linear_cid: base_linear,
                total_raw_bytes: spec.total_raw_bytes,
                total_wire_bytes: spec.total_wire_bytes,
                chunk_size: spec.chunk_size as u16,
                total_chunks: spec.total_chunks,
                frame_chunks: spec.frame_chunks.max(1),
                compression: spec.compression,
                delivery_mode: spec.delivery_mode,
                e2e_encrypted: spec.e2e_encrypted,
                priority: spec.priority,
                deps: spec.deps,
                blake3_hash: spec.blake3_hash,
                frames: spec.frames,
            };
            base_linear = base_linear.saturating_add(manifest.total_chunks);
            write_control_msg(
                &mut ctrl_tx,
                &ControlMessage::ObjectManifest(manifest.clone()),
            )
            .await?;
            let mut flags = 0u8;
            if matches!(manifest.compression, ObjectCompression::ZstdFrames { .. }) {
                flags |= FLAG_IS_COMPRESSED_FRAME;
            }
            if manifest.e2e_encrypted {
                flags |= FLAG_IS_E2E_ENCRYPTED;
            }
            ordered_objects.push((manifest.object_id, manifest.total_chunks, flags));
            expected_manifests.insert(manifest.object_id, manifest);
        }

        // Open K parallel unidirectional QUIC streams (default K = 4) and stripe chunks across them.
        let k = self.config.fallback_uni_streams.clamp(1, 16);
        let mut streams = Vec::with_capacity(k);
        for i in 0..k {
            let conn = &self.conns[i % self.conns.len()];
            streams.push(conn.open_uni().await?);
        }

        let mut channels = Vec::with_capacity(k);
        let mut writers = tokio::task::JoinSet::new();
        for mut stream in streams {
            let (tx, mut rx) = mpsc::channel::<Bytes>(8);
            channels.push(tx);
            writers.spawn(async move {
                while let Some(frame) = rx.recv().await {
                    stream.write_all(&frame).await?;
                }
                stream.finish().map_err(|_| QuinnBulkError::Closed)
            });
        }
        let mut wire_bytes = 0u64;
        let mut stripe = 0;
        for (object_id, count, flags) in ordered_objects {
            for chunk_id in 0..count {
                let payload = read_spooled_chunk(&mut spool)?;
                let hdr = BulkDatagramHeader {
                    transfer_id,
                    object_id,
                    chunk_id,
                    path_tx_seq: chunk_id + 1,
                    send_time_us: start.elapsed().as_micros() as u32,
                    flags,
                    gen_id: 0,
                    reserved: 0,
                };
                let frame_len = BULK_DATAGRAM_HEADER_LEN + payload.len();
                let mut buf = BytesMut::with_capacity(4 + frame_len);
                buf.put_u32(frame_len as u32);
                buf.put_slice(&hdr.to_bytes());
                buf.put_slice(&payload);
                wire_bytes = wire_bytes.saturating_add(buf.len() as u64);
                channels[stripe]
                    .send(buf.freeze())
                    .await
                    .map_err(|_| QuinnBulkError::Closed)?;
                stripe = (stripe + 1) % k;
            }
        }
        drop(channels);
        while let Some(result) = writers.join_next().await {
            result.map_err(|_| QuinnBulkError::Closed)??;
        }

        // Await CommitAcks for every declared object.
        while !expected_manifests.is_empty() {
            match read_control_msg(&mut ctrl_rx).await? {
                Some(ControlMessage::CommitAck(ack)) => {
                    self.verify_commit_ack(&ack, &expected_manifests)?;
                    expected_manifests.remove(&ack.object_id);
                }
                Some(ControlMessage::Abort { reason, .. }) => {
                    return Err(QuinnBulkError::Aborted(reason));
                }
                Some(_) => {}
                None => return Err(QuinnBulkError::Closed),
            }
        }

        let _ = write_control_msg(
            &mut ctrl_tx,
            &ControlMessage::TransferComplete { transfer_id },
        )
        .await;
        let _ = ctrl_tx.finish();

        let elapsed = start.elapsed();
        let goodput_bps = (total_raw_bytes as f64 * 8.0) / elapsed.as_secs_f64().max(1e-6);
        Ok(TransferStats {
            bytes_transferred: total_raw_bytes,
            wire_bytes,
            goodput_bps,
            retransmits: 0,
            mds_parities_sent: 0,
            ram_drops: 0,
            elapsed,
            used_uni_fallback: true,
        })
    }

    fn prepare_source(
        &self,
        spool: &mut impl Write,
        source: &mut dyn BulkSource,
        obj_id: u32,
        chunk_size: usize,
        e2e_encrypted: bool,
    ) -> Result<BulkObjectSpec> {
        let total_raw_bytes = source.total_len();
        let frame_raw_bytes = match self.config.compression {
            ObjectCompression::Raw => 256 * 1024usize,
            ObjectCompression::ZstdFrames { frame_raw_bytes } => {
                (frame_raw_bytes as usize).clamp(16 * 1024, 1024 * 1024)
            }
        };

        // Each frame must fit the peer credit window including AEAD tags.
        let frame_raw_bytes = frame_raw_bytes
            .min(self.config.max_decompressed_frame_bytes)
            .min(self.config.budget.max_rx_bytes / 2);
        if frame_raw_bytes == 0
            || self.config.budget.max_tx_bytes < chunk_size + E2E_CHUNK_TAG_BYTES
        {
            return Err(QuinnBulkError::Protocol(
                "insufficient transfer budget".into(),
            ));
        }
        #[cfg(feature = "zstd")]
        let mut zstd_pipe = if matches!(
            self.config.compression,
            ObjectCompression::ZstdFrames { .. }
        ) {
            Some(ZstdFramePipeline::new(ZstdFrameConfig::with_frame_size(
                frame_raw_bytes,
                self.config.max_decompressed_frame_bytes,
            ))?)
        } else {
            None
        };

        let mut whole_hasher = blake3::Hasher::new();
        let mut frames: Vec<FrameMeta> = Vec::new();
        let mut total_chunks = 0u32;
        let mut total_wire_bytes = 0u64;
        let mut offset = 0u64;

        while offset < total_raw_bytes {
            let take = ((total_raw_bytes - offset) as usize).min(frame_raw_bytes);
            let raw_slice = source.read_at(offset, take)?;
            if raw_slice.len() != take {
                return Err(QuinnBulkError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "BulkSource returned fewer bytes than declared total_len",
                )));
            }
            whole_hasher.update(&raw_slice);
            let frame_blake3 = *blake3::hash(&raw_slice).as_bytes();

            let (is_compressed, frame_payload) = {
                #[cfg(feature = "zstd")]
                if let Some(pipe) = &mut zstd_pipe {
                    let cf = pipe.compress_frame(&raw_slice)?;
                    (cf.is_compressed, cf.payload)
                } else {
                    (false, raw_slice)
                }
                #[cfg(not(feature = "zstd"))]
                {
                    (false, raw_slice)
                }
            };

            let start_chunk = total_chunks;
            let wire_len = frame_payload.len();
            total_wire_bytes = total_wire_bytes.saturating_add(wire_len as u64);

            let mut c_off = 0usize;
            while c_off < wire_len {
                let c_end = (c_off + chunk_size).min(wire_len);
                let plain_chunk = frame_payload.slice(c_off..c_end);
                let local_cid = total_chunks;
                let wire_chunk = if let Some(cipher) = &self.e2e_cipher {
                    let mut flags = FLAG_IS_E2E_ENCRYPTED;
                    if is_compressed {
                        flags |= FLAG_IS_COMPRESSED_FRAME;
                    }
                    cipher.seal_chunk(
                        obj_id,
                        local_cid,
                        plain_chunk.len() as u32,
                        flags,
                        &plain_chunk,
                    )?
                } else {
                    plain_chunk
                };
                total_chunks = total_chunks
                    .checked_add(1)
                    .ok_or_else(|| QuinnBulkError::Protocol("chunk count overflow".into()))?;
                spool.write_all(&(wire_chunk.len() as u16).to_be_bytes())?;
                spool.write_all(&wire_chunk)?;
                c_off = c_end;
            }
            let chunk_count = total_chunks - start_chunk;
            frames.push(FrameMeta {
                raw_offset: offset,
                raw_len: take as u32,
                wire_len: wire_len as u32,
                start_chunk,
                chunk_count,
                is_compressed,
                frame_blake3,
            });
            offset = offset.saturating_add(take as u64);
        }

        let frame_chunks = frame_raw_bytes.div_ceil(chunk_size).max(1) as u32;
        let blake3_hash = *whole_hasher.finalize().as_bytes();

        let spec = BulkObjectSpec {
            object_id: obj_id,
            total_raw_bytes,
            total_wire_bytes,
            chunk_size,
            total_chunks,
            frame_chunks,
            compression: self.config.compression,
            delivery_mode: ObjectDeliveryMode::IndependentFrames,
            e2e_encrypted,
            priority: source.priority(),
            deps: source.deps().to_vec(),
            blake3_hash,
            frames,
        };
        Ok(spec)
    }

    fn process_delivered_chunk(
        &self,
        dc: DeliveredChunk,
        reassemblers: &mut HashMap<u32, ObjectReassembler>,
        sink: &mut dyn BulkSink,
        #[cfg(feature = "zstd")] zstd_pipe: &mut ZstdFramePipeline,
    ) -> Result<Option<ObjectManifest>> {
        let Some(reasm) = reassemblers.get_mut(&dc.object_id) else {
            return Ok(None);
        };
        let Some((frame_idx, frame_meta)) = reasm.find_frame(dc.chunk_id) else {
            return Err(QuinnBulkError::Protocol(format!(
                "delivered chunk {} out of manifest frame bounds for object {}",
                dc.chunk_id, dc.object_id
            )));
        };

        // Decrypt chunk via E2eChunkCipher if E2E encryption is active (catches any relay/wire tamper!).
        let plain_bytes = if reasm.manifest.e2e_encrypted {
            let cipher = self.e2e_cipher.as_ref().ok_or_else(|| {
                QuinnBulkError::Crypto("missing E2E cipher for encrypted object".into())
            })?;
            let expected_plain_len = reasm.expected_plain_chunk_len(&frame_meta, dc.chunk_id);
            let mut flags = FLAG_IS_E2E_ENCRYPTED;
            if frame_meta.is_compressed {
                flags |= FLAG_IS_COMPRESSED_FRAME;
            }
            let dec = cipher.decrypt_chunk(
                dc.object_id,
                dc.chunk_id,
                expected_plain_len as u32,
                flags,
                &dc.payload,
            )?;
            Bytes::from(dec)
        } else {
            dc.payload
        };

        let frame_chunks = reasm.pending_frames.entry(frame_idx).or_default();
        frame_chunks.insert(dc.chunk_id, plain_bytes);

        if frame_chunks.len() == frame_meta.chunk_count as usize {
            let completed = reasm.pending_frames.remove(&frame_idx).unwrap();
            let mut assembled = Vec::with_capacity(frame_meta.wire_len as usize);
            for cid in frame_meta.start_chunk..(frame_meta.start_chunk + frame_meta.chunk_count) {
                if let Some(b) = completed.get(&cid) {
                    assembled.extend_from_slice(b);
                }
            }

            let raw_frame = if frame_meta.is_compressed {
                #[cfg(feature = "zstd")]
                {
                    zstd_pipe.decompress_frame(&assembled, true)?
                }
                #[cfg(not(feature = "zstd"))]
                {
                    return Err(QuinnBulkError::Protocol(
                        "received zstd-compressed frame without zstd feature enabled".into(),
                    ));
                }
            } else {
                assembled
            };

            if raw_frame.len() != frame_meta.raw_len as usize {
                return Err(QuinnBulkError::Protocol(format!(
                    "decompressed frame len {} != expected {}",
                    raw_frame.len(),
                    frame_meta.raw_len
                )));
            }
            let got_frame_hash = *blake3::hash(&raw_frame).as_bytes();
            if got_frame_hash != frame_meta.frame_blake3 {
                return Err(QuinnBulkError::IntegrityMismatch {
                    object_id: dc.object_id,
                    expected: hex_bytes(&frame_meta.frame_blake3),
                    actual: hex_bytes(&got_frame_hash),
                });
            }

            sink.write_at(dc.object_id, frame_meta.raw_offset, &raw_frame)?;
            reasm.completed_frames += 1;

            if reasm.completed_frames == reasm.manifest.frames.len() {
                let done = reassemblers.remove(&dc.object_id).unwrap();
                return Ok(Some(done.manifest));
            }
        }
        Ok(None)
    }

    async fn finalize_object_and_ack(
        &self,
        manifest: &ObjectManifest,
        sink: &mut dyn BulkSink,
        ctrl_tx: &mut quinn::SendStream,
    ) -> Result<()> {
        let verified = match sink.verify_blake3(manifest.object_id)? {
            Some(h) => {
                if h != manifest.blake3_hash {
                    let ack = CommitAck {
                        transfer_id: manifest.transfer_id,
                        object_id: manifest.object_id,
                        ok: false,
                        bytes_committed: 0,
                        verified_blake3: h,
                        e2e_mac: None,
                        error_code: 1,
                    };
                    let _ = write_control_msg(ctrl_tx, &ControlMessage::CommitAck(ack)).await;
                    return Err(QuinnBulkError::IntegrityMismatch {
                        object_id: manifest.object_id,
                        expected: hex_bytes(&manifest.blake3_hash),
                        actual: hex_bytes(&h),
                    });
                }
                h
            }
            None => {
                return Err(QuinnBulkError::Protocol(
                    "sink did not verify whole-object BLAKE3".into(),
                ));
            }
        };

        sink.finish_object(manifest.object_id, verified, manifest.total_raw_bytes)?;

        let e2e_mac = self
            .e2e_cipher
            .as_ref()
            .map(|c| c.compute_commit_mac(manifest.object_id, &verified, manifest.total_raw_bytes));

        let ack = CommitAck {
            transfer_id: manifest.transfer_id,
            object_id: manifest.object_id,
            ok: true,
            bytes_committed: manifest.total_raw_bytes,
            verified_blake3: verified,
            e2e_mac,
            error_code: 0,
        };
        write_control_msg(ctrl_tx, &ControlMessage::CommitAck(ack)).await?;
        Ok(())
    }

    fn handle_sender_ctrl(
        &self,
        msg: Option<Result<Option<ControlMessage>>>,
        sender: &mut BulkSender,
        expected: &mut HashMap<u32, ObjectManifest>,
        committed_objects: &mut usize,
    ) -> Result<bool> {
        match msg {
            Some(Ok(Some(ControlMessage::CommitAck(ack)))) => {
                self.verify_commit_ack(&ack, expected)?;
                expected.remove(&ack.object_id);
                sender.handle_commit_ack(&ack);
                *committed_objects += 1;
                Ok(true)
            }
            Some(Ok(Some(ControlMessage::Abort { reason, .. }))) => {
                Err(QuinnBulkError::Aborted(reason))
            }
            Some(Ok(Some(_))) => Ok(true),
            Some(Ok(None)) | None => Ok(false),
            Some(Err(e)) => Err(e),
        }
    }

    fn verify_commit_ack(
        &self,
        ack: &CommitAck,
        expected: &HashMap<u32, ObjectManifest>,
    ) -> Result<()> {
        let Some(manifest) = expected.get(&ack.object_id) else {
            return Err(QuinnBulkError::Protocol(format!(
                "CommitAck for unknown object_id {}",
                ack.object_id
            )));
        };
        if ack.transfer_id != manifest.transfer_id
            || (ack.ok
                && (ack.bytes_committed != manifest.total_raw_bytes
                    || ack.error_code != 0
                    || ack.e2e_mac.is_some() != manifest.e2e_encrypted))
        {
            return Err(QuinnBulkError::Protocol(
                "CommitAck transfer or byte count mismatch".into(),
            ));
        }
        if !ack.ok {
            return Err(QuinnBulkError::Aborted(format!(
                "receiver rejected commit for object {} (code {})",
                ack.object_id, ack.error_code
            )));
        }
        if ack.verified_blake3 != manifest.blake3_hash {
            return Err(QuinnBulkError::IntegrityMismatch {
                object_id: ack.object_id,
                expected: hex_bytes(&manifest.blake3_hash),
                actual: hex_bytes(&ack.verified_blake3),
            });
        }
        if let Some(cipher) = &self.e2e_cipher {
            let Some(mac) = &ack.e2e_mac else {
                return Err(QuinnBulkError::Crypto(
                    "CommitAck missing required E2E MAC".into(),
                ));
            };
            if !cipher.verify_commit_mac(
                ack.object_id,
                &ack.verified_blake3,
                ack.bytes_committed,
                mac,
            ) {
                return Err(QuinnBulkError::Crypto(
                    "CommitAck E2E MAC verification failed".into(),
                ));
            }
        }
        Ok(())
    }
}

/// Objects can finish reassembly out of order. Make their commits visible in
/// dependency order, releasing independent objects without waiting for a batch.
struct CommitQueue {
    uncommitted: HashMap<u32, usize>,
    dependents: HashMap<u32, Vec<u32>>,
    waiting: HashMap<u32, ObjectManifest>,
}

impl CommitQueue {
    fn new(manifests: &[ObjectManifest]) -> Result<Self> {
        let uncommitted: HashMap<_, _> = manifests
            .iter()
            .map(|m| (m.object_id, m.deps.len()))
            .collect();
        let mut dependents: HashMap<u32, Vec<u32>> = HashMap::new();
        for m in manifests {
            for dep in &m.deps {
                dependents.entry(*dep).or_default().push(m.object_id);
            }
        }
        // Validate the graph before the first sink operation. A missing dependency
        // leaves its dependent unresolved, just like a cycle.
        let mut counts = uncommitted.clone();
        let mut todo: Vec<_> = counts
            .iter()
            .filter_map(|(&k, &n)| (n == 0).then_some(k))
            .collect();
        let mut seen = 0;
        while let Some(id) = todo.pop() {
            seen += 1;
            for child in dependents.get(&id).into_iter().flatten() {
                if let Some(n) = counts.get_mut(child) {
                    *n -= 1;
                    if *n == 0 {
                        todo.push(*child);
                    }
                }
            }
        }
        if seen != manifests.len() {
            return Err(QuinnBulkError::Protocol(
                "missing or cyclic object dependency".into(),
            ));
        }
        Ok(Self {
            uncommitted,
            dependents,
            waiting: HashMap::new(),
        })
    }

    fn complete(&mut self, manifest: ObjectManifest) -> Vec<ObjectManifest> {
        if self.uncommitted[&manifest.object_id] != 0 {
            self.waiting.insert(manifest.object_id, manifest);
            return Vec::new();
        }
        let mut ready = vec![manifest];
        let mut i = 0;
        while i < ready.len() {
            for child in self
                .dependents
                .remove(&ready[i].object_id)
                .into_iter()
                .flatten()
            {
                if let Some(n) = self.uncommitted.get_mut(&child) {
                    *n -= 1;
                    if *n == 0
                        && let Some(m) = self.waiting.remove(&child)
                    {
                        ready.push(m);
                    }
                }
            }
            i += 1;
        }
        ready
    }
}

struct ObjectReassembler {
    manifest: ObjectManifest,
    pending_frames: HashMap<usize, BTreeMap<u32, Bytes>>,
    completed_frames: usize,
}

impl ObjectReassembler {
    fn new(manifest: ObjectManifest) -> Self {
        Self {
            manifest,
            pending_frames: HashMap::new(),
            completed_frames: 0,
        }
    }

    fn find_frame(&self, local_cid: u32) -> Option<(usize, FrameMeta)> {
        let idx = self
            .manifest
            .frames
            .binary_search_by(|f| {
                if local_cid < f.start_chunk {
                    std::cmp::Ordering::Greater
                } else if local_cid >= f.start_chunk + f.chunk_count {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .ok()?;
        Some((idx, self.manifest.frames[idx].clone()))
    }

    fn expected_plain_chunk_len(&self, frame: &FrameMeta, local_cid: u32) -> usize {
        let cs = usize::from(self.manifest.chunk_size);
        let idx_in_frame = (local_cid - frame.start_chunk) as usize;
        if idx_in_frame + 1 < frame.chunk_count as usize {
            cs
        } else {
            let rem = (frame.wire_len as usize) % cs;
            if rem == 0 && frame.wire_len > 0 {
                cs
            } else {
                rem
            }
        }
    }
}

fn encode_transmit_cmd(cmd: TransmitCmd) -> (u16, Bytes) {
    match cmd {
        TransmitCmd::SendChunk {
            path_id,
            header,
            payload,
        } => (path_id, WireDatagram::Data { header, payload }.encode()),
        TransmitCmd::SendParity {
            path_id,
            header,
            sub,
            payload,
        } => (
            path_id,
            WireDatagram::Parity {
                header,
                sub,
                payload,
            }
            .encode(),
        ),
        TransmitCmd::SendGenDescriptor {
            path_id,
            descriptor,
        } => (path_id, WireDatagram::GenDescriptor(descriptor).encode()),
        TransmitCmd::SendProbe { path_id, header } => {
            (path_id, WireDatagram::Probe { header }.encode())
        }
    }
}

async fn write_control_msg(tx: &mut quinn::SendStream, msg: &ControlMessage) -> Result<()> {
    let frame = msg.encode_frame();
    tx.write_all(&frame).await?;
    Ok(())
}

async fn read_control_msg(rx: &mut quinn::RecvStream) -> Result<Option<ControlMessage>> {
    let mut len_buf = [0u8; 4];
    match rx.read_exact(&mut len_buf).await {
        Ok(()) => {}
        Err(quinn::ReadExactError::FinishedEarly(0)) => return Ok(None),
        Err(e) => return Err(QuinnBulkError::ReadExact(e)),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_CONTROL_FRAME_BYTES {
        return Err(QuinnBulkError::Protocol(format!(
            "control message length {len} exceeds {MAX_CONTROL_FRAME_BYTES}"
        )));
    }
    let mut body = vec![0u8; len];
    rx.read_exact(&mut body).await?;
    Ok(Some(ControlMessage::decode_body(&body)?))
}

/// Validate lengths and offsets before allocation, decompression or writes to a caller's sink.
fn validate_frames(manifest: &ObjectManifest, config: &BulkConfig) -> Result<()> {
    let bad = || QuinnBulkError::Protocol("inconsistent object frame layout".into());
    let mut raw = 0u64;
    let mut wire = 0u64;
    let mut chunks = 0u32;
    if manifest.delivery_mode != ObjectDeliveryMode::IndependentFrames || manifest.chunk_size == 0 {
        return Err(bad());
    }
    if manifest.total_raw_bytes == 0 && manifest.blake3_hash != *blake3::hash(&[]).as_bytes() {
        return Err(bad());
    }
    for f in &manifest.frames {
        if f.raw_offset != raw
            || f.start_chunk != chunks
            || f.raw_len == 0
            || f.wire_len == 0
            || f.raw_len as usize > config.max_decompressed_frame_bytes
            || f.wire_len > f.raw_len
            || (!f.is_compressed && f.wire_len != f.raw_len)
            || (f.is_compressed && matches!(manifest.compression, ObjectCompression::Raw))
            || f.chunk_count != f.wire_len.div_ceil(u32::from(manifest.chunk_size))
        {
            return Err(bad());
        }
        let tag_bytes = if manifest.e2e_encrypted {
            E2E_CHUNK_TAG_BYTES
        } else {
            0
        };
        if f.wire_len as usize + tag_bytes * f.chunk_count as usize > config.budget.max_rx_bytes {
            return Err(QuinnBulkError::Protocol(
                "frame exceeds reassembly budget".into(),
            ));
        }
        raw += u64::from(f.raw_len);
        wire += u64::from(f.wire_len);
        chunks = chunks.checked_add(f.chunk_count).ok_or_else(bad)?;
    }
    if (raw, wire, chunks)
        != (
            manifest.total_raw_bytes,
            manifest.total_wire_bytes,
            manifest.total_chunks,
        )
    {
        return Err(bad());
    }
    Ok(())
}

// Fragmented ACK ranges at high loss can exceed one QUIC DATAGRAM. Keep
// reporting the earliest holes and SACKs until they close. Avoid losing the
// feedback task entirely to SendDatagramError::TooLarge on the first spike.
fn encode_feedback(mut fb: oxbulk_core::BulkFeedback) -> Bytes {
    loop {
        let packet = WireDatagram::Feedback(fb);
        let wire = packet.encode();
        if wire.len() <= 1088 {
            return wire;
        }
        let WireDatagram::Feedback(snapshot) = packet else {
            return wire;
        };
        fb = snapshot;
        fb.sack_ranges.truncate(fb.sack_ranges.len() / 2);
        fb.nacks.truncate(fb.nacks.len() / 2);
    }
}

fn read_spooled_chunk(spool: &mut impl Read) -> std::io::Result<Bytes> {
    let mut len = [0; 2];
    spool.read_exact(&mut len)?;
    let mut chunk = vec![0; usize::from(u16::from_be_bytes(len))];
    spool.read_exact(&mut chunk)?;
    Ok(Bytes::from(chunk))
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    fn empty(id: u32, deps: Vec<u32>) -> ObjectManifest {
        ObjectManifest {
            transfer_id: 1,
            object_id: id,
            base_linear_cid: 0,
            total_raw_bytes: 0,
            total_wire_bytes: 0,
            chunk_size: 1024,
            total_chunks: 0,
            frame_chunks: 1,
            compression: ObjectCompression::Raw,
            delivery_mode: ObjectDeliveryMode::IndependentFrames,
            e2e_encrypted: false,
            priority: 0,
            deps,
            blake3_hash: *blake3::hash(&[]).as_bytes(),
            frames: Vec::new(),
        }
    }

    #[test]
    fn empty_manifest_requires_empty_digest() {
        let mut object = empty(1, vec![]);
        object.blake3_hash = [0; 32];
        assert!(validate_frames(&object, &BulkConfig::default()).is_err());
    }

    #[test]
    fn commits_follow_dag_even_for_early_empty_objects() {
        let objects = [empty(4, vec![1, 2]), empty(1, vec![2]), empty(2, vec![])];
        let mut queue = CommitQueue::new(&objects).unwrap();
        assert!(queue.complete(objects[0].clone()).is_empty());
        assert!(queue.complete(objects[1].clone()).is_empty());
        let order: Vec<_> = queue
            .complete(objects[2].clone())
            .into_iter()
            .map(|m| m.object_id)
            .collect();
        assert_eq!(order, [2, 1, 4]);
        assert!(CommitQueue::new(&[empty(0, vec![1])]).is_err());
        assert!(CommitQueue::new(&[empty(0, vec![1]), empty(1, vec![0])]).is_err());
    }

    #[test]
    fn malformed_frame_offsets_rejected_before_sink_allocation() {
        let mut obj = empty(0, vec![]);
        obj.total_raw_bytes = 16;
        obj.total_wire_bytes = 16;
        obj.total_chunks = 1;
        obj.frames.push(FrameMeta {
            raw_offset: u64::MAX,
            raw_len: 16,
            wire_len: 16,
            start_chunk: 0,
            chunk_count: 1,
            is_compressed: false,
            frame_blake3: [0; 32],
        });
        assert!(validate_frames(&obj, &BulkConfig::default()).is_err());
        obj.frames[0].raw_offset = 0;
        validate_frames(&obj, &BulkConfig::default()).unwrap();
        obj.frames[0].chunk_count = u32::MAX;
        assert!(validate_frames(&obj, &BulkConfig::default()).is_err());
    }

    #[test]
    fn long_loss_burst_preserves_earliest_holes_under_path_mtu() {
        let mut receiver = BulkReceiver::new(
            1,
            Default::default(),
            vec![PathConfig::direct_udp(0, 350_000)],
        )
        .unwrap();
        let mut fb = receiver.build_feedback(1, 0).unwrap();
        fb.sack_ranges = (0..256).map(|i| (i * 1000 + 1, i * 1000 + 999)).collect();
        fb.nacks = (0..512).map(|i| i * 1000).collect();
        assert!(fb.encode().len() > 1200);
        let encoded = encode_feedback(fb);
        assert!(encoded.len() <= 1088);
        let WireDatagram::Feedback(parsed) = WireDatagram::decode(encoded).unwrap() else {
            panic!()
        };
        assert_eq!(parsed.nacks[0], 0);
        assert_eq!(parsed.sack_ranges[0], (1, 999));
    }
}
