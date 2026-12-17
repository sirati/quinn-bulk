//! Sans-IO bulk transfer sender (`BulkSender`), receiver (`BulkReceiver`), hard memory
//! budgeting (`MemoryBudget`, `CreditLedger`), DAG/flush-leverage repair scheduling,
//! and GF(2^8) Reactive/Proactive MDS integration.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use bytes::Bytes;

use crate::error::{BulkError, Result};
use crate::gf256::{Gf256Codec, MAX_SOURCE_SHARDS};
use crate::pacer::{PacerFeedbackInput, PathConfig, PathPacer};
use crate::regime::{Regime, RegimeController, RegimeInputs, TailPlan};
use crate::wire::{
    BULK_DATAGRAM_HEADER_LEN, BulkDatagramHeader, BulkFeedback, CommitAck,
    FLAG_IS_COMPRESSED_FRAME, FLAG_IS_E2E_ENCRYPTED, FLAG_IS_PARITY, FLAG_IS_PROBE, FLAG_IS_RETX,
    FLAG_IS_TAIL_BEAT, FrameMeta, GenDescriptor, MAX_FEEDBACK_NACKS, MAX_HIGH_LEVERAGE_OBJECTS,
    MAX_SACK_RANGES, ObjectCompression, ObjectDeliveryMode, ObjectManifest, PARITY_SUB_HEADER_LEN,
    ParitySubHeader, RelayFeedback,
};

/// Extra authentication tag bytes appended to each chunk when E2E AEAD encryption is active.
pub const E2E_CHUNK_TAG_BYTES: usize = 16;

/// Estimated QUIC + UDP framing overhead per datagram for pacer wire accounting.
const ESTIMATED_QUIC_OVERHEAD_BYTES: usize = 48;

/// Explicit sender and receiver RAM ceilings.
///
/// Enforces a hard 80% / 20% `R_reserve` split: fresh admission is strictly bounded to
/// `<= 76%` of `max_rx_bytes` on the sender and `<= 80%` on the receiver, reserving the
/// top 20% unconditionally for gap-closing repairs of already-open frames or prefix gaps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryBudget {
    pub max_tx_bytes: usize,
    pub max_rx_bytes: usize,
}

impl Default for MemoryBudget {
    fn default() -> Self {
        Self {
            max_tx_bytes: 16 * 1024 * 1024,
            max_rx_bytes: 16 * 1024 * 1024,
        }
    }
}

impl MemoryBudget {
    pub const fn new(max_tx_bytes: usize, max_rx_bytes: usize) -> Self {
        Self {
            max_tx_bytes,
            max_rx_bytes,
        }
    }

    /// 80% receiver soft cap; the remaining 20% is strictly reserved for gap-closing repairs.
    #[inline]
    pub const fn rx_soft_cap_bytes(&self) -> usize {
        (self.max_rx_bytes * 4) / 5
    }

    /// 76% sender fresh-admission cap keeping receiver `RamFull` drops at zero.
    #[inline]
    pub const fn rx_fresh_credit_cap_bytes(&self) -> usize {
        (self.max_rx_bytes * 76) / 100
    }
}

/// Sender-side credit and RAM pressure tracker enforcing the 76% fresh admission ceiling.
#[derive(Debug, Clone)]
pub struct CreditLedger {
    budget: MemoryBudget,
    tx_unacked_bytes: usize,
    peak_tx_bytes: usize,
    rx_free_bytes_est: usize,
    rx_ram_fill_permille: u16,
    fresh_inflight_win: VecDeque<(u64, usize)>,
    fresh_inflight_bytes: usize,
}

impl CreditLedger {
    pub fn new(budget: MemoryBudget) -> Self {
        Self {
            budget,
            tx_unacked_bytes: 0,
            peak_tx_bytes: 0,
            rx_free_bytes_est: budget.max_rx_bytes,
            rx_ram_fill_permille: 0,
            fresh_inflight_win: VecDeque::with_capacity(256),
            fresh_inflight_bytes: 0,
        }
    }

    pub fn budget(&self) -> MemoryBudget {
        self.budget
    }

    pub fn tx_unacked_bytes(&self) -> usize {
        self.tx_unacked_bytes
    }

    pub fn peak_tx_bytes(&self) -> usize {
        self.peak_tx_bytes
    }

    pub fn rx_free_bytes_est(&self) -> usize {
        self.rx_free_bytes_est
    }

    pub fn rx_fill_ratio(&self) -> f64 {
        f64::from(self.rx_ram_fill_permille) / 1000.0
    }

    pub fn tx_fill_ratio(&self) -> f64 {
        self.tx_unacked_bytes as f64 / self.budget.max_tx_bytes.max(1) as f64
    }

    pub fn max_fill_ratio(&self) -> f64 {
        self.tx_fill_ratio().max(self.rx_fill_ratio())
    }

    pub fn fresh_inflight_bytes(&self) -> usize {
        self.fresh_inflight_bytes
    }

    pub fn on_tx_buffered(&mut self, bytes: usize) {
        self.tx_unacked_bytes = self.tx_unacked_bytes.saturating_add(bytes);
        self.peak_tx_bytes = self.peak_tx_bytes.max(self.tx_unacked_bytes);
    }

    pub fn on_tx_released(&mut self, bytes: usize) {
        self.tx_unacked_bytes = self.tx_unacked_bytes.saturating_sub(bytes);
    }

    pub fn record_fresh_sent(&mut self, now_us: u64, bytes: usize) {
        self.fresh_inflight_win.push_back((now_us, bytes));
        self.fresh_inflight_bytes = self.fresh_inflight_bytes.saturating_add(bytes);
    }

    pub fn prune_inflight(&mut self, now_us: u64, horizon_us: u64) {
        while let Some(&(ts, sz)) = self.fresh_inflight_win.front() {
            if now_us.saturating_sub(ts) > horizon_us {
                self.fresh_inflight_win.pop_front();
                self.fresh_inflight_bytes = self.fresh_inflight_bytes.saturating_sub(sz);
            } else {
                break;
            }
        }
    }

    pub fn on_rx_feedback(&mut self, rx_free_bytes: u64, rx_ram_fill_permille: u16) {
        self.rx_free_bytes_est = (rx_free_bytes as usize).min(self.budget.max_rx_bytes);
        self.rx_ram_fill_permille = rx_ram_fill_permille.min(1000);
    }

    /// Projected receiver RAM occupancy including fresh chunks still in flight.
    pub fn projected_rx_used_bytes(&self) -> usize {
        let rx_buffered = self
            .budget
            .max_rx_bytes
            .saturating_sub(self.rx_free_bytes_est);
        rx_buffered.saturating_add(self.fresh_inflight_bytes)
    }

    /// Returns `true` only when admitting a fresh chunk stays strictly within both
    /// `max_tx_bytes` and `<= 76%` of `max_rx_bytes` (guaranteeing zero `RamFull` drops).
    pub fn can_admit_fresh(&self, chunk_bytes: usize) -> bool {
        self.projected_rx_used_bytes().saturating_add(chunk_bytes)
            <= self.budget.rx_fresh_credit_cap_bytes()
            && self.tx_unacked_bytes.saturating_add(chunk_bytes) <= self.budget.max_tx_bytes
    }

    /// Estimated time (seconds) until the tighter of TX or RX free RAM fills at `total_bw_bps`.
    pub fn t_fill_seconds(&self, total_bw_bps: f64) -> f64 {
        let tx_free = self
            .budget
            .max_tx_bytes
            .saturating_sub(self.tx_unacked_bytes);
        let free_min = tx_free.min(self.rx_free_bytes_est) as f64;
        free_min / total_bw_bps.max(250_000.0)
    }
}

/// Specification for registering an object with [`BulkSender`].
#[derive(Debug, Clone)]
pub struct BulkObjectSpec {
    pub object_id: u32,
    pub total_raw_bytes: u64,
    pub total_wire_bytes: u64,
    pub chunk_size: usize,
    pub total_chunks: u32,
    pub frame_chunks: u32,
    pub compression: ObjectCompression,
    pub delivery_mode: ObjectDeliveryMode,
    pub e2e_encrypted: bool,
    pub priority: u32,
    /// Dependency object IDs that must complete before this object commits (DAG closure).
    pub deps: Vec<u32>,
    pub blake3_hash: [u8; 32],
    /// Optional explicit independent frame boundaries.
    pub frames: Vec<FrameMeta>,
}

impl BulkObjectSpec {
    /// Build a simple raw object specification from byte length and chunk size.
    pub fn raw(
        object_id: u32,
        total_bytes: u64,
        chunk_size: usize,
        delivery_mode: ObjectDeliveryMode,
        blake3_hash: [u8; 32],
    ) -> Self {
        let cs = chunk_size.max(64);
        let total_chunks = if total_bytes == 0 {
            0
        } else {
            total_bytes.div_ceil(cs as u64) as u32
        };
        let frame_chunks = (256 * 1024usize).div_ceil(cs).max(1) as u32;
        Self {
            object_id,
            total_raw_bytes: total_bytes,
            total_wire_bytes: total_bytes,
            chunk_size: cs,
            total_chunks,
            frame_chunks,
            compression: ObjectCompression::Raw,
            delivery_mode,
            e2e_encrypted: false,
            priority: 0,
            deps: Vec::new(),
            blake3_hash,
            frames: Vec::new(),
        }
    }
}

/// Action emitted by [`BulkSender::poll_transmit`] for the IO layer to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransmitCmd {
    /// Send a systematic data chunk on `path_id`.
    SendChunk {
        path_id: u16,
        header: BulkDatagramHeader,
        payload: Bytes,
    },
    /// Send a GF(2^8) Cauchy MDS parity packet on `path_id`.
    SendParity {
        path_id: u16,
        header: BulkDatagramHeader,
        sub: ParitySubHeader,
        payload: Bytes,
    },
    /// Send a Reactive MDS generation descriptor mapping `gen_id` to its linear chunk members.
    SendGenDescriptor {
        path_id: u16,
        descriptor: GenDescriptor,
    },
    /// Send a 10 Hz blackout recovery probe on `path_id`.
    SendProbe {
        path_id: u16,
        header: BulkDatagramHeader,
    },
}

/// Chunk delivered out of [`BulkReceiver::poll_delivered`] once ready for flushing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveredChunk {
    pub object_id: u32,
    pub chunk_id: u32,
    pub linear_cid: u32,
    /// Independent frame index if this object uses `IndependentFrames`.
    pub frame_index: Option<u32>,
    pub payload: Bytes,
}

/// High-level state machine events emitted by [`BulkSender`] or [`BulkReceiver`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BulkEvent {
    RegimeChanged {
        path_id: u16,
        regime: Regime,
    },
    ObjectCompleted {
        object_id: u32,
    },
    TransferCompleted {
        transfer_id: u32,
    },
    BlackoutEntered {
        path_id: u16,
    },
    BlackoutRecovered {
        path_id: u16,
    },
    ProbeReceived {
        path_id: u16,
        echo_send_time_us: u32,
    },
}

/// Outcome of feeding a datagram into [`BulkReceiver::handle_datagram`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RxHandleOutcome {
    Accepted,
    Duplicate,
    /// Rejected due to hard 80% / 100% RAM ceiling — NEVER poisons NACKs or `p_clean`.
    RamFull,
    ParityBuffered,
    GenerationDecoded {
        gen_id: u16,
        recovered_chunks: usize,
    },
    ProbeAckNeeded,
}

/// Snapshot telemetry for [`BulkSender`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SenderStats {
    pub total_chunks: u32,
    pub acked_chunks: u32,
    pub fresh_sent: u64,
    pub retransmits: u64,
    pub mds_parities_sent: u64,
    pub probes_sent: u64,
    pub wire_bytes_sent: u64,
    pub tail_rounds: u32,
    pub peak_tx_ram_bytes: usize,
}

/// Snapshot telemetry for [`BulkReceiver`].
#[derive(Debug, Clone, Copy, Default)]
pub struct ReceiverStats {
    pub total_chunks: u32,
    pub unique_received: u32,
    pub duplicates: u64,
    pub ram_full_drops: u64,
    pub current_ram_bytes: usize,
    pub peak_ram_bytes: usize,
    pub mds_generations_decoded: u64,
    pub mds_chunks_recovered: u64,
}

// ---------------------------------------------------------------------------
// Shared internal object indexing
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct RegisteredObject {
    manifest: ObjectManifest,
    /// Linear chunk ID start (inclusive).
    start_cid: u32,
    /// Linear chunk ID end (exclusive).
    end_cid: u32,
}

impl RegisteredObject {
    fn chunk_expected_wire_len(&self, local_cid: u32) -> usize {
        let cs = usize::from(self.manifest.chunk_size);
        let extra = if self.manifest.e2e_encrypted {
            E2E_CHUNK_TAG_BYTES
        } else {
            0
        };
        if !self.manifest.frames.is_empty()
            && let Ok(idx) = self.manifest.frames.binary_search_by(|f| {
                if local_cid < f.start_chunk {
                    std::cmp::Ordering::Greater
                } else if local_cid >= f.start_chunk + f.chunk_count {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
        {
            let f = &self.manifest.frames[idx];
            let offset_in_frame = (local_cid - f.start_chunk) as usize;
            let base_len = if offset_in_frame + 1 < f.chunk_count as usize {
                cs
            } else {
                let rem = (f.wire_len as usize) % cs;
                if rem == 0 && f.wire_len > 0 { cs } else { rem }
            };
            return base_len + extra;
        }
        let base_len = if local_cid + 1 < self.manifest.total_chunks {
            cs
        } else if self.manifest.total_wire_bytes == 0 {
            0
        } else {
            let rem = (self.manifest.total_wire_bytes as usize) % cs;
            if rem == 0 { cs } else { rem }
        };
        base_len + extra
    }

    fn frame_wire_bytes(&self, first: u32, end: u32) -> usize {
        let last = end - 1;
        ((last - first) as usize)
            .saturating_mul(self.chunk_expected_wire_len(first))
            .saturating_add(self.chunk_expected_wire_len(last))
    }

    fn frame_bounds_for_local(&self, local_cid: u32) -> (u32, u32, u32) {
        if !self.manifest.frames.is_empty()
            && let Ok(idx) = self.manifest.frames.binary_search_by(|f| {
                if local_cid < f.start_chunk {
                    std::cmp::Ordering::Greater
                } else if local_cid >= f.start_chunk + f.chunk_count {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
        {
            let f = &self.manifest.frames[idx];
            return (idx as u32, f.start_chunk, f.start_chunk + f.chunk_count);
        }
        let fc = self.manifest.frame_chunks.max(1);
        let fidx = local_cid / fc;
        let start = fidx * fc;
        let end = start.saturating_add(fc).min(self.manifest.total_chunks);
        (fidx, start, end)
    }
}

#[derive(Debug, Default)]
struct ObjectIndex {
    objects: Vec<RegisteredObject>,
    by_id: HashMap<u32, usize>,
    total_chunks: u32,
}

impl ObjectIndex {
    fn register(&mut self, mut manifest: ObjectManifest) -> Result<ObjectManifest> {
        if self.by_id.contains_key(&manifest.object_id) {
            return Err(BulkError::InvalidState(format!(
                "duplicate object_id {}",
                manifest.object_id
            )));
        }
        let start_cid = if manifest.base_linear_cid == 0 && self.total_chunks > 0 {
            self.total_chunks
        } else {
            manifest.base_linear_cid.max(self.total_chunks)
        };
        manifest.base_linear_cid = start_cid;
        let end_cid = start_cid
            .checked_add(manifest.total_chunks)
            .ok_or_else(|| BulkError::InvalidState("total_chunks u32 overflow".into()))?;
        let idx = self.objects.len();
        self.by_id.insert(manifest.object_id, idx);
        self.objects.push(RegisteredObject {
            manifest: manifest.clone(),
            start_cid,
            end_cid,
        });
        self.total_chunks = end_cid;
        Ok(manifest)
    }

    fn locate_linear(&self, linear_cid: u32) -> Option<(usize, u32)> {
        if linear_cid >= self.total_chunks || self.objects.is_empty() {
            return None;
        }
        // Empty objects share a start offset with their successor.
        let idx = self.objects.partition_point(|o| o.end_cid <= linear_cid);
        let obj = self.objects.get(idx)?;
        if linear_cid >= obj.start_cid && linear_cid < obj.end_cid {
            Some((idx, linear_cid - obj.start_cid))
        } else {
            None
        }
    }

    fn to_linear(&self, object_id: u32, local_cid: u32) -> Option<(usize, u32)> {
        let &idx = self.by_id.get(&object_id)?;
        let obj = &self.objects[idx];
        if local_cid < obj.manifest.total_chunks {
            Some((idx, obj.start_cid + local_cid))
        } else {
            None
        }
    }
}

// ---------------------------------------------------------------------------
// BulkSender (sans-IO)
// ---------------------------------------------------------------------------

struct QueuedParity {
    gen_id: u16,
    object_id: u32,
    start_local_cid: u32,
    parity_idx: u8,
    source_count: u8,
    shard_len: u16,
    contiguous: bool,
    members: Vec<u32>,
    payload: Bytes,
}

struct SentGenState {
    object_id: u32,
    start_local_cid: u32,
    contiguous: bool,
    members: Vec<u32>,
    next_parity_idx: u8,
    last_tx_us: u64,
}

/// Deterministic sans-IO bulk transfer sender.
pub struct BulkSender {
    transfer_id: u32,
    chunk_size: usize,
    ledger: CreditLedger,
    codec: Gf256Codec,
    regime_ctrl: RegimeController,
    index: ObjectIndex,
    /// Retained payload bytes for unacked/uncommitted chunks keyed by linear chunk ID.
    chunks: HashMap<u32, Bytes>,
    // Reserve an entire frame at admission until every chunk is acknowledged.
    // SACKs for partial frames free TX buffers but don't imply RX memory was released.
    frame_reservations: HashMap<(usize, u32), (u32, usize)>,
    reserved_rx_bytes: usize,
    /// Per-path BBRv2-style pacers.
    pacers: Vec<PathPacer>,
    path_id_to_idx: HashMap<u16, usize>,
    last_regimes: Vec<Regime>,
    delay_target_mode: bool,

    // Per-linear-chunk state (parallel Vecs indexed by linear_cid)
    next_fresh_cid: u32,
    acked: Vec<bool>,
    acked_count: u32,
    committed_objects: BTreeSet<u32>,
    // A cooperative hop may accelerate a first-leg repair. Its receipts
    // are never used as end-to-end acknowledgements or to release memory.
    hop_repair: BTreeSet<u32>,
    hop_reordering_us: u64,
    hop_credit_window: usize,
    /// Legacy explicit custody mode for callers with independent replay storage.
    relay_mode: bool,
    relay_custody: Vec<bool>,
    relay_free_below_80pct: usize,
    sender_cum_prefix: u32,
    sender_gaps: BTreeMap<u32, u64>,
    sender_last_tx_us: Vec<u64>,
    sender_last_tx_path: Vec<usize>,
    sender_tx_count: Vec<u32>,

    // Object-level completion & DAG blocking counts
    obj_acked_counts: Vec<u32>,
    /// How many uncompleted objects depend on object index `i`.
    dag_dependents: Vec<Vec<usize>>,
    hot_objects_est: Vec<(u32, u32, u32)>,

    // Tail / Reactive & Proactive MDS queues
    tail_wait_until_us: u64,
    tail_rr_queue: VecDeque<(u32, u32, u64)>, // (linear_cid, remaining_copies, spacing_us)
    gen_desc_queue: VecDeque<GenDescriptor>,
    parity_queue: VecDeque<QueuedParity>,
    proact_block_buf: Vec<u32>,
    proact_block_obj: Option<usize>,
    next_gen_id: u16,
    sent_gens: BTreeMap<u16, SentGenState>,

    // Events & telemetry
    events: VecDeque<BulkEvent>,
    stats: SenderStats,
}

impl BulkSender {
    pub fn new(
        transfer_id: u32,
        budget: MemoryBudget,
        paths: Vec<PathConfig>,
        chunk_size: usize,
    ) -> Result<Self> {
        if paths.is_empty() {
            return Err(BulkError::InvalidState(
                "BulkSender requires at least one path".into(),
            ));
        }
        let cs = chunk_size.max(64);
        let mut path_id_to_idx = HashMap::with_capacity(paths.len());
        let mut pacers = Vec::with_capacity(paths.len());
        for (i, cfg) in paths.into_iter().enumerate() {
            if path_id_to_idx.insert(cfg.path_id, i).is_some() {
                return Err(BulkError::InvalidState(format!(
                    "duplicate path_id {}",
                    cfg.path_id
                )));
            }
            let mut p = PathPacer::new(cfg);
            p.set_chunk_payload_bytes(cs);
            pacers.push(p);
        }
        let n_paths = pacers.len();
        Ok(Self {
            transfer_id,
            chunk_size: cs,
            ledger: CreditLedger::new(budget),
            codec: Gf256Codec::new(),
            regime_ctrl: RegimeController::new(),
            index: ObjectIndex::default(),
            chunks: HashMap::new(),
            frame_reservations: HashMap::new(),
            reserved_rx_bytes: 0,
            pacers,
            path_id_to_idx,
            last_regimes: vec![Regime::R1LossyWan; n_paths],
            delay_target_mode: false,
            next_fresh_cid: 0,
            acked: Vec::new(),
            acked_count: 0,
            committed_objects: BTreeSet::new(),
            hop_repair: BTreeSet::new(),
            hop_reordering_us: 0,
            hop_credit_window: 0,
            relay_mode: false,
            relay_custody: Vec::new(),
            relay_free_below_80pct: budget.max_rx_bytes,
            sender_cum_prefix: 0,
            sender_gaps: BTreeMap::new(),
            sender_last_tx_us: Vec::new(),
            sender_last_tx_path: Vec::new(),
            sender_tx_count: Vec::new(),
            obj_acked_counts: Vec::new(),
            dag_dependents: Vec::new(),
            hot_objects_est: Vec::new(),
            tail_wait_until_us: 0,
            tail_rr_queue: VecDeque::new(),
            gen_desc_queue: VecDeque::new(),
            parity_queue: VecDeque::new(),
            proact_block_buf: Vec::with_capacity(64),
            proact_block_obj: None,
            next_gen_id: 1,
            sent_gens: BTreeMap::new(),
            events: VecDeque::new(),
            stats: SenderStats::default(),
        })
    }

    pub fn transfer_id(&self) -> u32 {
        self.transfer_id
    }

    pub fn set_delay_target_mode(&mut self, enabled: bool) {
        self.delay_target_mode = enabled;
    }

    /// Seed a new batch with a measured loss fraction from an existing path.
    pub fn seed_path_loss(&mut self, path_id: u16, loss: f64) {
        if let Some(&idx) = self.path_id_to_idx.get(&path_id) {
            self.pacers[idx].seed_loss(loss);
        }
    }

    pub fn enable_relay_mode(&mut self, max_relay_ram_bytes: usize) {
        self.relay_mode = true;
        self.relay_free_below_80pct = (max_relay_ram_bytes * 4) / 5;
        if self.relay_custody.len() < self.acked.len() {
            self.relay_custody.resize(self.acked.len(), false);
        }
    }

    /// Register an object whose chunk payloads will be supplied via [`Self::provide_chunk`].
    pub fn register_object(&mut self, spec: BulkObjectSpec) -> Result<ObjectManifest> {
        let manifest = ObjectManifest {
            transfer_id: self.transfer_id,
            object_id: spec.object_id,
            base_linear_cid: self.index.total_chunks,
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
        let manifest = self.index.register(manifest)?;
        let new_total = self.index.total_chunks as usize;
        self.acked.resize(new_total, false);
        if self.relay_mode {
            self.relay_custody.resize(new_total, false);
        }
        self.sender_last_tx_us.resize(new_total, 0);
        self.sender_last_tx_path.resize(new_total, 0);
        self.sender_tx_count.resize(new_total, 0);
        self.obj_acked_counts.push(0);
        self.dag_dependents.push(Vec::new());
        let my_idx = self.index.objects.len() - 1;
        for dep_obj_id in &self.index.objects[my_idx].manifest.deps.clone() {
            if let Some(&dep_idx) = self.index.by_id.get(dep_obj_id) {
                self.dag_dependents[dep_idx].push(my_idx);
            }
        }
        self.stats.total_chunks = self.index.total_chunks;
        Ok(manifest)
    }

    /// Supply the exact wire payload bytes for `(object_id, chunk_id)`.
    pub fn provide_chunk(&mut self, object_id: u32, chunk_id: u32, data: Bytes) -> Result<()> {
        let (_, linear_cid) = self.index.to_linear(object_id, chunk_id).ok_or_else(|| {
            BulkError::InvalidState(format!(
                "unknown chunk ({object_id}, {chunk_id}) in provide_chunk"
            ))
        })?;
        self.chunks.insert(linear_cid, data);
        Ok(())
    }

    /// Convenience helper: register an object and populate all chunks zero-copy from `data`.
    pub fn add_object_bytes(
        &mut self,
        spec: BulkObjectSpec,
        data: Bytes,
    ) -> Result<ObjectManifest> {
        let cs = spec.chunk_size.max(64);
        let obj_id = spec.object_id;
        let manifest = self.register_object(spec)?;
        let mut offset = 0usize;
        for chunk_id in 0..manifest.total_chunks {
            let end = (offset + cs).min(data.len());
            self.provide_chunk(obj_id, chunk_id, data.slice(offset..end))?;
            offset = end;
        }
        Ok(manifest)
    }

    /// Convenience helper: register an object with pre-built wire chunks (e.g. compressed/encrypted).
    pub fn add_object_chunks(
        &mut self,
        spec: BulkObjectSpec,
        chunks: Vec<Bytes>,
    ) -> Result<ObjectManifest> {
        let obj_id = spec.object_id;
        let manifest = self.register_object(spec)?;
        if chunks.len() != manifest.total_chunks as usize {
            return Err(BulkError::InvalidState(format!(
                "chunk vec len {} != manifest.total_chunks {}",
                chunks.len(),
                manifest.total_chunks
            )));
        }
        for (i, payload) in chunks.into_iter().enumerate() {
            self.provide_chunk(obj_id, i as u32, payload)?;
        }
        Ok(manifest)
    }

    /// Returns the next `(object_id, chunk_id)` that needs payload data supplied if lazy feeding is used.
    pub fn next_needed_chunk(&self) -> Option<(u32, u32)> {
        if self.next_fresh_cid < self.index.total_chunks
            && !self.chunks.contains_key(&self.next_fresh_cid)
        {
            let (oidx, local) = self.index.locate_linear(self.next_fresh_cid)?;
            return Some((self.index.objects[oidx].manifest.object_id, local));
        }
        None
    }

    pub fn is_complete(&self) -> bool {
        self.index.total_chunks > 0 && self.acked_count >= self.index.total_chunks
    }

    pub fn stats(&self) -> SenderStats {
        SenderStats {
            peak_tx_ram_bytes: self.ledger.peak_tx_bytes(),
            ..self.stats
        }
    }

    pub fn pacer(&self, path_id: u16) -> Option<&PathPacer> {
        self.path_id_to_idx
            .get(&path_id)
            .map(|&idx| &self.pacers[idx])
    }

    pub fn current_regime(&self, path_id: u16) -> Option<Regime> {
        self.path_id_to_idx
            .get(&path_id)
            .map(|&idx| self.last_regimes[idx])
    }

    pub fn ledger(&self) -> &CreditLedger {
        &self.ledger
    }

    pub fn poll_event(&mut self) -> Option<BulkEvent> {
        self.events.pop_front()
    }

    /// Next timestamp (microseconds) at which `poll_transmit` should be invoked.
    pub fn poll_timeout(&self) -> Option<u64> {
        if self.is_complete() {
            return None;
        }
        self.pacers.iter().map(PathPacer::next_send_us).min()
    }

    /// Process an end-to-end [`CommitAck`] from final receiver `C`.
    pub fn handle_commit_ack(&mut self, ack: &CommitAck) {
        if ack.transfer_id != self.transfer_id || !ack.ok {
            return;
        }
        let Some(&oidx) = self.index.by_id.get(&ack.object_id) else {
            return;
        };
        let object = &self.index.objects[oidx];
        // Authentication of the MAC belongs to the caller with the E2E key.
        if ack.bytes_committed != object.manifest.total_raw_bytes
            || ack.verified_blake3 != object.manifest.blake3_hash
            || ack.e2e_mac.is_some() != object.manifest.e2e_encrypted
            || ack.error_code != 0
            || !self.committed_objects.insert(ack.object_id)
        {
            return;
        }
        for cid in object.start_cid..object.end_cid {
            self.mark_acked(cid);
            self.chunks.remove(&cid);
        }
    }

    /// A forwarding leg has its own pacer and clock. Do not mix the
    /// downstream hop's timestamps with local E2E retry deadlines.
    pub fn enable_hop_repairs(&mut self, rtt_us: u64) {
        self.hop_reordering_us = rtt_us.saturating_mul(3).clamp(100_000, 2_000_000);
    }

    /// A first-leg NACK can expedite one paced retry for a previously sent,
    /// unacknowledged chunk. A lying hop cannot keep it from direct recovery.
    pub fn handle_hop_report(&mut self, path_id: u16, fb: &RelayFeedback) {
        if fb.transfer_id != self.transfer_id || self.hop_reordering_us == 0 {
            return;
        }
        for &cid in &fb.nacks_ab {
            if self.hop_repair.len() >= 256 {
                break;
            }
            if cid < self.next_fresh_cid
                && self.sender_tx_count[cid as usize] == 1
                && !self.acked[cid as usize]
            {
                self.hop_repair.insert(cid);
            }
        }
        // A report describes free space at the relay *before* an RTT of
        // new data arrives. Use peak observed credit as a conservative
        // bound on in-flight ciphertext. Only authenticated E2E ACKs can
        // retire these bytes. A tiny or missing report never blocks repair.
        let free = fb
            .relay_free_below_80pct
            .min(self.ledger.budget().max_tx_bytes as u64) as usize;
        self.hop_credit_window = self.hop_credit_window.max(free);
        if free < self.hop_credit_window / 2 {
            self.apply_relay_rate_limit(path_id, fb.bc_rate_bps);
        }
    }

    /// Apply advisory hop bandwidth without accepting custody as delivery.
    pub fn apply_relay_rate_limit(&mut self, path_id: u16, rate: u64) {
        if let Some(&idx) = self.path_id_to_idx.get(&path_id)
            && rate > 0
        {
            self.pacers[idx].cap_rate_bps(rate as f64);
        }
    }

    /// Process custody-only [`RelayFeedback`] (`BToAFeedback`) from Trusted ProxyJump relay `B`.
    pub fn handle_relay_feedback(&mut self, now_us: u64, fb: &RelayFeedback) {
        if fb.transfer_id != self.transfer_id {
            return;
        }
        self.relay_mode = true;
        if self.relay_custody.len() < self.acked.len() {
            self.relay_custody.resize(self.acked.len(), false);
        }
        let total = self.index.total_chunks;
        for cid in 0..fb.b_cum_custody.min(total) {
            self.relay_custody[cid as usize] = true;
            self.sender_gaps.remove(&cid);
        }
        for &(s, e) in &fb.b_sack_ranges {
            for cid in s..e.min(total) {
                self.relay_custody[cid as usize] = true;
                self.sender_gaps.remove(&cid);
            }
        }
        for &cid in &fb.nacks_ab {
            if cid < total && !self.relay_custody[cid as usize] && !self.acked[cid as usize] {
                self.sender_gaps.entry(cid).or_insert(now_us);
            }
        }
        self.relay_free_below_80pct = fb.relay_free_below_80pct as usize;
        if fb.bc_rate_bps > 0 {
            for pacer in &mut self.pacers {
                pacer.cap_rate_bps(fb.bc_rate_bps as f64);
            }
        }
    }

    /// Process idempotent receiver feedback [`BulkFeedback`].
    pub fn handle_feedback(&mut self, now_us: u64, fb: &BulkFeedback) {
        if fb.transfer_id != self.transfer_id {
            return;
        }
        let Some(&pidx) = self.path_id_to_idx.get(&fb.path_id) else {
            return;
        };
        let was_blackout = self.pacers[pidx].in_blackout();

        let total = self.index.total_chunks;
        let mut n_new_acked = 0usize;
        let mut n_new_nacks = 0usize;

        // 1. Cumulative prefix ACK (idempotent).
        if fb.cum_prefix > self.sender_cum_prefix {
            for cid in self.sender_cum_prefix..fb.cum_prefix.min(total) {
                if self.mark_acked(cid) {
                    n_new_acked += 1;
                }
            }
            self.sender_cum_prefix = fb.cum_prefix.min(total);
        }

        // 2. Idempotent SACK ranges above cum_prefix.
        for &(s, e) in &fb.sack_ranges {
            for cid in s..e.min(total) {
                if self.mark_acked(cid) {
                    n_new_acked += 1;
                }
            }
        }

        // 3. Decoded FEC generations.
        for &gid in &fb.decoded_gens {
            if let Some(gs) = self.sent_gens.remove(&gid) {
                for cid in gs.members {
                    if self.mark_acked(cid) {
                        n_new_acked += 1;
                    }
                }
            }
        }

        // 4. Mature NACKs.
        for &cid in &fb.nacks {
            if cid < total && !self.acked[cid as usize] && !self.sender_gaps.contains_key(&cid) {
                self.sender_gaps.insert(cid, now_us);
                // A prior repair round is waiting for its own feedback. Newly
                // reported holes are independent and need not wait another RTT.
                if self.sender_tx_count[cid as usize] == 1 {
                    self.tail_wait_until_us = now_us;
                }
                n_new_nacks += 1;
            }
        }

        // 5. Open proactive FEC generation deficits (1-RTT cooldown per generation).
        let srtt_us = self.pacers[pidx].srtt_us();
        for &(gid, deficit) in &fb.gen_deficits {
            if deficit == 0 {
                continue;
            }
            if let Some(gs) = self.sent_gens.get_mut(&gid)
                && now_us.saturating_sub(gs.last_tx_us) >= srtt_us
            {
                gs.last_tx_us = now_us;
                let extra = usize::from(deficit).saturating_add(1).min(8);
                let members = gs.members.clone();
                let obj_id = gs.object_id;
                let start_local = gs.start_local_cid;
                let contiguous = gs.contiguous;
                let start_pidx = gs.next_parity_idx;
                gs.next_parity_idx = gs.next_parity_idx.saturating_add(extra as u8);
                self.enqueue_parities_for_members(
                    gid,
                    obj_id,
                    start_local,
                    contiguous,
                    &members,
                    start_pidx,
                    extra,
                );
                n_new_nacks += usize::from(deficit);
            }
        }

        // 6. Receiver RAM pressure and high-leverage object telemetry.
        self.ledger
            .on_rx_feedback(fb.rx_free_bytes, fb.rx_ram_fill_permille);
        if !fb.high_leverage_objects.is_empty() {
            self.hot_objects_est = fb.high_leverage_objects.clone();
        }

        // 7. Update per-path pacer (subtracting late cancellations from p_clean!).
        let pacer_in = PacerFeedbackInput {
            min_owd_send_us: if self.hop_reordering_us == 0 {
                fb.min_owd_send_us
            } else {
                0
            },
            min_owd_rx_us: if self.hop_reordering_us == 0 {
                fb.min_owd_rx_us
            } else {
                0
            },
            explicit_rtt_us: None,
            delivered_bytes_total: fb.delivered_bytes_total,
            n_new_acked,
            n_new_nacks,
            n_new_late_cancels: fb.n_late as usize,
            l_burst: f64::from(fb.l_burst_x100.max(100)) / 100.0,
            ecn_marked: fb.ecn_marked,
            rx_jitter_p99_us: self.pacers[pidx].rx_jitter_p99_us(),
            delay_target_mode: self.delay_target_mode,
        };
        self.pacers[pidx].on_feedback(now_us, &pacer_in);
        if !self.relay_mode
            && self.hop_reordering_us == 0
            && !was_blackout
            && let Some((lost, span)) = fb.path_sample
        {
            self.pacers[pidx].update_path_loss(now_us, lost, span);
        }

        if was_blackout && !self.pacers[pidx].in_blackout() {
            self.events.push_back(BulkEvent::BlackoutRecovered {
                path_id: fb.path_id,
            });
        }

        if fb.all_done {
            for cid in 0..total {
                self.mark_acked(cid);
            }
        }
    }

    /// Poll for the next ready transmission command at `now_us`.
    pub fn poll_transmit(&mut self, now_us: u64) -> Option<TransmitCmd> {
        if self.is_complete() || self.index.total_chunks == 0 {
            return None;
        }

        // Pick the path whose pacing slot is ready (earliest `next_send_us <= now_us`).
        let mut chosen_pidx: Option<usize> = None;
        let mut earliest = u64::MAX;
        for (i, p) in self.pacers.iter().enumerate() {
            let t = p.next_send_us();
            if t <= now_us && t < earliest {
                earliest = t;
                chosen_pidx = Some(i);
            }
        }
        let path_idx = chosen_pidx?;
        let path_id = self.pacers[path_idx].path_id();
        self.pacers[path_idx].prune_inflight(now_us);

        // 1. Check blackout (R4): freeze bw_est/min_rtt and emit 10 Hz probe.
        let was_blackout = self.pacers[path_idx].in_blackout();
        let has_unacked = self.next_fresh_cid > 0 && self.acked_count < self.index.total_chunks;
        if self.pacers[path_idx].check_blackout(now_us, has_unacked) {
            if !was_blackout {
                self.events
                    .push_back(BulkEvent::BlackoutEntered { path_id });
                self.update_regime(path_idx, Regime::R4Blackout);
            }
            let seq = self.pacers[path_idx].alloc_tx_seq();
            self.pacers[path_idx].record_blackout_probe(now_us);
            self.stats.probes_sent += 1;
            self.stats.wire_bytes_sent +=
                (BULK_DATAGRAM_HEADER_LEN + ESTIMATED_QUIC_OVERHEAD_BYTES) as u64;
            return Some(TransmitCmd::SendProbe {
                path_id,
                header: BulkDatagramHeader {
                    transfer_id: self.transfer_id,
                    object_id: 0,
                    chunk_id: 0,
                    path_tx_seq: seq,
                    send_time_us: now_us as u32,
                    flags: FLAG_IS_PROBE,
                    gen_id: 0,
                    reserved: 0,
                },
            });
        }

        while let Some(cid) = self.hop_repair.pop_first() {
            if !self.acked[cid as usize]
                && self.sender_tx_count[cid as usize] == 1
                && let Some(mut cmd) = self.build_data_cmd(now_us, path_idx, cid, true, 0, false, 0)
            {
                // A missing first-leg chunk is fresh data at the relay.
                if let TransmitCmd::SendChunk { header, .. } = &mut cmd {
                    header.flags &= !FLAG_IS_RETX;
                }
                return Some(cmd);
            }
        }

        // 2. Compute fastest healthy path & current regime classification.
        let fastest_idx = self.fastest_healthy_path_idx();
        let healthy_count = self.pacers.iter().filter(|p| !p.in_blackout()).count();
        let total_bw_bps: f64 = self
            .pacers
            .iter()
            .filter(|p| !p.in_blackout())
            .map(PathPacer::bw_est_bps)
            .sum::<f64>()
            .max(250_000.0);
        let min_rtt_us = self.pacers[fastest_idx].min_rtt_us();
        let srtt_us = self.pacers[path_idx]
            .srtt_us()
            .max(self.pacers[path_idx].base_rtt_us());
        let fb_cadence_us = (min_rtt_us / 10).clamp(10_000, 35_000);
        let total_bdp_bytes: f64 = self.pacers.iter().map(PathPacer::bdp_bytes).sum();
        let total_bdp_pkts: u32 = self
            .pacers
            .iter()
            .map(PathPacer::bdp_pkts)
            .sum::<u32>()
            .max(8);

        // A short transfer may finish serializing before repairs from
        // the first loss can return. Cover two flights and an eighth of
        // headroom for packet framing and RTT jitter, so a gap need not block the
        // entire next object. Larger transfers retain uncoded Pass 0.
        let tiny_limit = if min_rtt_us >= 100_000 && self.pacers[path_idx].p_clean() >= 0.02 {
            let tx_rate: f64 = self
                .pacers
                .iter()
                .filter(|p| !p.in_blackout())
                .map(PathPacer::pacing_bps)
                .sum();
            (2.25 * tx_rate * min_rtt_us as f64 / (self.chunk_size as f64 * 1_000_000.0)) as u32
        } else {
            total_bdp_pkts / 2
        };
        let is_single_tiny = self.index.objects.len() == 1
            && self.index.total_chunks <= tiny_limit.max(64)
            && !self.pacers[path_idx].is_reliable_underlay();

        let t_burst_us =
            ((self.pacers[path_idx].burst_mean_pkts() * (self.chunk_size as f64) * 1_000_000.0)
                / self.pacers[path_idx].pacing_bps().max(250_000.0)) as u64;

        let regime = self.regime_ctrl.classify(&RegimeInputs {
            in_blackout: self.pacers[path_idx].in_blackout(),
            is_congested: self.pacers[path_idx].is_congested(now_us),
            is_reliable_underlay: self.pacers[path_idx].is_reliable_underlay(),
            late_fp_ratio: self.pacers[path_idx].p_late(),
            p_clean: self.pacers[path_idx].p_clean(),
            l_burst: self.pacers[path_idx].burst_mean_pkts(),
            burst_duration_us: t_burst_us,
            max_rx_ram_bytes: self.ledger.budget().max_rx_bytes,
            bdp_bytes: total_bdp_bytes,
            is_single_tiny_object: is_single_tiny,
            healthy_path_count: healthy_count,
        });
        self.update_regime(path_idx, regime);

        // Prune fresh in-flight horizon & already-ACKed items from queues.
        self.ledger
            .prune_inflight(now_us, srtt_us.saturating_add(fb_cadence_us));
        while let Some(&(cid, _, _)) = self.tail_rr_queue.front() {
            if self.is_leg_satisfied(cid) {
                self.tail_rr_queue.pop_front();
            } else {
                break;
            }
        }

        // Priority 0: Emit pending Reactive MDS generation descriptors immediately.
        if let Some(desc) = self.gen_desc_queue.pop_front() {
            let wb = desc.encode().len() + ESTIMATED_QUIC_OVERHEAD_BYTES;
            self.pacers[path_idx].record_sent(now_us, wb, 0);
            self.stats.wire_bytes_sent += wb as u64;
            return Some(TransmitCmd::SendGenDescriptor {
                path_id,
                descriptor: desc,
            });
        }

        // Priority 1: Drain queued systematic repairs BEFORE parity packets so clean repair rounds avoid decode.
        if let Some((cid, rem, spacing_us)) = self.tail_rr_queue.pop_front()
            && !self.is_leg_satisfied(cid)
        {
            if rem > 1 {
                self.tail_rr_queue.push_back((cid, rem - 1, spacing_us));
            }
            if let Some(cmd) = self.build_data_cmd(
                now_us,
                path_idx,
                cid,
                true,
                0,
                rem == 1 && self.next_fresh_cid >= self.index.total_chunks,
                if rem > 1 { spacing_us } else { 0 },
            ) {
                return Some(cmd);
            }
        }

        // Priority 2: Drain queued Reactive or Proactive MDS parity packets.
        while let Some(qp) = self.parity_queue.pop_front() {
            if qp.members.iter().any(|&c| !self.is_leg_satisfied(c)) {
                let seq = self.pacers[path_idx].alloc_tx_seq();
                let header = BulkDatagramHeader {
                    transfer_id: self.transfer_id,
                    object_id: qp.object_id,
                    chunk_id: qp.start_local_cid,
                    path_tx_seq: seq,
                    send_time_us: now_us as u32,
                    flags: FLAG_IS_PARITY,
                    gen_id: qp.gen_id,
                    reserved: 0,
                };
                let sub = ParitySubHeader::new(
                    qp.parity_idx,
                    qp.source_count,
                    qp.shard_len,
                    qp.contiguous,
                );
                let wb = BULK_DATAGRAM_HEADER_LEN
                    + PARITY_SUB_HEADER_LEN
                    + qp.payload.len()
                    + ESTIMATED_QUIC_OVERHEAD_BYTES;
                self.pacers[path_idx].record_sent(now_us, wb, 0);
                self.stats.mds_parities_sent += 1;
                self.stats.wire_bytes_sent += wb as u64;
                return Some(TransmitCmd::SendParity {
                    path_id,
                    header,
                    sub,
                    payload: qp.payload,
                });
            }
        }

        // Determine RAM pressure, Blest guard, and fresh admission eligibility.
        let fresh_available = self.next_fresh_cid < self.index.total_chunks
            && self.chunks.contains_key(&self.next_fresh_cid);
        let max_inflight_bytes =
            (self.pacers[path_idx].bdp_bytes() * 2.2).max(128.0 * 1024.0) as usize;

        let next_is_monolithic =
            self.index
                .locate_linear(self.next_fresh_cid)
                .is_some_and(|(oidx, _)| {
                    self.index.objects[oidx].manifest.delivery_mode
                        == ObjectDeliveryMode::MonolithicStream
                });
        let mono_ok = if next_is_monolithic {
            let max_win =
                (self.ledger.budget().rx_fresh_credit_cap_bytes() / self.chunk_size).max(16) as u32;
            self.next_fresh_cid < self.sender_cum_prefix.saturating_add(max_win)
        } else {
            true
        };

        let relay_credit_ok =
            !self.relay_mode || self.relay_free_below_80pct >= self.chunk_size * 4;
        let fresh_bytes = self
            .chunks
            .get(&self.next_fresh_cid)
            .map_or(self.chunk_size, Bytes::len);
        let mut rx_credit_ok =
            self.ledger.can_admit_fresh(fresh_bytes) && mono_ok && relay_credit_ok;
        if let Some((oidx, local)) = self.index.locate_linear(self.next_fresh_cid) {
            let obj = &self.index.objects[oidx];
            if obj.manifest.delivery_mode == ObjectDeliveryMode::IndependentFrames {
                let (frame, first, end) = obj.frame_bounds_for_local(local);
                if self.frame_reservations.contains_key(&(oidx, frame)) {
                    // This frame already has credit. Waiting for more RX space here
                    // could deadlock the last chunks that release its reservation.
                    rx_credit_ok = relay_credit_ok
                        && self.ledger.tx_unacked_bytes().saturating_add(fresh_bytes)
                            <= self.ledger.budget().max_tx_bytes;
                } else {
                    let bytes = obj.frame_wire_bytes(first, end);
                    rx_credit_ok &= self.reserved_rx_bytes.saturating_add(bytes)
                        <= self.ledger.budget().rx_fresh_credit_cap_bytes();
                }
            }
        }

        // Blest tail guard on heterogeneous multipath.
        let slow_path_skip =
            self.pacers.len() > 1 && path_idx != fastest_idx && fresh_available && {
                let rem_chunks = self.index.total_chunks.saturating_sub(self.next_fresh_cid);
                let rem_bytes = u64::from(rem_chunks) * (self.chunk_size as u64);
                self.regime_ctrl.blest_should_skip_slow_path(
                    rem_bytes,
                    self.pacers[fastest_idx].bw_est_bps(),
                    self.pacers[fastest_idx].min_rtt_us(),
                    self.pacers[path_idx].min_rtt_us(),
                )
            };

        // Reserve an extra quarter for reports crossing in flight: receiver
        // ACKs may have reached us before the relay releases its custody.
        let hop_credit_ok = self.hop_credit_window < self.chunk_size * 8
            || self.ledger.tx_unacked_bytes().saturating_add(fresh_bytes)
                <= self.hop_credit_window - self.hop_credit_window / 4;
        let can_send_fresh = fresh_available
            && hop_credit_ok
            && !slow_path_skip
            && rx_credit_ok
            && self.pacers[path_idx].inflight_bytes() < max_inflight_bytes;

        let min_rtt_s = (min_rtt_us as f64) / 1_000_000.0;
        let t_fill_s = self.ledger.t_fill_seconds(total_bw_bps);
        let max_fill = self.ledger.max_fill_ratio();
        let is_framed = !next_is_monolithic;
        let ram_preempt =
            t_fill_s <= 2.5 * min_rtt_s || max_fill >= if is_framed { 0.30 } else { 0.40 };
        let high_yield_flush = (is_framed && self.ledger.rx_fill_ratio() >= 0.12)
            || (max_fill >= 0.25
                && self.hot_objects_est.iter().any(|&(_, gaps, buf)| {
                    gaps > 0 && ((buf as usize) / ((gaps as usize) * self.chunk_size).max(1)) >= 12
                }));

        let should_repair = !fresh_available || !can_send_fresh || ram_preempt || high_yield_flush;

        // Priority 3: Pass 0 single-copy fresh streaming (or proactive MDS block under R1Tiny/R1TightRam).
        if !should_repair && can_send_fresh {
            return self.send_next_fresh(now_us, path_idx, regime);
        }

        // Priority 4: Schedule repair batch (routed to lowest-OWD healthy path).
        let allow_repair_here = path_idx == fastest_idx || self.pacers[fastest_idx].in_blackout();
        if allow_repair_here && self.tail_rr_queue.is_empty() && now_us >= self.tail_wait_until_us {
            let defer_us = if fresh_available && !ram_preempt && !is_framed {
                self.pacers[path_idx]
                    .rx_jitter_p99_us()
                    .clamp(10_000, (srtt_us / 2).max(10_000))
            } else {
                0
            };

            let mut gap_list = self.collect_eligible_gaps(
                now_us,
                defer_us,
                fb_cadence_us,
                fresh_available,
                can_send_fresh,
            );
            if !gap_list.is_empty() {
                self.sort_gaps_by_dag_and_flush_leverage(&mut gap_list);
                if fresh_available && ram_preempt && gap_list.len() > 128 {
                    gap_list.truncate(128);
                }
                if !fresh_available {
                    self.stats.tail_rounds += 1;
                }

                let m = gap_list.len() as u32;
                let plan = self.regime_ctrl.plan_tail(
                    regime,
                    m,
                    self.pacers[fastest_idx].p_clean(),
                    self.pacers[fastest_idx].burst_mean_pkts(),
                    total_bdp_pkts,
                    self.pacers[path_idx].pacing_bps(),
                    srtt_us,
                    fb_cadence_us,
                    self.chunk_size,
                    !fresh_available,
                    now_us,
                    self.tail_wait_until_us,
                );

                match plan {
                    TailPlan::ReactiveMds { parity_count }
                        if !fresh_available || !rx_credit_ok || max_fill >= 0.40 =>
                    {
                        let gid = self.alloc_gen_id();
                        let members = gap_list.clone();
                        let shard_len = self.max_chunk_len(&members);
                        let is_contig = is_contiguous_single_object(&self.index, &members);
                        let (obj_id, start_local) = self
                            .index
                            .locate_linear(members[0])
                            .map(|(oi, loc)| (self.index.objects[oi].manifest.object_id, loc))
                            .unwrap_or((0, 0));

                        if !is_contig {
                            let desc = GenDescriptor {
                                transfer_id: self.transfer_id,
                                object_id: obj_id,
                                gen_id: gid,
                                shard_len: shard_len as u16,
                                members: members.clone(),
                            };
                            self.gen_desc_queue.push_back(desc.clone());
                            if self.pacers[fastest_idx].p_clean() >= 0.005 {
                                self.gen_desc_queue.push_back(desc);
                            }
                        }

                        for &cid in &members {
                            self.tail_rr_queue.push_back((cid, 1, 0));
                        }
                        self.enqueue_parities_for_members(
                            gid,
                            obj_id,
                            start_local,
                            is_contig,
                            &members,
                            0,
                            parity_count as usize,
                        );
                        self.sent_gens.insert(
                            gid,
                            SentGenState {
                                object_id: obj_id,
                                start_local_cid: start_local,
                                contiguous: is_contig,
                                members,
                                next_parity_idx: parity_count as u8,
                                last_tx_us: now_us,
                            },
                        );

                        if !fresh_available
                            && let Some(wait_ts) = self.regime_ctrl.tail_stop_wait_until(
                                m + parity_count,
                                self.chunk_size,
                                self.pacers[path_idx].pacing_bps(),
                                srtt_us,
                                fb_cadence_us,
                                now_us,
                            )
                        {
                            self.tail_wait_until_us = wait_ts;
                        }
                    }
                    TailPlan::RepeatK { copies, spacing_us } => {
                        for &cid in &gap_list {
                            self.tail_rr_queue.push_back((cid, copies, spacing_us));
                        }
                        if !fresh_available
                            && let Some(wait_ts) = self.regime_ctrl.tail_stop_wait_until(
                                m * copies,
                                self.chunk_size,
                                self.pacers[path_idx].pacing_bps(),
                                srtt_us,
                                fb_cadence_us,
                                now_us,
                            )
                        {
                            self.tail_wait_until_us = wait_ts;
                        }
                    }
                    TailPlan::StopAndWaitFeedback { wait_until_us } => {
                        self.tail_wait_until_us = wait_until_us;
                    }
                    TailPlan::MultiPass1x | TailPlan::ReactiveMds { .. } => {
                        for &cid in &gap_list {
                            self.tail_rr_queue.push_back((cid, 1, 0));
                        }
                    }
                }
            }
        }

        // Pop newly scheduled descriptor or repair chunk if available.
        if let Some(desc) = self.gen_desc_queue.pop_front() {
            let wb = desc.encode().len() + ESTIMATED_QUIC_OVERHEAD_BYTES;
            self.pacers[path_idx].record_sent(now_us, wb, 0);
            self.stats.wire_bytes_sent += wb as u64;
            return Some(TransmitCmd::SendGenDescriptor {
                path_id,
                descriptor: desc,
            });
        }
        if let Some((cid, rem, spacing_us)) = self.tail_rr_queue.pop_front()
            && !self.is_leg_satisfied(cid)
        {
            if rem > 1 {
                self.tail_rr_queue.push_back((cid, rem - 1, spacing_us));
            }
            if let Some(cmd) = self.build_data_cmd(
                now_us,
                path_idx,
                cid,
                true,
                0,
                rem == 1 && !fresh_available,
                if rem > 1 { spacing_us } else { 0 },
            ) {
                return Some(cmd);
            }
        }

        // Fall back to fresh data if no repair was ready yet and credit permits.
        if can_send_fresh {
            return self.send_next_fresh(now_us, path_idx, regime);
        }

        // Nothing ready to send on this path right now -> mark app_limited!
        self.pacers[path_idx].mark_app_limited(now_us);
        self.pacers[path_idx].set_next_send_us(now_us.saturating_add(5_000));
        None
    }

    fn send_next_fresh(
        &mut self,
        now_us: u64,
        path_idx: usize,
        regime: Regime,
    ) -> Option<TransmitCmd> {
        let cid = self.next_fresh_cid;
        let (oidx, local_cid) = self.index.locate_linear(cid)?;
        let obj = &self.index.objects[oidx];
        let obj_end = obj.end_cid;
        let obj_id = obj.manifest.object_id;

        if obj.manifest.delivery_mode == ObjectDeliveryMode::IndependentFrames {
            let (frame, first, end) = obj.frame_bounds_for_local(local_cid);
            if first == local_cid {
                let bytes = obj.frame_wire_bytes(first, end);
                self.reserved_rx_bytes = self.reserved_rx_bytes.saturating_add(bytes);
                self.frame_reservations
                    .insert((oidx, frame), (end - first, bytes));
            }
        }
        self.next_fresh_cid += 1;
        let payload_len = self.chunks.get(&cid).map_or(self.chunk_size, Bytes::len);
        self.ledger.on_tx_buffered(payload_len);
        self.ledger.record_fresh_sent(now_us, payload_len);
        if self.relay_mode {
            self.relay_free_below_80pct = self.relay_free_below_80pct.saturating_sub(payload_len);
        }

        let proactive_enabled = matches!(
            regime,
            Regime::R1TinyProactive | Regime::R1TightRamProactive
        );

        let mut gen_id_for_pkt = 0u16;
        if proactive_enabled {
            if self.proact_block_obj.is_some() && self.proact_block_obj != Some(oidx) {
                self.flush_proactive_block(now_us, path_idx, regime);
            }
            self.proact_block_obj = Some(oidx);
            gen_id_for_pkt = self.next_gen_id;
            self.proact_block_buf.push(cid);

            if self.proact_block_buf.len() >= 64 || self.next_fresh_cid == obj_end {
                self.flush_proactive_block(now_us, path_idx, regime);
            }
        } else if !self.proact_block_buf.is_empty() {
            self.flush_proactive_block(now_us, path_idx, Regime::R1TightRamProactive);
        }

        let _ = (obj_id, local_cid);
        self.build_data_cmd(
            now_us,
            path_idx,
            cid,
            false,
            gen_id_for_pkt,
            self.next_fresh_cid == self.index.total_chunks,
            0,
        )
    }

    fn flush_proactive_block(&mut self, now_us: u64, path_idx: usize, regime: Regime) {
        if self.proact_block_buf.is_empty() {
            return;
        }
        let members = std::mem::take(&mut self.proact_block_buf);
        let oidx = self.proact_block_obj.take().unwrap_or(0);
        let gid = self.alloc_gen_id();
        let p_clean = self.pacers[path_idx].p_clean();
        let l_burst = self.pacers[path_idx].burst_mean_pkts();
        let r =
            self.regime_ctrl
                .proactive_mds_parity(regime, members.len() as u32, p_clean, l_burst);
        let obj_id = self.index.objects[oidx].manifest.object_id;
        let start_local = members[0] - self.index.objects[oidx].start_cid;
        if r > 0 {
            self.enqueue_parities_for_members(
                gid,
                obj_id,
                start_local,
                true,
                &members,
                0,
                r as usize,
            );
        }
        self.sent_gens.insert(
            gid,
            SentGenState {
                object_id: obj_id,
                start_local_cid: start_local,
                contiguous: true,
                members,
                next_parity_idx: r as u8,
                last_tx_us: now_us,
            },
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn build_data_cmd(
        &mut self,
        now_us: u64,
        path_idx: usize,
        linear_cid: u32,
        is_retx: bool,
        gen_id: u16,
        is_tail_beat: bool,
        extra_spacing_us: u64,
    ) -> Option<TransmitCmd> {
        let payload = self.chunks.get(&linear_cid)?.clone();
        let (oidx, local_cid) = self.index.locate_linear(linear_cid)?;
        let manifest = &self.index.objects[oidx].manifest;
        let path_id = self.pacers[path_idx].path_id();
        let seq = self.pacers[path_idx].alloc_tx_seq();

        let mut flags = 0u8;
        if is_retx {
            flags |= FLAG_IS_RETX;
        }
        if is_tail_beat {
            flags |= FLAG_IS_TAIL_BEAT;
        }
        if matches!(manifest.compression, ObjectCompression::ZstdFrames { .. }) {
            // Incompressible frames bypass zstd. Match the per-frame AEAD AAD.
            let (idx, _, _) = self.index.objects[oidx].frame_bounds_for_local(local_cid);
            if manifest
                .frames
                .get(idx as usize)
                .is_none_or(|f| f.is_compressed)
            {
                flags |= FLAG_IS_COMPRESSED_FRAME;
            }
        }
        if manifest.e2e_encrypted {
            flags |= FLAG_IS_E2E_ENCRYPTED;
        }

        let header = BulkDatagramHeader {
            transfer_id: self.transfer_id,
            object_id: manifest.object_id,
            chunk_id: local_cid,
            path_tx_seq: seq,
            send_time_us: now_us as u32,
            flags,
            gen_id,
            reserved: 0,
        };

        let wb = BULK_DATAGRAM_HEADER_LEN + payload.len() + ESTIMATED_QUIC_OVERHEAD_BYTES;
        self.pacers[path_idx].record_sent(now_us, wb, extra_spacing_us);
        self.sender_last_tx_us[linear_cid as usize] = now_us;
        self.sender_last_tx_path[linear_cid as usize] = path_idx;
        self.sender_tx_count[linear_cid as usize] =
            self.sender_tx_count[linear_cid as usize].saturating_add(1);

        if is_retx {
            self.stats.retransmits += 1;
        } else {
            self.stats.fresh_sent += 1;
        }
        self.stats.wire_bytes_sent += wb as u64;

        Some(TransmitCmd::SendChunk {
            path_id,
            header,
            payload,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn enqueue_parities_for_members(
        &mut self,
        gen_id: u16,
        object_id: u32,
        start_local_cid: u32,
        contiguous: bool,
        members: &[u32],
        start_parity_idx: u8,
        count: usize,
    ) {
        if members.is_empty() || members.len() > MAX_SOURCE_SHARDS || count == 0 {
            return;
        }
        let mut slices: Vec<&[u8]> = Vec::with_capacity(members.len());
        let mut shard_len = 0usize;
        for &cid in members {
            let Some(b) = self.chunks.get(&cid) else {
                return;
            };
            shard_len = shard_len.max(b.len());
            slices.push(b.as_ref());
        }
        if shard_len == 0 {
            return;
        }
        for offset in 0..count {
            let p_idx = usize::from(start_parity_idx) + offset;
            if p_idx >= crate::gf256::MAX_PARITY_SHARDS {
                break;
            }
            if let Ok(parity_vec) = self.codec.encode_single_parity(&slices, p_idx, shard_len) {
                self.parity_queue.push_back(QueuedParity {
                    gen_id,
                    object_id,
                    start_local_cid,
                    parity_idx: p_idx as u8,
                    source_count: members.len() as u8,
                    shard_len: shard_len as u16,
                    contiguous,
                    members: members.to_vec(),
                    payload: Bytes::from(parity_vec),
                });
            }
        }
    }

    fn collect_eligible_gaps(
        &self,
        now_us: u64,
        defer_us: u64,
        fb_cadence_us: u64,
        fresh_available: bool,
        can_send_fresh: bool,
    ) -> Vec<u32> {
        let mut gap_list: Vec<u32> = self
            .sender_gaps
            .iter()
            .filter(|&(&cid, &rep_t)| {
                let orig_p = self.sender_last_tx_path[cid as usize];
                let orig_cd = self.pacers[orig_p]
                    .srtt_us()
                    .max(self.pacers[orig_p].base_rtt_us())
                    .saturating_add(self.pacers[orig_p].rx_jitter_p99_us())
                    .saturating_add(fb_cadence_us);
                !self.is_leg_satisfied(cid)
                    && self.chunks.contains_key(&cid)
                    && now_us.saturating_sub(rep_t) >= defer_us
                    && now_us.saturating_sub(self.sender_last_tx_us[cid as usize])
                        >= self.hop_reordering_us
                    && (self.sender_tx_count[cid as usize] <= 1
                        || now_us.saturating_sub(self.sender_last_tx_us[cid as usize]) >= orig_cd)
            })
            .map(|(&cid, _)| cid)
            .collect();

        // Tail / window-blocked scan for unacked chunks past original path's cooldown.
        if gap_list.is_empty() && (!fresh_available || !can_send_fresh) {
            let scan_end = if !fresh_available {
                self.next_fresh_cid
            } else {
                self.next_fresh_cid
                    .min(self.sender_cum_prefix.saturating_add(1024))
            };
            for cid in self.sender_cum_prefix..scan_end {
                let orig_p = self.sender_last_tx_path[cid as usize];
                let orig_cd = self.pacers[orig_p]
                    .srtt_us()
                    .max(self.pacers[orig_p].base_rtt_us())
                    .saturating_add(self.pacers[orig_p].rx_jitter_p99_us())
                    .saturating_add(fb_cadence_us);
                if !self.is_leg_satisfied(cid)
                    && self.chunks.contains_key(&cid)
                    && now_us.saturating_sub(self.sender_last_tx_us[cid as usize])
                        >= orig_cd.max(self.hop_reordering_us)
                {
                    gap_list.push(cid);
                    if gap_list.len() >= 192 {
                        break;
                    }
                }
            }
        }
        gap_list
    }

    fn sort_gaps_by_dag_and_flush_leverage(&self, gap_list: &mut [u32]) {
        let hot_score: HashMap<u32, u64> = self
            .hot_objects_est
            .iter()
            .map(|&(obj_id, gaps, buf)| {
                let denom = (u64::from(gaps) * (self.chunk_size as u64)).max(1);
                // Scaled by 1000 for crisp integer comparison of `H_j / (G_j * L)`.
                (obj_id, u64::from(buf).saturating_mul(1000) / denom)
            })
            .collect();

        gap_list.sort_by(|&a, &b| {
            let (oa, la) = self.index.locate_linear(a).unwrap_or((0, a));
            let (ob, lb) = self.index.locate_linear(b).unwrap_or((0, b));
            let dag_a = self.active_dag_dependents(oa);
            let dag_b = self.active_dag_dependents(ob);
            let id_a = self.index.objects[oa].manifest.object_id;
            let id_b = self.index.objects[ob].manifest.object_id;
            let lev_a = hot_score.get(&id_a).copied().unwrap_or(0);
            let lev_b = hot_score.get(&id_b).copied().unwrap_or(0);
            let prio_a = self.index.objects[oa].manifest.priority;
            let prio_b = self.index.objects[ob].manifest.priority;

            // Strict priority boost for DAG blockers, then flush leverage H_j / (G_j * L),
            // then explicit object priority, then earliest object/chunk.
            dag_b
                .cmp(&dag_a)
                .then_with(|| lev_b.cmp(&lev_a))
                .then_with(|| prio_b.cmp(&prio_a))
                .then_with(|| oa.cmp(&ob))
                .then_with(|| la.cmp(&lb))
        });
    }

    fn active_dag_dependents(&self, oidx: usize) -> usize {
        self.dag_dependents.get(oidx).map_or(0, |deps| {
            deps.iter()
                .filter(|&&d| {
                    self.obj_acked_counts[d] < self.index.objects[d].manifest.total_chunks
                })
                .count()
        })
    }

    fn is_leg_satisfied(&self, cid: u32) -> bool {
        let i = cid as usize;
        if i >= self.acked.len() {
            return true;
        }
        self.acked[i] || (self.relay_mode && i < self.relay_custody.len() && self.relay_custody[i])
    }

    fn mark_acked(&mut self, cid: u32) -> bool {
        let i = cid as usize;
        if i >= self.acked.len() || self.acked[i] {
            return false;
        }
        self.acked[i] = true;
        self.acked_count += 1;
        self.stats.acked_chunks = self.acked_count;
        self.sender_gaps.remove(&cid);

        // Release TX RAM (keep replay payload only in relay mode until CommitAck).
        if let Some(bytes) = if self.relay_mode {
            self.chunks.get(&cid).map(Bytes::len)
        } else {
            self.chunks.remove(&cid).map(|b| b.len())
        } {
            self.ledger.on_tx_released(bytes);
        }

        if let Some((oidx, local)) = self.index.locate_linear(cid) {
            let obj = &self.index.objects[oidx];
            if obj.manifest.delivery_mode == ObjectDeliveryMode::IndependentFrames {
                let (frame, _, _) = obj.frame_bounds_for_local(local);
                if let Some((remaining, bytes)) = self.frame_reservations.get_mut(&(oidx, frame)) {
                    *remaining -= 1;
                    if *remaining == 0 {
                        self.reserved_rx_bytes = self.reserved_rx_bytes.saturating_sub(*bytes);
                        self.frame_reservations.remove(&(oidx, frame));
                    }
                }
            }
            self.obj_acked_counts[oidx] += 1;
            if self.obj_acked_counts[oidx] == self.index.objects[oidx].manifest.total_chunks {
                self.events.push_back(BulkEvent::ObjectCompleted {
                    object_id: self.index.objects[oidx].manifest.object_id,
                });
            }
        }
        if self.acked_count == self.index.total_chunks {
            self.events.push_back(BulkEvent::TransferCompleted {
                transfer_id: self.transfer_id,
            });
        }
        true
    }

    fn fastest_healthy_path_idx(&self) -> usize {
        self.pacers
            .iter()
            .enumerate()
            .filter(|(_, p)| !p.in_blackout())
            .min_by_key(|(_, p)| p.min_rtt_us())
            .map(|(i, _)| i)
            .unwrap_or(0)
    }

    fn alloc_gen_id(&mut self) -> u16 {
        let gid = self.next_gen_id;
        self.next_gen_id = self.next_gen_id.wrapping_add(1).max(1);
        gid
    }

    fn max_chunk_len(&self, members: &[u32]) -> usize {
        members
            .iter()
            .filter_map(|cid| self.chunks.get(cid).map(Bytes::len))
            .max()
            .unwrap_or(self.chunk_size)
    }

    fn update_regime(&mut self, path_idx: usize, regime: Regime) {
        if self.last_regimes[path_idx] != regime {
            self.last_regimes[path_idx] = regime;
            self.events.push_back(BulkEvent::RegimeChanged {
                path_id: self.pacers[path_idx].path_id(),
                regime,
            });
        }
    }
}

fn is_contiguous_single_object(index: &ObjectIndex, members: &[u32]) -> bool {
    if members.is_empty() {
        return false;
    }
    let Some((first_obj, _)) = index.locate_linear(members[0]) else {
        return false;
    };
    let end_cid = index.objects[first_obj].end_cid;
    for w in members.windows(2) {
        if w[1] != w[0] + 1 || w[1] >= end_cid {
            return false;
        }
    }
    true
}

// ---------------------------------------------------------------------------
// BulkReceiver (sans-IO)
// ---------------------------------------------------------------------------

/// Sliding bitmap of source and parity packets before decoding. A successful
/// decode conceals loss from object-level NACKs. Measure paths independently,
/// counting only packets observed before the previous feedback interval.
#[derive(Default)]
struct PathSamples {
    seen: [u64; 32],
    highest: u32,
    snapshot: u32,
    snapshot_us: u64,
    mature: u32,
}

impl PathSamples {
    const CAP: u32 = 2048;

    fn observe(&mut self, seq: u32) {
        if seq == 0 || self.highest.saturating_sub(seq) >= Self::CAP {
            return;
        }
        if seq > self.highest {
            if seq - self.highest >= Self::CAP {
                self.seen.fill(0);
            } else {
                for n in self.highest + 1..=seq {
                    self.seen[n as usize / 64 % 32] &= !(1 << (n % 64));
                }
            }
            self.highest = seq;
        }
        self.seen[seq as usize / 64 % 32] |= 1 << (seq % 64);
    }

    fn sample(&mut self, now_us: u64, reorder_us: u64) -> Option<(u16, u16, f64)> {
        if self.snapshot == 0 || now_us.saturating_sub(self.snapshot_us) >= reorder_us {
            self.mature = self.snapshot;
            self.snapshot = self.highest;
            self.snapshot_us = now_us;
        }
        let start = self.highest.saturating_sub(Self::CAP);
        let span = self.mature.saturating_sub(start);
        if span < 96 {
            return None;
        }
        let mut missing = 0u16;
        let mut runs = 0u16;
        let mut prev_lost = false;
        for n in start + 1..=self.mature {
            let lost = self.seen[n as usize / 64 % 32] & (1 << (n % 64)) == 0;
            runs += u16::from(lost && !prev_lost);
            missing += u16::from(lost);
            prev_lost = lost;
        }
        let burst = f64::from(missing) / f64::from(runs.max(1));
        Some((missing, span as u16, burst.max(1.0)))
    }
}

struct RxPathTracker {
    samples: PathSamples,
    base_rtt_us: u64,
    min_owd_window: VecDeque<(u64, i32)>,
    excess_delays: VecDeque<u64>,
    reorder_window_us: u64,
    last_decay_us: u64,
    n_nacked: u64,
    n_late_cancels: u64,
    interval_late_cancels: u32,
    delivered_bytes_total: u64,
    interval_min_owd_offset: Option<i32>,
    interval_min_owd_send_us: u32,
    interval_min_owd_rx_us: u32,
    ecn_seen_since_fb: bool,
}

impl RxPathTracker {
    fn new(cfg: &PathConfig) -> Self {
        let is_mux = cfg.kind == crate::pacer::PathKind::ReliableUnderlayMux;
        let init_w = if is_mux {
            (cfg.base_rtt_us * 5 / 4).max(200_000)
        } else if cfg.has_tcp_mux_leg {
            300_000
        } else {
            (cfg.base_rtt_us / 10).clamp(25_000, 60_000)
        };
        Self {
            base_rtt_us: cfg.base_rtt_us.max(5_000),
            samples: PathSamples::default(),
            min_owd_window: VecDeque::with_capacity(64),
            excess_delays: VecDeque::with_capacity(256),
            reorder_window_us: init_w,
            last_decay_us: 0,
            n_nacked: 0,
            n_late_cancels: 0,
            interval_late_cancels: 0,
            delivered_bytes_total: 0,
            interval_min_owd_offset: None,
            interval_min_owd_send_us: 0,
            interval_min_owd_rx_us: 0,
            ecn_seen_since_fb: false,
        }
    }

    fn on_packet(
        &mut self,
        now_us: u64,
        header: &BulkDatagramHeader,
        wire_bytes: usize,
        ecn_ce: bool,
    ) {
        self.samples.observe(header.path_tx_seq);
        self.delivered_bytes_total = self.delivered_bytes_total.saturating_add(wire_bytes as u64);
        if ecn_ce {
            self.ecn_seen_since_fb = true;
        }

        // Clock-skew-free excess delay tracking using wrapping signed 32-bit OWD offset.
        let now_u32 = now_us as u32;
        let offset = now_u32.wrapping_sub(header.send_time_us) as i32;

        if self
            .interval_min_owd_offset
            .is_none_or(|cur| offset.wrapping_sub(cur) < 0)
        {
            self.interval_min_owd_offset = Some(offset);
            self.interval_min_owd_send_us = header.send_time_us;
            self.interval_min_owd_rx_us = now_u32;
        }

        // Keep only candidate minima. A newer, smaller offset outlives
        // every larger sample before it, even across a 32-bit clock wrap.
        while self
            .min_owd_window
            .back()
            .is_some_and(|&(_, prev)| offset.wrapping_sub(prev) <= 0)
        {
            self.min_owd_window.pop_back();
        }
        self.min_owd_window.push_back((now_us, offset));
        while let Some(&(ts, _)) = self.min_owd_window.front() {
            if now_us.saturating_sub(ts) > 10_000_000 {
                self.min_owd_window.pop_front();
            } else {
                break;
            }
        }
        let min_off = self.min_owd_window.front().map_or(offset, |&(_, off)| off);
        let excess = offset.wrapping_sub(min_off).max(0) as u64;
        if excess < 1_500_000 {
            if self.excess_delays.len() >= 256 {
                self.excess_delays.pop_front();
            }
            self.excess_delays.push_back(excess);
        }
    }

    fn jitter_quantile_us(&self, q: f64) -> u64 {
        if self.excess_delays.is_empty() {
            return 15_000;
        }
        let mut sorted: Vec<u64> = self.excess_delays.iter().copied().collect();
        sorted.sort_unstable();
        let idx = (((sorted.len() - 1) as f64) * q).round() as usize;
        sorted[idx.min(sorted.len() - 1)]
    }

    fn effective_reorder_window_us(&self) -> u64 {
        let j99 = self.jitter_quantile_us(0.99);
        self.reorder_window_us.max((j99 * 5) / 4).max(15_000)
    }

    fn record_late_cancel(&mut self, now_us: u64) {
        self.n_late_cancels += 1;
        self.interval_late_cancels = self.interval_late_cancels.saturating_add(1);
        self.last_decay_us = now_us;
        if self.n_nacked >= 10 {
            let fp_rate = (self.n_late_cancels as f64) / (self.n_nacked as f64);
            if fp_rate > 0.08 {
                self.reorder_window_us =
                    ((self.reorder_window_us as f64) * 1.25).min(600_000.0) as u64;
            }
        }
    }

    fn maybe_decay_window(&mut self, now_us: u64) {
        let decay_interval = self.base_rtt_us.saturating_mul(4).max(100_000);
        if self.last_decay_us == 0 {
            self.last_decay_us = now_us;
            return;
        }
        if now_us.saturating_sub(self.last_decay_us) >= decay_interval {
            self.reorder_window_us = ((self.reorder_window_us as f64) * 0.95).max(15_000.0) as u64;
            self.last_decay_us = now_us;
        }
    }
}

struct RxObjectState {
    /// Contiguous local prefix flushed so far.
    prefix: u32,
    /// Out-of-order buffered chunks (`local_cid -> Bytes`).
    ooo: BTreeMap<u32, Bytes>,
    /// Total unique chunks received for this object.
    received_count: u32,
    /// Per-frame received count for `IndependentFrames`.
    frame_counts: HashMap<u32, u32>,
    /// Flushed independent frame indices.
    flushed_frames: BTreeSet<u32>,
    /// Flushed local chunk indices for `Seekable` mode.
    flushed_seekable: BTreeSet<u32>,
    completed: bool,
}

impl RxObjectState {
    fn new() -> Self {
        Self {
            prefix: 0,
            ooo: BTreeMap::new(),
            received_count: 0,
            frame_counts: HashMap::new(),
            flushed_frames: BTreeSet::new(),
            flushed_seekable: BTreeSet::new(),
            completed: false,
        }
    }

    fn buffered_bytes(&self) -> usize {
        self.ooo.values().map(Bytes::len).sum()
    }
}

struct RxFecGen {
    members: Vec<u32>,
    shard_len: usize,
    /// Source shard payloads already captured (keyed by index `0..members.len()`).
    sources: BTreeMap<usize, Bytes>,
    /// Parity payloads captured (keyed by `parity_idx`).
    parities: BTreeMap<usize, Bytes>,
    first_seen_us: u64,
    decoded: bool,
}

impl RxFecGen {
    fn new(members: Vec<u32>, shard_len: usize, now_us: u64) -> Self {
        Self {
            members,
            shard_len,
            sources: BTreeMap::new(),
            parities: BTreeMap::new(),
            first_seen_us: now_us,
            decoded: false,
        }
    }

    fn rank(&self) -> usize {
        self.sources.len() + self.parities.len()
    }

    fn deficit(&self) -> usize {
        self.members.len().saturating_sub(self.rank())
    }
}

/// Deterministic sans-IO bulk transfer receiver enforcing hard 80%/20% memory bounds,
/// adaptive reorder maturity, GF(2^8) MDS decoding, and idempotent feedback generation.
pub struct BulkReceiver {
    transfer_id: u32,
    budget: MemoryBudget,
    codec: Gf256Codec,
    index: ObjectIndex,
    obj_states: Vec<RxObjectState>,
    rx_paths: Vec<RxPathTracker>,
    path_id_to_idx: HashMap<u16, usize>,
    multipath_owd_spread_us: u64,

    // Memory accounting
    current_ram_bytes: usize,
    peak_ram_bytes: usize,

    // Gap / NACK / FEC tracking
    highest_linear_cid: Option<u32>,
    gap_seen: BTreeMap<u32, u64>,
    nacked: BTreeSet<u32>,
    fec_gens: BTreeMap<u16, RxFecGen>,
    cid_to_gens: HashMap<u32, Vec<u16>>,
    orphan_parities: HashMap<u16, Vec<(u8, u16, Bytes)>>,
    decoded_gens_recent: VecDeque<u16>,
    /// Bounded recent flushed chunk ring (max 128 chunks) solely to supply source bytes
    /// to proactive/reactive MDS decoding if an early chunk flushed before parity arrived.
    recent_flushed: VecDeque<(u32, Bytes)>,
    recent_flushed_map: HashMap<u32, Bytes>,

    // Output queues & stats
    delivered: VecDeque<DeliveredChunk>,
    events: VecDeque<BulkEvent>,
    stats: ReceiverStats,
}

impl BulkReceiver {
    pub fn new(transfer_id: u32, budget: MemoryBudget, paths: Vec<PathConfig>) -> Result<Self> {
        if paths.is_empty() {
            return Err(BulkError::InvalidState(
                "BulkReceiver requires at least one path".into(),
            ));
        }
        let max_rtt = paths.iter().map(|p| p.base_rtt_us).max().unwrap_or(0);
        let min_rtt = paths.iter().map(|p| p.base_rtt_us).min().unwrap_or(0);
        let spread = max_rtt.saturating_sub(min_rtt) / 2;

        let mut path_id_to_idx = HashMap::with_capacity(paths.len());
        let mut rx_paths = Vec::with_capacity(paths.len());
        for (i, cfg) in paths.iter().enumerate() {
            if path_id_to_idx.insert(cfg.path_id, i).is_some() {
                return Err(BulkError::InvalidState(format!(
                    "duplicate path_id {}",
                    cfg.path_id
                )));
            }
            rx_paths.push(RxPathTracker::new(cfg));
        }

        Ok(Self {
            transfer_id,
            budget,
            codec: Gf256Codec::new(),
            index: ObjectIndex::default(),
            obj_states: Vec::new(),
            rx_paths,
            path_id_to_idx,
            multipath_owd_spread_us: spread,
            current_ram_bytes: 0,
            peak_ram_bytes: 0,
            highest_linear_cid: None,
            gap_seen: BTreeMap::new(),
            nacked: BTreeSet::new(),
            fec_gens: BTreeMap::new(),
            cid_to_gens: HashMap::new(),
            orphan_parities: HashMap::new(),
            decoded_gens_recent: VecDeque::with_capacity(64),
            recent_flushed: VecDeque::with_capacity(128),
            recent_flushed_map: HashMap::with_capacity(128),
            delivered: VecDeque::new(),
            events: VecDeque::new(),
            stats: ReceiverStats::default(),
        })
    }

    pub fn register_object(&mut self, manifest: ObjectManifest) -> Result<()> {
        if manifest.transfer_id != self.transfer_id {
            return Err(BulkError::InvalidState(format!(
                "manifest transfer_id {} != {}",
                manifest.transfer_id, self.transfer_id
            )));
        }
        let mut state = RxObjectState::new();
        state.completed = manifest.total_chunks == 0;
        self.index.register(manifest)?;
        self.obj_states.push(state);
        self.stats.total_chunks = self.index.total_chunks;
        Ok(())
    }

    pub fn is_complete(&self) -> bool {
        self.index.total_chunks > 0 && self.stats.unique_received >= self.index.total_chunks
    }

    pub fn poll_delivered(&mut self) -> Option<DeliveredChunk> {
        self.delivered.pop_front()
    }

    pub fn poll_event(&mut self) -> Option<BulkEvent> {
        self.events.pop_front()
    }

    pub fn stats(&self) -> ReceiverStats {
        ReceiverStats {
            current_ram_bytes: self.current_ram_bytes,
            peak_ram_bytes: self.peak_ram_bytes,
            ..self.stats
        }
    }

    pub fn reorder_window_us(&self, path_id: u16) -> Option<u64> {
        self.path_id_to_idx
            .get(&path_id)
            .map(|&idx| self.rx_paths[idx].effective_reorder_window_us())
    }

    pub fn free_ram_bytes(&self) -> usize {
        self.budget
            .max_rx_bytes
            .saturating_sub(self.current_ram_bytes)
    }

    pub fn has_chunk_linear(&self, linear_cid: u32) -> bool {
        let Some((oidx, local)) = self.index.locate_linear(linear_cid) else {
            return false;
        };
        let obj = &self.index.objects[oidx];
        let st = &self.obj_states[oidx];
        match obj.manifest.delivery_mode {
            ObjectDeliveryMode::MonolithicStream => {
                local < st.prefix || st.ooo.contains_key(&local)
            }
            ObjectDeliveryMode::IndependentFrames => {
                let (fidx, _, _) = obj.frame_bounds_for_local(local);
                st.flushed_frames.contains(&fidx) || st.ooo.contains_key(&local)
            }
            ObjectDeliveryMode::Seekable => {
                st.flushed_seekable.contains(&local) || st.ooo.contains_key(&local)
            }
        }
    }

    /// Global contiguous flushed/received prefix across all registered objects.
    pub fn global_contiguous_prefix(&self) -> u32 {
        let mut acc = 0u32;
        for (oidx, obj) in self.index.objects.iter().enumerate() {
            let st = &self.obj_states[oidx];
            if st.completed {
                acc += obj.manifest.total_chunks;
            } else {
                acc += st.prefix;
                break;
            }
        }
        acc
    }

    /// Register a non-contiguous Reactive MDS generation descriptor (idempotent).
    pub fn handle_gen_descriptor(
        &mut self,
        now_us: u64,
        desc: GenDescriptor,
    ) -> Result<Option<usize>> {
        if desc.transfer_id != self.transfer_id || desc.members.is_empty() {
            return Ok(None);
        }
        let gen_id = desc.gen_id;
        if self.fec_gens.contains_key(&gen_id) || self.decoded_gens_recent.contains(&gen_id) {
            return Ok(None);
        }

        if desc.members.len() > MAX_SOURCE_SHARDS
            || desc
                .members
                .iter()
                .any(|&cid| self.index.locate_linear(cid).is_none())
            || desc.members.iter().copied().collect::<BTreeSet<_>>().len() != desc.members.len()
        {
            return Err(BulkError::InvalidWireFormat("invalid FEC members".into()));
        }
        let shard_len = self.validate_shards(&desc.members, desc.shard_len)?;
        self.reserve_generation(desc.members.len(), shard_len)?;
        let mut fgen = RxFecGen::new(desc.members.clone(), shard_len, now_us);
        for (pos, &cid) in desc.members.iter().enumerate() {
            self.cid_to_gens.entry(cid).or_default().push(gen_id);
            if let Some(payload) = self.fetch_cached_chunk_bytes(cid) {
                fgen.sources.insert(pos, payload);
            }
        }
        if let Some(orphans) = self.orphan_parities.remove(&gen_id) {
            for (p_idx, s_len, payload) in orphans {
                if fgen.shard_len == usize::from(s_len) {
                    fgen.parities.entry(usize::from(p_idx)).or_insert(payload);
                }
            }
        }
        self.fec_gens.insert(gen_id, fgen);
        let recovered = self.try_decode_gen(gen_id)?;
        Ok(recovered)
    }

    /// Process an incoming bulk data, parity, or probe datagram.
    pub fn handle_datagram(
        &mut self,
        now_us: u64,
        path_id: u16,
        header: &BulkDatagramHeader,
        sub: Option<ParitySubHeader>,
        payload: Bytes,
        ecn_ce: bool,
    ) -> Result<RxHandleOutcome> {
        if header.transfer_id != self.transfer_id {
            return Err(BulkError::InvalidState(format!(
                "datagram transfer_id {} != {}",
                header.transfer_id, self.transfer_id
            )));
        }
        let pidx = *self
            .path_id_to_idx
            .get(&path_id)
            .ok_or_else(|| BulkError::InvalidState(format!("unknown path_id {path_id}")))?;

        let wire_bytes = BULK_DATAGRAM_HEADER_LEN
            + if sub.is_some() {
                PARITY_SUB_HEADER_LEN
            } else {
                0
            }
            + payload.len()
            + ESTIMATED_QUIC_OVERHEAD_BYTES;
        self.rx_paths[pidx].on_packet(now_us, header, wire_bytes, ecn_ce);

        // 1. Probe packet -> request immediate feedback echo.
        if header.is_probe() {
            self.events.push_back(BulkEvent::ProbeReceived {
                path_id,
                echo_send_time_us: header.send_time_us,
            });
            return Ok(RxHandleOutcome::ProbeAckNeeded);
        }

        // 2. Parity packet -> insert into active/contiguous FEC generation and attempt decode.
        if header.is_parity() {
            let sub = sub.ok_or_else(|| {
                BulkError::InvalidWireFormat("parity datagram missing ParitySubHeader".into())
            })?;
            return self.handle_parity(now_us, header, sub, payload);
        }

        // 3. Data chunk packet.
        let Some((oidx, linear_cid)) = self.index.to_linear(header.object_id, header.chunk_id)
        else {
            return Ok(RxHandleOutcome::Duplicate);
        };

        let object = &self.index.objects[oidx];
        if header.is_e2e_encrypted() != object.manifest.e2e_encrypted {
            return Err(BulkError::InvalidWireFormat(
                "data encryption flag differs from manifest".into(),
            ));
        }
        if payload.len() != object.chunk_expected_wire_len(header.chunk_id) {
            return Err(BulkError::InvalidWireFormat(
                "incorrect data payload length".into(),
            ));
        }
        let outcome = self.insert_chunk(oidx, header.chunk_id, linear_cid, payload.clone());
        match outcome {
            RxHandleOutcome::Accepted => {
                self.gap_seen.remove(&linear_cid);
                if self.nacked.remove(&linear_cid) && !header.is_retx() {
                    self.rx_paths[pidx].record_late_cancel(now_us);
                }
                if let Some(prev_hi) = self.highest_linear_cid {
                    if linear_cid > prev_hi + 1 {
                        let limit = linear_cid.min(prev_hi.saturating_add(2048));
                        for missing in (prev_hi + 1)..limit {
                            if !self.has_chunk_linear(missing) {
                                self.gap_seen.entry(missing).or_insert(now_us);
                            }
                        }
                    }
                    self.highest_linear_cid = Some(prev_hi.max(linear_cid));
                } else {
                    for missing in 0..linear_cid.min(2048) {
                        self.gap_seen.entry(missing).or_insert(now_us);
                    }
                    self.highest_linear_cid = Some(linear_cid);
                }
            }
            RxHandleOutcome::Duplicate => {
                // Still feed duplicate source bytes to active FEC generations in case a prior
                // early-flushed chunk is part of an active Reactive/Proactive generation!
            }
            RxHandleOutcome::RamFull => {
                // CRITICAL INVARIANT: RamFull is backpressure, NOT a network drop.
                // Never insert into `gap_seen` or `nacked`!
                return Ok(RxHandleOutcome::RamFull);
            }
            _ => {}
        }

        // Feed this chunk's bytes to any active FEC generations referencing `linear_cid`.
        if let Some(gids) = self.cid_to_gens.get(&linear_cid).cloned() {
            for gid in gids {
                if let Some(fgen) = self.fec_gens.get_mut(&gid)
                    && let Some(pos) = fgen.members.iter().position(|&c| c == linear_cid)
                {
                    fgen.sources.entry(pos).or_insert_with(|| payload.clone());
                }
                if let Some(recovered) = self.try_decode_gen(gid)? {
                    return Ok(RxHandleOutcome::GenerationDecoded {
                        gen_id: gid,
                        recovered_chunks: recovered,
                    });
                }
            }
        }

        Ok(outcome)
    }

    /// Build an idempotent [`BulkFeedback`] snapshot for `path_id` at `now_us`.
    pub fn build_feedback(&mut self, now_us: u64, path_id: u16) -> Result<BulkFeedback> {
        let pidx = *self
            .path_id_to_idx
            .get(&path_id)
            .ok_or_else(|| BulkError::InvalidState(format!("unknown path_id {path_id}")))?;
        self.rx_paths[pidx].maybe_decay_window(now_us);

        let cum_prefix = self.global_contiguous_prefix();
        let hi_excl = self.highest_linear_cid.map_or(0, |h| h + 1);

        // Prune gap_seen below cum_prefix or already received.
        let already_have: Vec<u32> = self
            .gap_seen
            .keys()
            .copied()
            .filter(|&c| c < cum_prefix || self.has_chunk_linear(c))
            .collect();
        for c in already_have {
            self.gap_seen.remove(&c);
            self.nacked.remove(&c);
        }

        // Build idempotent SACK ranges above cum_prefix.
        let mut sack_ranges = Vec::new();
        let scan_end = hi_excl.min(cum_prefix.saturating_add(32_768));
        let mut cur_start: Option<u32> = None;
        for cid in cum_prefix..scan_end {
            if self.has_chunk_linear(cid) {
                if cur_start.is_none() {
                    cur_start = Some(cid);
                }
            } else if let Some(st) = cur_start.take() {
                sack_ranges.push((st, cid));
                if sack_ranges.len() >= MAX_SACK_RANGES {
                    break;
                }
            }
        }
        if let Some(st) = cur_start
            && sack_ranges.len() < MAX_SACK_RANGES
        {
            sack_ranges.push((st, scan_end));
        }

        // Mature NACKs respecting adaptive reorder window `W_q` + multipath OWD spread.
        let maturity_us = self.rx_paths[pidx]
            .effective_reorder_window_us()
            .saturating_add(self.multipath_owd_spread_us);
        let mut nacks = Vec::new();
        for (&cid, &first_seen) in &self.gap_seen {
            if now_us.saturating_sub(first_seen) >= maturity_us {
                nacks.push(cid);
                if self.nacked.insert(cid) {
                    self.rx_paths[pidx].n_nacked += 1;
                }
                if nacks.len() >= MAX_FEEDBACK_NACKS {
                    break;
                }
            }
        }

        // Top 8 high-leverage objects ranked by `buffered_bytes / gaps`.
        let mut hl: Vec<(u32, u32, u32)> = Vec::new();
        for (oidx, obj) in self.index.objects.iter().enumerate() {
            let st = &self.obj_states[oidx];
            let gaps = obj.manifest.total_chunks.saturating_sub(st.received_count);
            let buf = st.buffered_bytes().min(u32::MAX as usize) as u32;
            if gaps > 0 && buf > 0 {
                hl.push((obj.manifest.object_id, gaps, buf));
            }
        }
        hl.sort_by(|a, b| {
            let la = u64::from(a.2) / u64::from(a.1).max(1);
            let lb = u64::from(b.2) / u64::from(b.1).max(1);
            lb.cmp(&la)
        });
        hl.truncate(MAX_HIGH_LEVERAGE_OBJECTS);

        // Open FEC deficits past maturity.
        let mut gen_deficits = Vec::new();
        for (&gid, fgen) in &self.fec_gens {
            if !fgen.decoded
                && fgen.deficit() > 0
                && now_us.saturating_sub(fgen.first_seen_us) >= maturity_us
            {
                gen_deficits.push((gid, fgen.deficit().min(u16::MAX as usize) as u16));
                if gen_deficits.len() >= 32 {
                    break;
                }
            }
        }

        let rp = &mut self.rx_paths[pidx];
        let min_owd_send_us = rp.interval_min_owd_send_us;
        let min_owd_rx_us = rp.interval_min_owd_rx_us;
        let ecn_marked = rp.ecn_seen_since_fb;
        let n_late = rp.interval_late_cancels;
        let delivered_bytes_total = rp.delivered_bytes_total;
        let observed = rp.samples.sample(now_us, maturity_us);
        // A reordered run looks like a burst until the missing packets
        // arrive. Only inflate parity for settled, contiguous losses.
        let burst = observed.map_or(1.0, |(_, _, burst)| burst);
        let l_burst_x100 = (burst * 100.0).round().clamp(100.0, 65_000.0) as u16;
        let path_sample = observed.map(|(lost, span, _)| (lost, span));

        // Reset per-interval accumulators.
        rp.interval_min_owd_offset = None;
        rp.interval_min_owd_send_us = 0;
        rp.interval_min_owd_rx_us = 0;
        rp.ecn_seen_since_fb = false;
        rp.interval_late_cancels = 0;

        let fill_permille = ((self.current_ram_bytes as u128 * 1000)
            / (self.budget.max_rx_bytes.max(1) as u128))
            .min(1000) as u16;

        Ok(BulkFeedback {
            transfer_id: self.transfer_id,
            path_id,
            min_owd_send_us,
            min_owd_rx_us,
            cum_prefix,
            sack_ranges,
            nacks,
            n_late,
            rx_free_bytes: self.free_ram_bytes() as u64,
            rx_ram_fill_permille: fill_permille,
            high_leverage_objects: hl,
            l_burst_x100,
            ecn_marked,
            delivered_bytes_total,
            all_done: self.is_complete(),
            decoded_gens: self.decoded_gens_recent.iter().copied().collect(),
            gen_deficits,
            path_sample,
        })
    }

    fn validate_shards(&self, members: &[u32], advertised: u16) -> Result<usize> {
        let expected = members
            .iter()
            .filter_map(|&cid| self.index.locate_linear(cid))
            .map(|(index, local)| self.index.objects[index].chunk_expected_wire_len(local))
            .max()
            .unwrap_or_default();
        if expected == 0 || expected != usize::from(advertised) {
            return Err(BulkError::InvalidWireFormat(
                "invalid FEC shard length".into(),
            ));
        }
        Ok(expected)
    }

    fn remove_generation(&mut self, gen_id: u16) {
        if let Some(done) = self.fec_gens.remove(&gen_id) {
            for cid in done.members {
                if let Some(v) = self.cid_to_gens.get_mut(&cid) {
                    v.retain(|&x| x != gen_id);
                    if v.is_empty() {
                        self.cid_to_gens.remove(&cid);
                    }
                }
            }
        }
    }

    // Incomplete generations must not accumulate for the lifetime of a file.
    // Eviction merely forfeits optional coding gain. The missing data remains
    // unacknowledged and can be repaired systematically.
    fn reserve_generation(&mut self, members: usize, shard_len: usize) -> Result<()> {
        let budget = self.budget.max_rx_bytes / 5;
        let need = members * shard_len;
        if need > budget {
            return Err(BulkError::RamBudgetExceeded);
        }
        let mut used: usize = self
            .fec_gens
            .values()
            .map(|g| g.members.len() * g.shard_len)
            .sum();
        while used.saturating_add(need) > budget || self.fec_gens.len() >= 128 {
            let Some((&gid, old)) = self.fec_gens.iter().min_by_key(|(_, g)| g.first_seen_us)
            else {
                break;
            };
            used -= old.members.len() * old.shard_len;
            self.remove_generation(gid);
        }
        Ok(())
    }

    fn handle_parity(
        &mut self,
        now_us: u64,
        header: &BulkDatagramHeader,
        sub: ParitySubHeader,
        payload: Bytes,
    ) -> Result<RxHandleOutcome> {
        let gen_id = header.gen_id;
        if !(1..=MAX_SOURCE_SHARDS).contains(&usize::from(sub.source_count))
            || usize::from(sub.parity_idx) >= crate::gf256::MAX_PARITY_SHARDS
            || payload.is_empty()
            || payload.len() != usize::from(sub.shard_len)
        {
            return Err(BulkError::InvalidWireFormat(
                "invalid parity dimensions".into(),
            ));
        }
        if self.decoded_gens_recent.contains(&gen_id) {
            return Ok(RxHandleOutcome::Duplicate);
        }

        if !self.fec_gens.contains_key(&gen_id) {
            if sub.is_contiguous() {
                let Some((oidx, start_linear)) =
                    self.index.to_linear(header.object_id, header.chunk_id)
                else {
                    return Ok(RxHandleOutcome::Duplicate);
                };
                let count = u32::from(sub.source_count);
                let end_linear = start_linear
                    .saturating_add(count)
                    .min(self.index.objects[oidx].end_cid);
                let members: Vec<u32> = (start_linear..end_linear).collect();
                if members.len() != count as usize {
                    return Err(BulkError::InvalidWireFormat(
                        "FEC block crosses object boundary".into(),
                    ));
                }
                let shard_len = self.validate_shards(&members, sub.shard_len)?;
                self.reserve_generation(members.len(), shard_len)?;
                let mut fgen = RxFecGen::new(members.clone(), shard_len, now_us);
                for (pos, &cid) in members.iter().enumerate() {
                    self.cid_to_gens.entry(cid).or_default().push(gen_id);
                    if let Some(bytes) = self.fetch_cached_chunk_bytes(cid) {
                        fgen.sources.insert(pos, bytes);
                    }
                }
                self.fec_gens.insert(gen_id, fgen);
            } else {
                // Wait for GenDescriptor (bounded orphan cache to avoid unbounded RAM).
                if self.orphan_parities.len() < 32 {
                    let entry = self.orphan_parities.entry(gen_id).or_default();
                    if entry.len() < 64
                        && entry.iter().all(|(idx, _, _)| *idx != sub.parity_idx)
                        && (entry.len() + 1) * payload.len() <= self.budget.max_rx_bytes / 320
                    {
                        entry.push((sub.parity_idx, sub.shard_len, payload));
                    }
                }
                return Ok(RxHandleOutcome::ParityBuffered);
            }
        }

        if let Some(fgen) = self.fec_gens.get_mut(&gen_id) {
            if fgen.shard_len != usize::from(sub.shard_len)
                || fgen.members.len() != usize::from(sub.source_count)
            {
                return Err(BulkError::InvalidWireFormat(
                    "inconsistent FEC dimensions".into(),
                ));
            }
            fgen.parities
                .entry(usize::from(sub.parity_idx))
                .or_insert(payload);
        }

        if let Some(recovered) = self.try_decode_gen(gen_id)? {
            Ok(RxHandleOutcome::GenerationDecoded {
                gen_id,
                recovered_chunks: recovered,
            })
        } else {
            Ok(RxHandleOutcome::ParityBuffered)
        }
    }

    fn try_decode_gen(&mut self, gen_id: u16) -> Result<Option<usize>> {
        let can_decode = self
            .fec_gens
            .get(&gen_id)
            .is_some_and(|g| !g.decoded && !g.members.is_empty() && g.rank() >= g.members.len());
        if !can_decode {
            return Ok(None);
        }

        let (members, shard_len, sources, parities) = {
            let g = self.fec_gens.get(&gen_id).unwrap();
            (
                g.members.clone(),
                g.shard_len,
                g.sources.clone(),
                g.parities.clone(),
            )
        };

        let k = members.len();
        let mut missing_positions = Vec::new();
        for pos in 0..k {
            if !sources.contains_key(&pos) {
                missing_positions.push(pos);
            }
        }

        let mut recovered_count = 0usize;
        let mut admitted_all = true;
        if !missing_positions.is_empty() {
            let mut present_shards: Vec<(usize, &[u8])> =
                Vec::with_capacity(sources.len() + parities.len());
            for (&pos, b) in &sources {
                present_shards.push((pos, b.as_ref()));
            }
            for (&p_idx, b) in &parities {
                present_shards.push((k + p_idx, b.as_ref()));
            }

            let decoded_vecs =
                self.codec
                    .decode_missing(&present_shards, &missing_positions, k, shard_len)?;

            // Insert recovered chunks in ascending linear_cid order so prefix/frame flushes immediately!
            let mut recovered_pairs: Vec<(u32, Vec<u8>)> = missing_positions
                .into_iter()
                .zip(decoded_vecs)
                .map(|(pos, vec)| (members[pos], vec))
                .collect();
            recovered_pairs.sort_by_key(|&(cid, _)| cid);

            for (linear_cid, mut data) in recovered_pairs {
                if let Some((oidx, local)) = self.index.locate_linear(linear_cid) {
                    let expected = self.index.objects[oidx].chunk_expected_wire_len(local);
                    if data.len() > expected {
                        data.truncate(expected);
                    }
                    let outcome = self.insert_chunk(oidx, local, linear_cid, Bytes::from(data));
                    if outcome == RxHandleOutcome::Accepted {
                        recovered_count += 1;
                    }
                    if outcome == RxHandleOutcome::RamFull {
                        admitted_all = false;
                    } else {
                        self.gap_seen.remove(&linear_cid);
                        self.nacked.remove(&linear_cid);
                    }
                }
            }
        }

        self.remove_generation(gen_id);
        if self.decoded_gens_recent.len() >= 64 {
            self.decoded_gens_recent.pop_front();
        }
        // A decoded generation is a cumulative ACK of every member. A RAM
        // rejection must leave the missing payload eligible for retransmission.
        if admitted_all {
            self.decoded_gens_recent.push_back(gen_id);
        }
        self.stats.mds_generations_decoded += 1;
        self.stats.mds_chunks_recovered += recovered_count as u64;

        Ok(Some(recovered_count))
    }

    fn insert_chunk(
        &mut self,
        oidx: usize,
        local_cid: u32,
        linear_cid: u32,
        payload: Bytes,
    ) -> RxHandleOutcome {
        if self.has_chunk_linear(linear_cid) {
            self.stats.duplicates += 1;
            return RxHandleOutcome::Duplicate;
        }

        let obj_id = self.index.objects[oidx].manifest.object_id;
        let total_chunks = self.index.objects[oidx].manifest.total_chunks;
        let mode = self.index.objects[oidx].manifest.delivery_mode;
        let cbytes = payload.len();
        let soft_cap = self.budget.rx_soft_cap_bytes();

        match mode {
            ObjectDeliveryMode::MonolithicStream => {
                if local_cid == self.obj_states[oidx].prefix {
                    // Advances contiguous prefix immediately — NEVER rejected for RAM full!
                    self.record_recent_flushed(linear_cid, payload.clone());
                    self.delivered.push_back(DeliveredChunk {
                        object_id: obj_id,
                        chunk_id: local_cid,
                        linear_cid,
                        frame_index: None,
                        payload,
                    });
                    self.obj_states[oidx].prefix += 1;
                    self.obj_states[oidx].received_count += 1;
                    self.stats.unique_received += 1;

                    let base = self.index.objects[oidx].start_cid;
                    loop {
                        let p = self.obj_states[oidx].prefix;
                        let Some(next_bytes) = self.obj_states[oidx].ooo.remove(&p) else {
                            break;
                        };
                        let drained_linear = base + p;
                        self.current_ram_bytes =
                            self.current_ram_bytes.saturating_sub(next_bytes.len());
                        self.record_recent_flushed(drained_linear, next_bytes.clone());
                        self.delivered.push_back(DeliveredChunk {
                            object_id: obj_id,
                            chunk_id: p,
                            linear_cid: drained_linear,
                            frame_index: None,
                            payload: next_bytes,
                        });
                        self.obj_states[oidx].prefix += 1;
                    }
                    self.check_object_complete(oidx, obj_id, total_chunks);
                    RxHandleOutcome::Accepted
                } else {
                    let is_near_prefix =
                        local_cid <= self.obj_states[oidx].prefix.saturating_add(32);
                    let limit = if is_near_prefix {
                        self.budget.max_rx_bytes
                    } else {
                        soft_cap
                    };
                    if self.current_ram_bytes.saturating_add(cbytes) > limit {
                        self.stats.ram_full_drops += 1;
                        return RxHandleOutcome::RamFull;
                    }
                    self.obj_states[oidx].ooo.insert(local_cid, payload);
                    self.obj_states[oidx].received_count += 1;
                    self.stats.unique_received += 1;
                    self.current_ram_bytes = self.current_ram_bytes.saturating_add(cbytes);
                    self.peak_ram_bytes = self.peak_ram_bytes.max(self.current_ram_bytes);
                    RxHandleOutcome::Accepted
                }
            }
            ObjectDeliveryMode::IndependentFrames => {
                let (fidx, frame_start, frame_end) =
                    self.index.objects[oidx].frame_bounds_for_local(local_cid);
                let frame_len = frame_end - frame_start;
                let prev_count = self.obj_states[oidx]
                    .frame_counts
                    .get(&fidx)
                    .copied()
                    .unwrap_or(0);

                if prev_count + 1 == frame_len {
                    // Completes frame -> flush all chunks of this frame immediately, freeing RAM!
                    self.obj_states[oidx].received_count += 1;
                    self.stats.unique_received += 1;
                    let base = self.index.objects[oidx].start_cid;
                    for c in frame_start..frame_end {
                        let bytes = if c == local_cid {
                            payload.clone()
                        } else if let Some(b) = self.obj_states[oidx].ooo.remove(&c) {
                            self.current_ram_bytes = self.current_ram_bytes.saturating_sub(b.len());
                            b
                        } else {
                            continue;
                        };
                        let l_cid = base + c;
                        self.record_recent_flushed(l_cid, bytes.clone());
                        self.delivered.push_back(DeliveredChunk {
                            object_id: obj_id,
                            chunk_id: c,
                            linear_cid: l_cid,
                            frame_index: Some(fidx),
                            payload: bytes,
                        });
                    }
                    self.obj_states[oidx].frame_counts.remove(&fidx);
                    self.obj_states[oidx].flushed_frames.insert(fidx);

                    // Advance contiguous object prefix across flushed frames.
                    while self.obj_states[oidx].prefix < total_chunks {
                        let (pf, _, pf_end) = self.index.objects[oidx]
                            .frame_bounds_for_local(self.obj_states[oidx].prefix);
                        if self.obj_states[oidx].flushed_frames.contains(&pf) {
                            self.obj_states[oidx].prefix = pf_end;
                        } else {
                            break;
                        }
                    }
                    self.check_object_complete(oidx, obj_id, total_chunks);
                    RxHandleOutcome::Accepted
                } else {
                    // Already-open frames may use the reserved 20% emergency headroom;
                    // brand-new frames stop at 80% (`soft_cap`) so incomplete frames never deadlock!
                    let limit = if prev_count > 0 {
                        self.budget.max_rx_bytes
                    } else {
                        soft_cap
                    };
                    if self.current_ram_bytes.saturating_add(cbytes) > limit {
                        self.stats.ram_full_drops += 1;
                        return RxHandleOutcome::RamFull;
                    }
                    self.obj_states[oidx].ooo.insert(local_cid, payload);
                    self.obj_states[oidx].received_count += 1;
                    self.stats.unique_received += 1;
                    *self.obj_states[oidx].frame_counts.entry(fidx).or_insert(0) += 1;
                    self.current_ram_bytes = self.current_ram_bytes.saturating_add(cbytes);
                    self.peak_ram_bytes = self.peak_ram_bytes.max(self.current_ram_bytes);
                    RxHandleOutcome::Accepted
                }
            }
            ObjectDeliveryMode::Seekable => {
                // Seekable chunks flush immediately to disk/sink without consuming OOO RAM.
                self.record_recent_flushed(linear_cid, payload.clone());
                self.delivered.push_back(DeliveredChunk {
                    object_id: obj_id,
                    chunk_id: local_cid,
                    linear_cid,
                    frame_index: None,
                    payload,
                });
                self.obj_states[oidx].flushed_seekable.insert(local_cid);
                self.obj_states[oidx].received_count += 1;
                self.stats.unique_received += 1;
                while self.obj_states[oidx]
                    .flushed_seekable
                    .contains(&self.obj_states[oidx].prefix)
                {
                    self.obj_states[oidx].prefix += 1;
                }
                self.check_object_complete(oidx, obj_id, total_chunks);
                RxHandleOutcome::Accepted
            }
        }
    }

    fn check_object_complete(&mut self, oidx: usize, obj_id: u32, total_chunks: u32) {
        if !self.obj_states[oidx].completed && self.obj_states[oidx].received_count == total_chunks
        {
            self.obj_states[oidx].completed = true;
            self.events
                .push_back(BulkEvent::ObjectCompleted { object_id: obj_id });
            if self.is_complete() {
                self.events.push_back(BulkEvent::TransferCompleted {
                    transfer_id: self.transfer_id,
                });
            }
        }
    }

    fn record_recent_flushed(&mut self, linear_cid: u32, payload: Bytes) {
        if self.recent_flushed.len() >= 128
            && let Some((old_cid, _)) = self.recent_flushed.pop_front()
        {
            self.recent_flushed_map.remove(&old_cid);
        }
        self.recent_flushed_map.insert(linear_cid, payload.clone());
        self.recent_flushed.push_back((linear_cid, payload));
    }

    fn fetch_cached_chunk_bytes(&self, linear_cid: u32) -> Option<Bytes> {
        if let Some((oidx, local)) = self.index.locate_linear(linear_cid)
            && let Some(b) = self.obj_states[oidx].ooo.get(&local)
        {
            return Some(b.clone());
        }
        self.recent_flushed_map.get(&linear_cid).cloned()
    }
}

#[cfg(test)]
mod hop_repair_tests {
    use super::*;

    #[test]
    fn hop_can_request_one_early_retry_but_not_ack_or_suppress_e2e_recovery() {
        let path = PathConfig::reliable_underlay_mux(0, 350_000);
        let mut sender = BulkSender::new(1, MemoryBudget::default(), vec![path], 1024).unwrap();
        sender.enable_hop_repairs(350_000);
        let spec = BulkObjectSpec::raw(
            2,
            2048,
            1024,
            ObjectDeliveryMode::IndependentFrames,
            [42; 32],
        );
        sender
            .add_object_bytes(spec, Bytes::from(vec![42; 2048]))
            .unwrap();
        assert!(sender.poll_transmit(1).is_some());
        // Deliberately contradictory reports from an untrusted source.
        let report = RelayFeedback {
            transfer_id: 1,
            b_cum_custody: u32::MAX,
            b_sack_ranges: vec![(0, u32::MAX)],
            relay_free_below_80pct: 10000000,
            bc_rate_bps: 0,
            bc_stalls: 0,
            nacks_ab: vec![0, 0, 1, u32::MAX],
        };
        sender.handle_hop_report(0, &report);
        assert!(
            matches!(sender.poll_transmit(100_000), Some(TransmitCmd::SendChunk {header, ..}) if header.chunk_id == 0)
        );
        sender.handle_hop_report(0, &report);
        assert!(
            matches!(sender.poll_transmit(110_000), Some(TransmitCmd::SendChunk {header, ..}) if header.chunk_id == 1)
        );
        assert_eq!(sender.stats().retransmits, 1);
        assert_eq!(sender.stats().acked_chunks, 0);
        assert!(
            sender
                .collect_eligible_gaps(410_000, 0, 20_000, false, false)
                .is_empty()
        );
        assert_eq!(
            sender.collect_eligible_gaps(1_160_000, 0, 20_000, false, false),
            vec![0, 1]
        );
    }
}

#[cfg(test)]
mod path_sample_tests {
    use super::PathSamples;

    #[test]
    fn pre_fec_loss_excludes_reordering_duplicates_and_old_bits() {
        let mut sample = PathSamples::default();
        for seq in 1..=256 {
            if !matches!(seq, 3..=4 | 20 | 40) {
                sample.observe(seq);
            }
        }
        assert_eq!(sample.sample(10, 100), None);
        sample.observe(40);
        sample.observe(40);
        for seq in 257..=300 {
            sample.observe(seq);
        }
        assert_eq!(sample.sample(109, 100), None);
        assert_eq!(sample.sample(110, 100), Some((3, 256, 1.5)));
        for seq in 301..=2400 {
            sample.observe(seq);
        }
        sample.observe(3);
        assert_eq!(sample.sample(210, 100), None);
        assert_eq!(sample.sample(310, 100), Some((0, 2048, 1.0)));
    }
}
