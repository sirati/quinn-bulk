//! Sans-IO `RelayCustodyEngine` for opt-in Trusted Cooperative ProxyJump (`A -> B -> C`).
//!
//! Security and liveness invariants:
//! - Operates strictly on opaque ciphertext bytes (never decrypts, never sees plaintext).
//! - Hard 80% / 20% custody RAM split: brand-new chunks from `A` stop at 80% of
//!   `max_relay_ram_bytes`, unconditionally reserving the top 20% for `A -> B` gap repairs
//!   (`cid < highest_from_a`) to prevent custody deadlock.
//! - Decodes `A -> B` Reactive MDS parities directly over opaque ciphertexts, and re-encodes
//!   fresh `B -> C` Reactive MDS parities directly over stored ciphertexts.
//! - Emits custody-only [`RelayFeedback`] (`BToAFeedback`) upstream to `A` — NEVER issues
//!   an end-to-end [`crate::wire::CommitAck`].

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use bytes::Bytes;

use crate::error::{BulkError, Result};
use crate::gf256::{Gf256Codec, MAX_SOURCE_SHARDS, calc_mds_parity};
use crate::pacer::{PacerFeedbackInput, PathConfig, PathPacer};
use crate::wire::{
    BULK_DATAGRAM_HEADER_LEN, BulkDatagramHeader, BulkFeedback, DEFAULT_CHUNK_PAYLOAD_BYTES,
    FLAG_IS_E2E_ENCRYPTED, FLAG_IS_PARITY, FLAG_IS_RETX, GenDescriptor, MAX_FEEDBACK_NACKS,
    MAX_SACK_RANGES, PARITY_SUB_HEADER_LEN, ParitySubHeader, RelayFeedback,
};

const ESTIMATED_QUIC_OVERHEAD_BYTES: usize = 48;

/// Configuration for [`RelayCustodyEngine`].
#[derive(Debug, Clone, Copy)]
pub struct RelayCustodyConfig {
    pub transfer_id: u32,
    /// Hard custody RAM limit on relay `B` (default 8 MiB..16 MiB).
    pub max_relay_ram_bytes: usize,
    /// Downstream receiver `C` RAM limit (for 75% fresh admission bound on `B -> C`).
    pub downstream_max_rx_ram_bytes: usize,
    /// Downstream `B -> C` path characteristics (e.g. `PathKind::ReliableUnderlayMux` or `DirectUdp`).
    pub downstream_path: PathConfig,
    /// Upstream `A -> B` NACK maturity threshold in microseconds (default 15 ms for short UDP leg).
    pub ab_nack_maturity_us: u64,
    /// Downstream `B -> C` repair cooldown in microseconds.
    pub bc_repair_cooldown_us: u64,
}

/// Outcome of receiving an upstream ciphertext chunk or parity packet from `A`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayIngressOutcome {
    Accepted,
    Duplicate,
    /// Rejected because fresh chunk exceeded 80% soft cap (or gap exceeded 100% hard cap).
    CustodyFull,
    ParityBuffered,
    GenerationDecoded {
        gen_id: u16,
        recovered_chunks: usize,
    },
}

/// Downstream transmission command emitted by [`RelayCustodyEngine::poll_downstream_transmit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayTransmitCmd {
    SendChunk {
        header: BulkDatagramHeader,
        payload: Bytes,
    },
    SendParity {
        header: BulkDatagramHeader,
        sub: ParitySubHeader,
        payload: Bytes,
    },
    SendGenDescriptor {
        descriptor: GenDescriptor,
    },
}

/// Live telemetry counters for [`RelayCustodyEngine`].
#[derive(Debug, Clone, Copy, Default)]
pub struct RelayStats {
    pub current_custody_bytes: usize,
    pub peak_custody_bytes: usize,
    pub custody_full_drops: u64,
    pub ab_mds_decoded: u64,
    pub bc_mds_parities_sent: u64,
    pub bc_stalls: u32,
    pub chunks_received_from_a: u64,
    pub chunks_acked_by_c: u64,
}

struct StoredCiphertext {
    object_id: u32,
    local_chunk_id: u32,
    flags: u8,
    payload: Bytes,
}

struct AbFecGen {
    object_id: u32,
    members: Vec<u32>,
    shard_len: usize,
    sources: BTreeMap<usize, Bytes>,
    parities: BTreeMap<usize, Bytes>,
}

struct BcQueuedParity {
    gen_id: u16,
    object_id: u32,
    parity_idx: u8,
    source_count: u8,
    shard_len: u16,
    members: Vec<u32>,
    payload: Bytes,
}

/// Sans-IO cooperative custody relay engine (`A -> B -> C`) operating strictly on opaque ciphertexts.
pub struct RelayCustodyEngine {
    cfg: RelayCustodyConfig,
    codec: Gf256Codec,
    bc_pacer: PathPacer,

    // Custody storage (linear cid -> opaque ciphertext), strictly bounded by `max_relay_ram_bytes`.
    custody_store: BTreeMap<u32, StoredCiphertext>,
    current_custody_bytes: usize,
    peak_custody_bytes: usize,
    ever_received_from_a: BTreeSet<u32>,
    b_cum_custody: u32,
    b_highest_from_a: Option<u32>,
    ab_gap_seen: BTreeMap<u32, u64>,

    // A -> B Reactive MDS decode state over opaque ciphertexts
    ab_fec_gens: BTreeMap<u16, AbFecGen>,
    ab_cid_to_gens: HashMap<u32, Vec<u16>>,
    ab_orphan_parities: HashMap<u16, Vec<(u8, u16, Bytes)>>,
    ab_decoded_gens: BTreeSet<u16>,
    /// Bounded recent chunk lengths per linear cid for trimming decoded ciphertexts.
    ab_expected_len: HashMap<u32, usize>,

    // B -> C forwarding, credit, and Reactive MDS re-encoding state
    pending_to_c: VecDeque<u32>,
    retx_to_c: VecDeque<u32>,
    retx_set: BTreeSet<u32>,
    bc_gen_desc_queue: VecDeque<GenDescriptor>,
    bc_parity_queue: VecDeque<BcQueuedParity>,
    bc_next_gen_id: u16,
    bc_sent_us: HashMap<u32, u64>,
    c_acked: BTreeSet<u32>,
    c_cum_prefix: u32,
    c_rx_free_bytes: usize,
    bc_fresh_inflight_win: VecDeque<(u64, usize)>,
    bc_fresh_inflight_bytes: usize,

    stats: RelayStats,
}

impl RelayCustodyEngine {
    pub fn new(cfg: RelayCustodyConfig) -> Result<Self> {
        if cfg.max_relay_ram_bytes < DEFAULT_CHUNK_PAYLOAD_BYTES * 8 {
            return Err(BulkError::InvalidState(
                "max_relay_ram_bytes too small for custody buffer".into(),
            ));
        }
        Ok(Self {
            bc_pacer: PathPacer::new(cfg.downstream_path),
            c_rx_free_bytes: cfg.downstream_max_rx_ram_bytes,
            cfg,
            codec: Gf256Codec::new(),
            custody_store: BTreeMap::new(),
            current_custody_bytes: 0,
            peak_custody_bytes: 0,
            ever_received_from_a: BTreeSet::new(),
            b_cum_custody: 0,
            b_highest_from_a: None,
            ab_gap_seen: BTreeMap::new(),
            ab_fec_gens: BTreeMap::new(),
            ab_cid_to_gens: HashMap::new(),
            ab_orphan_parities: HashMap::new(),
            ab_decoded_gens: BTreeSet::new(),
            ab_expected_len: HashMap::new(),
            pending_to_c: VecDeque::new(),
            retx_to_c: VecDeque::new(),
            retx_set: BTreeSet::new(),
            bc_gen_desc_queue: VecDeque::new(),
            bc_parity_queue: VecDeque::new(),
            bc_next_gen_id: 1,
            bc_sent_us: HashMap::new(),
            c_acked: BTreeSet::new(),
            c_cum_prefix: 0,
            bc_fresh_inflight_win: VecDeque::new(),
            bc_fresh_inflight_bytes: 0,
            stats: RelayStats::default(),
        })
    }

    /// 80% custody soft cap; the top 20% is unconditionally reserved for `A -> B` gap repairs.
    #[inline]
    pub const fn relay_soft_cap_bytes(&self) -> usize {
        (self.cfg.max_relay_ram_bytes * 4) / 5
    }

    pub fn stats(&self) -> RelayStats {
        RelayStats {
            current_custody_bytes: self.current_custody_bytes,
            peak_custody_bytes: self.peak_custody_bytes,
            ..self.stats
        }
    }

    pub fn bc_pacer(&self) -> &PathPacer {
        &self.bc_pacer
    }

    /// Record an observed downstream stall (e.g. from `udpmux` `KIND_TELEMETRY`).
    pub fn record_downstream_stall(&mut self, stalls: u32) {
        self.stats.bc_stalls = self.stats.bc_stalls.saturating_add(stalls);
    }

    /// Register an `A -> B` Reactive MDS generation descriptor over opaque ciphertexts.
    pub fn handle_upstream_gen_descriptor(&mut self, desc: GenDescriptor) -> Result<Option<usize>> {
        if desc.transfer_id != self.cfg.transfer_id || desc.members.is_empty() {
            return Ok(None);
        }
        let gen_id = desc.gen_id;
        if self.ab_fec_gens.contains_key(&gen_id) || self.ab_decoded_gens.contains(&gen_id) {
            return Ok(None);
        }
        let mut fgen = AbFecGen {
            object_id: desc.object_id,
            members: desc.members.clone(),
            shard_len: usize::from(desc.shard_len),
            sources: BTreeMap::new(),
            parities: BTreeMap::new(),
        };
        for (pos, &cid) in desc.members.iter().enumerate() {
            self.ab_cid_to_gens.entry(cid).or_default().push(gen_id);
            if let Some(sc) = self.custody_store.get(&cid) {
                fgen.sources.insert(pos, sc.payload.clone());
            }
        }
        if let Some(orphans) = self.ab_orphan_parities.remove(&gen_id) {
            for (p_idx, s_len, payload) in orphans {
                fgen.shard_len = fgen.shard_len.max(usize::from(s_len));
                fgen.parities.entry(usize::from(p_idx)).or_insert(payload);
            }
        }
        self.ab_fec_gens.insert(gen_id, fgen);
        self.try_decode_ab_gen(gen_id)
    }

    /// Ingest an opaque ciphertext data or parity packet arriving on leg `A -> B`.
    ///
    /// `linear_cid` is the global chunk sequence ID (equals `header.chunk_id` for single-object transfers).
    pub fn handle_upstream_datagram(
        &mut self,
        now_us: u64,
        linear_cid: u32,
        header: &BulkDatagramHeader,
        sub: Option<ParitySubHeader>,
        ciphertext_payload: Bytes,
    ) -> Result<RelayIngressOutcome> {
        if header.transfer_id != self.cfg.transfer_id {
            return Err(BulkError::InvalidState(format!(
                "relay transfer_id mismatch {} != {}",
                header.transfer_id, self.cfg.transfer_id
            )));
        }

        if header.is_parity() {
            let sub = sub.ok_or_else(|| {
                BulkError::InvalidWireFormat("relay parity packet missing ParitySubHeader".into())
            })?;
            return self.handle_upstream_parity(header, sub, ciphertext_payload);
        }

        if linear_cid < self.c_cum_prefix
            || linear_cid < self.b_cum_custody
            || self.ever_received_from_a.contains(&linear_cid)
        {
            return Ok(RelayIngressOutcome::Duplicate);
        }
        // CID is untrusted. Bound both sparse tracking and the length of any
        // gap walk independently of ciphertext size or available address space.
        let window = (self.cfg.max_relay_ram_bytes / 256).clamp(128, 65_536) as u32;
        if linear_cid == u32::MAX || linear_cid.saturating_sub(self.c_cum_prefix) >= window {
            self.stats.custody_full_drops += 1;
            return Ok(RelayIngressOutcome::CustodyFull);
        }

        // Hard 80% / 20% custody reservation:
        // Gap-filling retransmissions (`linear_cid < b_highest_from_a`) may use up to 100%;
        // brand-new fresh chunks from A stop at 80% (`relay_soft_cap`) -> ZERO custody deadlock!
        let is_gap_repair = self.b_highest_from_a.is_some_and(|hi| linear_cid < hi);
        let limit = if is_gap_repair {
            self.cfg.max_relay_ram_bytes
        } else {
            self.relay_soft_cap_bytes()
        };

        let clen = ciphertext_payload.len();
        if self.current_custody_bytes.saturating_add(clen) > limit {
            self.stats.custody_full_drops += 1;
            return Ok(RelayIngressOutcome::CustodyFull);
        }

        self.store_custody_chunk(
            now_us,
            linear_cid,
            header.object_id,
            header.chunk_id,
            header.flags,
            ciphertext_payload.clone(),
        );

        // Feed opaque ciphertext into any active A -> B Reactive MDS generation.
        if let Some(gids) = self.ab_cid_to_gens.get(&linear_cid).cloned() {
            for gid in gids {
                if let Some(fgen) = self.ab_fec_gens.get_mut(&gid)
                    && let Some(pos) = fgen.members.iter().position(|&c| c == linear_cid)
                {
                    fgen.sources
                        .entry(pos)
                        .or_insert_with(|| ciphertext_payload.clone());
                }
                if let Some(recovered) = self.try_decode_ab_gen(gid)? {
                    return Ok(RelayIngressOutcome::GenerationDecoded {
                        gen_id: gid,
                        recovered_chunks: recovered,
                    });
                }
            }
        }

        Ok(RelayIngressOutcome::Accepted)
    }

    /// Process downstream [`BulkFeedback`] from receiver `C` (on leg `B -> C`).
    ///
    /// Frees custody RAM for chunks ACKed by `C`, updates `bc_rate_bps`, and queues
    /// `C`'s NACKs for `B -> C` repair or fresh Reactive MDS re-encoding.
    pub fn handle_downstream_feedback(&mut self, now_us: u64, fb: &BulkFeedback) {
        if fb.transfer_id != self.cfg.transfer_id {
            return;
        }
        self.c_rx_free_bytes =
            (fb.rx_free_bytes as usize).min(self.cfg.downstream_max_rx_ram_bytes);

        let mut n_new_acked = 0usize;
        let mut n_new_nacks = 0usize;

        // A forged 0..u32::MAX SACK must not allocate or iterate billions
        // of entries. Walk the bounded custody map, never peer-supplied ranges.
        if fb.cum_prefix > self.c_cum_prefix {
            let below: Vec<_> = self
                .custody_store
                .range(..fb.cum_prefix)
                .map(|(&cid, _)| cid)
                .collect();
            for cid in below {
                n_new_acked += usize::from(self.release_custody_chunk(cid));
            }
            self.c_cum_prefix = fb.cum_prefix;
            self.b_cum_custody = self.b_cum_custody.max(fb.cum_prefix);
            self.ever_received_from_a = self.ever_received_from_a.split_off(&fb.cum_prefix);
            self.c_acked = self.c_acked.split_off(&fb.cum_prefix);
            self.ab_gap_seen = self.ab_gap_seen.split_off(&fb.cum_prefix);
        }

        for &(s, e) in &fb.sack_ranges {
            if s >= e {
                continue;
            }
            let covered: Vec<_> = self
                .custody_store
                .range(s..e)
                .map(|(&cid, _)| cid)
                .collect();
            for cid in covered {
                n_new_acked += usize::from(self.release_custody_chunk(cid));
            }
        }
        // Also free queue entries if ACKs arrive before first downstream
        // transmission (for example after E2E fallback on a second route).
        if n_new_acked > 0 {
            self.pending_to_c
                .retain(|cid| self.custody_store.contains_key(cid));
            self.retx_to_c
                .retain(|cid| self.custody_store.contains_key(cid));
        }

        for &cid in &fb.nacks {
            if !self.c_acked.contains(&cid)
                && self.custody_store.contains_key(&cid)
                && self.retx_set.insert(cid)
            {
                self.retx_to_c.push_back(cid);
                n_new_nacks += 1;
            }
        }

        let pacer_in = PacerFeedbackInput {
            // The feedback can also echo E2E bypass packets. On a
            // reliable multiplexed leg their sender clock differs, and
            // intentional resequencing delay is not network congestion.
            min_owd_send_us: if self.bc_pacer.is_reliable_underlay() {
                0
            } else {
                fb.min_owd_send_us
            },
            min_owd_rx_us: if self.bc_pacer.is_reliable_underlay() {
                0
            } else {
                fb.min_owd_rx_us
            },
            explicit_rtt_us: None,
            delivered_bytes_total: fb.delivered_bytes_total,
            n_new_acked,
            n_new_nacks,
            n_new_late_cancels: fb.n_late as usize,
            l_burst: f64::from(fb.l_burst_x100.max(100)) / 100.0,
            ecn_marked: fb.ecn_marked,
            rx_jitter_p99_us: self.bc_pacer.rx_jitter_p99_us(),
            delay_target_mode: false,
        };
        self.bc_pacer.on_feedback(now_us, &pacer_in);
        if self.bc_pacer.is_congested(now_us) {
            self.stats.bc_stalls = self.stats.bc_stalls.saturating_add(1);
        }
    }

    /// Build custody-only [`RelayFeedback`] (`BToAFeedback`) to send upstream to `A`.
    ///
    /// Strictly reports `relay_free_below_80pct`, `bc_rate_bps`, `bc_stalls`, and `A -> B`
    /// custody progress — NEVER issues end-to-end `CommitAck`!
    pub fn build_upstream_feedback(&mut self, now_us: u64) -> RelayFeedback {
        let cum = self.b_cum_custody;
        self.ab_gap_seen
            .retain(|&c, _| c >= cum && !self.ever_received_from_a.contains(&c));

        let mut nacks_ab = Vec::new();
        for (&cid, &seen_t) in &self.ab_gap_seen {
            if now_us.saturating_sub(seen_t) >= self.cfg.ab_nack_maturity_us {
                nacks_ab.push(cid);
                if nacks_ab.len() >= MAX_FEEDBACK_NACKS {
                    break;
                }
            }
        }

        let mut b_sack_ranges = Vec::new();
        if let Some(hi) = self.b_highest_from_a {
            let end = hi.saturating_add(1).min(cum.saturating_add(32_768));
            let mut cur_start: Option<u32> = None;
            for cid in cum..end {
                if self.ever_received_from_a.contains(&cid) {
                    if cur_start.is_none() {
                        cur_start = Some(cid);
                    }
                } else if let Some(s) = cur_start.take() {
                    b_sack_ranges.push((s, cid));
                    if b_sack_ranges.len() >= MAX_SACK_RANGES {
                        break;
                    }
                }
            }
            if let Some(s) = cur_start
                && b_sack_ranges.len() < MAX_SACK_RANGES
            {
                b_sack_ranges.push((s, end));
            }
        }

        let relay_free_below_80pct = self
            .relay_soft_cap_bytes()
            .saturating_sub(self.current_custody_bytes) as u64;

        RelayFeedback {
            transfer_id: self.cfg.transfer_id,
            b_cum_custody: cum,
            b_sack_ranges,
            relay_free_below_80pct,
            bc_rate_bps: self.bc_pacer.bw_est_bps().max(0.0) as u64,
            bc_stalls: self.stats.bc_stalls,
            nacks_ab,
        }
    }

    /// Poll for the next downstream `B -> C` ciphertext chunk, descriptor, or fresh Reactive MDS parity.
    pub fn poll_downstream_transmit(&mut self, now_us: u64) -> Option<RelayTransmitCmd> {
        if now_us < self.bc_pacer.next_send_us() {
            return None;
        }
        self.bc_pacer.prune_inflight(now_us);

        let horizon = self.cfg.bc_repair_cooldown_us.max(self.bc_pacer.srtt_us());
        while let Some(&(ts, sz)) = self.bc_fresh_inflight_win.front() {
            if now_us.saturating_sub(ts) > horizon {
                self.bc_fresh_inflight_win.pop_front();
                self.bc_fresh_inflight_bytes = self.bc_fresh_inflight_bytes.saturating_sub(sz);
            } else {
                break;
            }
        }

        // Priority 0: Pending B -> C Reactive MDS generation descriptors.
        if let Some(desc) = self.bc_gen_desc_queue.pop_front() {
            let wb = desc.encode().len() + ESTIMATED_QUIC_OVERHEAD_BYTES;
            self.bc_pacer.record_sent(now_us, wb, 0);
            return Some(RelayTransmitCmd::SendGenDescriptor { descriptor: desc });
        }

        // Priority 1: Systematic repairs to C so open frames flush both C RAM and B custody!
        while let Some(cid) = self.retx_to_c.pop_front() {
            self.retx_set.remove(&cid);
            let last_tx = self.bc_sent_us.get(&cid).copied().unwrap_or(0);
            if !self.c_acked.contains(&cid)
                && self.custody_store.contains_key(&cid)
                && now_us.saturating_sub(last_tx) >= self.cfg.bc_repair_cooldown_us
            {
                return self.emit_downstream_chunk(now_us, cid, true);
            }
        }

        // Priority 2: Fresh B -> C Reactive MDS parities encoded over opaque ciphertexts.
        while let Some(qp) = self.bc_parity_queue.pop_front() {
            if qp.members.iter().any(|c| !self.c_acked.contains(c)) {
                let seq = self.bc_pacer.alloc_tx_seq();
                let header = BulkDatagramHeader {
                    transfer_id: self.cfg.transfer_id,
                    object_id: qp.object_id,
                    chunk_id: 0,
                    path_tx_seq: seq,
                    send_time_us: now_us as u32,
                    flags: FLAG_IS_PARITY | FLAG_IS_E2E_ENCRYPTED,
                    gen_id: qp.gen_id,
                    reserved: 0,
                };
                let sub = ParitySubHeader::new(qp.parity_idx, qp.source_count, qp.shard_len, false);
                let wb = BULK_DATAGRAM_HEADER_LEN
                    + PARITY_SUB_HEADER_LEN
                    + qp.payload.len()
                    + ESTIMATED_QUIC_OVERHEAD_BYTES;
                self.bc_pacer.record_sent(now_us, wb, 0);
                self.stats.bc_mds_parities_sent += 1;
                return Some(RelayTransmitCmd::SendParity {
                    header,
                    sub,
                    payload: qp.payload,
                });
            }
        }

        // Priority 3: Fresh custody chunks respecting C's 75% RX credit cap.
        let proj_c_used = self
            .cfg
            .downstream_max_rx_ram_bytes
            .saturating_sub(self.c_rx_free_bytes)
            .saturating_add(self.bc_fresh_inflight_bytes);
        let c_credit_cap = (self.cfg.downstream_max_rx_ram_bytes * 75) / 100;
        while let Some(cid) = self.pending_to_c.front().copied() {
            if self.c_acked.contains(&cid) || !self.custody_store.contains_key(&cid) {
                self.pending_to_c.pop_front();
                continue;
            }
            let sz = self.custody_store[&cid].payload.len();
            if proj_c_used.saturating_add(sz) <= c_credit_cap {
                self.pending_to_c.pop_front();
                self.bc_fresh_inflight_win.push_back((now_us, sz));
                self.bc_fresh_inflight_bytes = self.bc_fresh_inflight_bytes.saturating_add(sz);
                return self.emit_downstream_chunk(now_us, cid, false);
            }
            break;
        }

        // Priority 4: Local B -> C Reactive MDS re-encoding over overdue custody ciphertexts.
        let overdue_thresh = self.cfg.bc_repair_cooldown_us.saturating_add(40_000);
        let overdue: Vec<u32> =
            self.custody_store
                .keys()
                .copied()
                .filter(|cid| {
                    !self.c_acked.contains(cid)
                        && self.bc_sent_us.get(cid).is_some_and(|&ts| {
                            ts > 0 && now_us.saturating_sub(ts) >= overdue_thresh
                        })
                })
                .take(128)
                .collect();

        if !overdue.is_empty() {
            let m = overdue.len() as u32;
            for &cid in &overdue {
                if self.retx_set.insert(cid) {
                    self.retx_to_c.push_back(cid);
                }
            }
            if (4..=128).contains(&m)
                && !self.bc_pacer.is_congested(now_us)
                && !self.bc_pacer.is_reliable_underlay()
            {
                let p_est = self.bc_pacer.p_clean().max(0.03);
                let r = calc_mds_parity(m, p_est, 0.999) as usize;
                // Equal-length ciphertexts let the target authenticate each
                // recovered record without exposing its frame layout to the hop.
                let full_len = overdue
                    .iter()
                    .map(|id| self.custody_store[id].payload.len())
                    .max()
                    .unwrap_or(0);
                let full: Vec<_> = overdue
                    .iter()
                    .copied()
                    .filter(|id| self.custody_store[id].payload.len() == full_len)
                    .collect();
                if full.len() >= 4 && self.bc_parity_queue.is_empty() {
                    self.enqueue_bc_reactive_mds(&full, r);
                }
            }
            if let Some(desc) = self.bc_gen_desc_queue.pop_front() {
                let wb = desc.encode().len() + ESTIMATED_QUIC_OVERHEAD_BYTES;
                self.bc_pacer.record_sent(now_us, wb, 0);
                return Some(RelayTransmitCmd::SendGenDescriptor { descriptor: desc });
            }
            if let Some(cid) = self.retx_to_c.pop_front() {
                self.retx_set.remove(&cid);
                return self.emit_downstream_chunk(now_us, cid, true);
            }
        }

        self.bc_pacer.mark_app_limited(now_us);
        self.bc_pacer.set_next_send_us(now_us.saturating_add(5_000));
        None
    }

    /// Explicitly schedule fresh `B -> C` Reactive MDS parity generation over specified
    /// custody ciphertext chunks (`4 <= members.len() <= 192`).
    pub fn schedule_bc_reactive_mds(
        &mut self,
        members: &[u32],
        parity_count: usize,
    ) -> Result<u16> {
        if members.is_empty() || members.len() > MAX_SOURCE_SHARDS {
            return Err(BulkError::FecInvalidParams(format!(
                "relay reactive MDS member count {} out of range 1..={MAX_SOURCE_SHARDS}",
                members.len()
            )));
        }
        for &cid in members {
            if !self.custody_store.contains_key(&cid) {
                return Err(BulkError::InvalidState(format!(
                    "chunk {cid} not present in relay custody store"
                )));
            }
        }
        Ok(self.enqueue_bc_reactive_mds(members, parity_count))
    }

    fn enqueue_bc_reactive_mds(&mut self, members: &[u32], parity_count: usize) -> u16 {
        let gid = self.bc_next_gen_id;
        self.bc_next_gen_id = self.bc_next_gen_id.wrapping_add(1).max(1);

        let mut slices: Vec<&[u8]> = Vec::with_capacity(members.len());
        let mut shard_len = 0usize;
        let mut obj_id = 0u32;
        for (idx, &cid) in members.iter().enumerate() {
            let Some(sc) = self.custody_store.get(&cid) else {
                return gid;
            };
            if idx == 0 {
                obj_id = sc.object_id;
            }
            shard_len = shard_len.max(sc.payload.len());
            slices.push(sc.payload.as_ref());
        }

        let desc = GenDescriptor {
            transfer_id: self.cfg.transfer_id,
            object_id: obj_id,
            gen_id: gid,
            shard_len: shard_len as u16,
            members: members.to_vec(),
        };
        self.bc_gen_desc_queue.push_back(desc);

        if let Ok(parities) = self.codec.encode_parity(&slices, parity_count, shard_len) {
            for (p_idx, p_vec) in parities.into_iter().enumerate() {
                self.bc_parity_queue.push_back(BcQueuedParity {
                    gen_id: gid,
                    object_id: obj_id,
                    parity_idx: p_idx as u8,
                    source_count: members.len() as u8,
                    shard_len: shard_len as u16,
                    members: members.to_vec(),
                    payload: Bytes::from(p_vec),
                });
            }
        }
        gid
    }

    fn emit_downstream_chunk(
        &mut self,
        now_us: u64,
        cid: u32,
        is_retx: bool,
    ) -> Option<RelayTransmitCmd> {
        let sc = self.custody_store.get(&cid)?;
        let seq = self.bc_pacer.alloc_tx_seq();
        let flags = if is_retx {
            sc.flags | FLAG_IS_RETX
        } else {
            sc.flags & !FLAG_IS_RETX
        };
        let header = BulkDatagramHeader {
            transfer_id: self.cfg.transfer_id,
            object_id: sc.object_id,
            chunk_id: sc.local_chunk_id,
            path_tx_seq: seq,
            send_time_us: now_us as u32,
            flags,
            gen_id: 0,
            reserved: 0,
        };
        let payload = sc.payload.clone();
        let wb = BULK_DATAGRAM_HEADER_LEN + payload.len() + ESTIMATED_QUIC_OVERHEAD_BYTES;
        self.bc_pacer.record_sent(now_us, wb, 0);
        self.bc_sent_us.insert(cid, now_us);
        Some(RelayTransmitCmd::SendChunk { header, payload })
    }

    fn handle_upstream_parity(
        &mut self,
        header: &BulkDatagramHeader,
        sub: ParitySubHeader,
        payload: Bytes,
    ) -> Result<RelayIngressOutcome> {
        let gid = header.gen_id;
        if self.ab_decoded_gens.contains(&gid) {
            return Ok(RelayIngressOutcome::Duplicate);
        }
        if !self.ab_fec_gens.contains_key(&gid) {
            if sub.is_contiguous() {
                let start = header.chunk_id;
                let members: Vec<u32> =
                    (start..start.saturating_add(u32::from(sub.source_count))).collect();
                let mut fgen = AbFecGen {
                    object_id: header.object_id,
                    members: members.clone(),
                    shard_len: usize::from(sub.shard_len),
                    sources: BTreeMap::new(),
                    parities: BTreeMap::new(),
                };
                for (pos, &cid) in members.iter().enumerate() {
                    self.ab_cid_to_gens.entry(cid).or_default().push(gid);
                    if let Some(sc) = self.custody_store.get(&cid) {
                        fgen.sources.insert(pos, sc.payload.clone());
                    }
                }
                self.ab_fec_gens.insert(gid, fgen);
            } else {
                if self.ab_orphan_parities.len() < 32 {
                    let e = self.ab_orphan_parities.entry(gid).or_default();
                    if e.len() < 64 {
                        e.push((sub.parity_idx, sub.shard_len, payload));
                    }
                }
                return Ok(RelayIngressOutcome::ParityBuffered);
            }
        }
        if let Some(fgen) = self.ab_fec_gens.get_mut(&gid) {
            fgen.shard_len = fgen.shard_len.max(usize::from(sub.shard_len));
            fgen.parities
                .entry(usize::from(sub.parity_idx))
                .or_insert(payload);
        }
        if let Some(rec) = self.try_decode_ab_gen(gid)? {
            Ok(RelayIngressOutcome::GenerationDecoded {
                gen_id: gid,
                recovered_chunks: rec,
            })
        } else {
            Ok(RelayIngressOutcome::ParityBuffered)
        }
    }

    fn try_decode_ab_gen(&mut self, gen_id: u16) -> Result<Option<usize>> {
        let ready = self.ab_fec_gens.get(&gen_id).is_some_and(|g| {
            !g.members.is_empty() && (g.sources.len() + g.parities.len()) >= g.members.len()
        });
        if !ready {
            return Ok(None);
        }
        let fgen = self.ab_fec_gens.remove(&gen_id).unwrap();
        for cid in &fgen.members {
            if let Some(v) = self.ab_cid_to_gens.get_mut(cid) {
                v.retain(|&x| x != gen_id);
            }
        }

        let k = fgen.members.len();
        let mut missing_positions = Vec::new();
        for pos in 0..k {
            if !fgen.sources.contains_key(&pos) {
                missing_positions.push(pos);
            }
        }

        let mut recovered = 0usize;
        if !missing_positions.is_empty() {
            let mut present: Vec<(usize, &[u8])> =
                Vec::with_capacity(fgen.sources.len() + fgen.parities.len());
            for (&pos, b) in &fgen.sources {
                present.push((pos, b.as_ref()));
            }
            for (&p_idx, b) in &fgen.parities {
                present.push((k + p_idx, b.as_ref()));
            }
            let decoded =
                self.codec
                    .decode_missing(&present, &missing_positions, k, fgen.shard_len)?;
            for (pos, mut bytes) in missing_positions.into_iter().zip(decoded) {
                let cid = fgen.members[pos];
                if let Some(&exp) = self.ab_expected_len.get(&cid) {
                    bytes.truncate(exp);
                }
                if !self.ever_received_from_a.contains(&cid)
                    && self.current_custody_bytes.saturating_add(bytes.len())
                        <= self.cfg.max_relay_ram_bytes
                {
                    self.store_custody_chunk(
                        0,
                        cid,
                        fgen.object_id,
                        cid,
                        FLAG_IS_E2E_ENCRYPTED,
                        Bytes::from(bytes),
                    );
                    recovered += 1;
                }
            }
        }

        self.ab_decoded_gens.insert(gen_id);
        self.stats.ab_mds_decoded += 1;
        Ok(Some(recovered))
    }

    fn store_custody_chunk(
        &mut self,
        now_us: u64,
        linear_cid: u32,
        object_id: u32,
        local_chunk_id: u32,
        flags: u8,
        payload: Bytes,
    ) {
        let clen = payload.len();
        self.ever_received_from_a.insert(linear_cid);
        while self.ever_received_from_a.contains(&self.b_cum_custody) {
            self.b_cum_custody = self.b_cum_custody.saturating_add(1);
        }
        self.custody_store.insert(
            linear_cid,
            StoredCiphertext {
                object_id,
                local_chunk_id,
                flags,
                payload,
            },
        );
        self.current_custody_bytes = self.current_custody_bytes.saturating_add(clen);
        self.peak_custody_bytes = self.peak_custody_bytes.max(self.current_custody_bytes);
        self.stats.chunks_received_from_a += 1;
        self.pending_to_c.push_back(linear_cid);
        self.ab_gap_seen.remove(&linear_cid);

        if let Some(hi) = self.b_highest_from_a {
            if linear_cid > hi + 1 {
                let limit = linear_cid.min(hi.saturating_add(1024));
                for m in (hi + 1).max(self.c_cum_prefix)..limit {
                    if !self.ever_received_from_a.contains(&m) {
                        self.ab_gap_seen.entry(m).or_insert(now_us);
                    }
                }
            }
            self.b_highest_from_a = Some(hi.max(linear_cid));
        } else {
            for m in self.c_cum_prefix..linear_cid.min(self.c_cum_prefix.saturating_add(1024)) {
                self.ab_gap_seen.entry(m).or_insert(now_us);
            }
            self.b_highest_from_a = Some(linear_cid);
        }
    }

    fn release_custody_chunk(&mut self, cid: u32) -> bool {
        if !self.c_acked.insert(cid) {
            return false;
        }
        self.bc_sent_us.remove(&cid);
        self.retx_set.remove(&cid);
        self.stats.chunks_acked_by_c += 1;
        if let Some(removed) = self.custody_store.remove(&cid) {
            self.current_custody_bytes = self
                .current_custody_bytes
                .saturating_sub(removed.payload.len());
        }
        true
    }
}
