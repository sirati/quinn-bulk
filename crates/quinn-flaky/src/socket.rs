//! Lock-free, zero-unsafe adaptive redundancy UDP socket implementing [`quinn::AsyncUdpSocket`].
//!
//! Architecture:
//! - **Hot path (`try_send` & `poll_recv`)**: Zero locks, zero `unsafe`, direct
//!   `quinn_udp::UdpSocketState` datapath, stack-buffered 5-byte `RedundancyHeader`
//!   wrapping, and an O(1) linearizable atomic sliding-ring deduplication window per peer.
//! - **Control / telemetry path**: Non-blocking `mpsc::Sender::try_send` feeds inbound
//!   `RedundancyHeader` observations and Quinn path-loss deltas into a single-owner
//!   background Tokio Telemetry Actor (zero locks!) that runs `AdaptiveRedundancyController`,
//!   updates per-peer and socket-wide `AtomicU8` redundancy factors (`1..=3`), and publishes
//!   live [`FlakyMetrics`] over a `tokio::sync::watch` channel.
//! - **Vanilla QUIC/SSH3 interoperability**: `RedundancyHeader` always clears bit 6 (the
//!   RFC 9000 QUIC fixed bit), so vanilla QUIC/SSH3 packets pass through `poll_recv` untouched,
//!   and server `per_peer_auto` mode wraps outbound datagrams only for peers observed using
//!   OxSSH redundancy framing.

use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::fmt;
use std::future::Future;
use std::hash::BuildHasher;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use crate::redundancy::{AdaptiveRedundancyController, REDUNDANCY_HEADER_LEN, RedundancyHeader};
use crate::{FlakyMetrics, MAX_REDUNDANCY_FACTOR};
use quinn::udp::{RecvMeta, Transmit, UdpSocketState};
use quinn::{AsyncUdpSocket, UdpPoller};
use socket2::{Domain, Protocol, Socket, Type};
use std::io::Result;
use tokio::io::Interest;
use tokio::sync::{mpsc, watch};

/// Default payload size threshold (in bytes) below which packets are classified as
/// RTT-sensitive (ACKs, handshakes, interactive keystrokes, control frames, small chunks).
pub const DEFAULT_RTT_SIZE_THRESHOLD: usize = 512;

/// Default bounded capacity of the non-blocking telemetry event channel.
pub const DEFAULT_TELEMETRY_CAPACITY: usize = 2048;

/// Default number of open-addressed peer slots in the lock-free peer table (server mode).
pub const DEFAULT_PEER_TABLE_CAPACITY: usize = 256;

/// Default sliding deduplication window size per peer (16,384 packets = 128 KiB heap-allocated).
pub const DEFAULT_DEDUP_WINDOW_SIZE: usize = 16_384;

/// Maximum number of simultaneously registered bulk sidecar QUIC DCID prefixes.
pub const BULK_DCID_TABLE_CAPACITY: usize = 8;

/// Stack buffer size for zero-allocation hot-path redundancy header prepending.
const STACK_TX_BUF_LEN: usize = 2048;

/// Idle duration (milliseconds) after which a peer slot may be reclaimed if the table is full.
const PEER_IDLE_RECLAIM_MS: u64 = 120_000;

/// Sentinel hash stored transiently while an idle peer slot is being reclaimed.
const RECLAIMING_HASH: u64 = u64::MAX;

/// Maximum entries tracked in the background telemetry actor's per-peer controller map.
const MAX_TELEMETRY_PEERS: usize = 1024;

/// Configuration for [`AdaptiveRedundancySocket`].
#[derive(Debug, Clone, Copy)]
pub struct RedundancyConfig {
    /// Whether outbound redundancy framing is enabled.
    /// Set to `false` when speaking to vanilla QUIC / SSH3 servers.
    pub enabled: bool,
    /// When `true` (server mode), wrap outbound datagrams ONLY for peers that have
    /// sent us valid `RedundancyHeader`-framed datagrams, leaving vanilla QUIC/SSH3
    /// peers completely untouched on the same UDP port.
    /// When `false` (client mode), `enabled` controls wrapping for all outbound sends.
    pub per_peer_auto: bool,
    /// Initial redundancy factor in `1..=MAX_REDUNDANCY_FACTOR`.
    pub initial_factor: u8,
    /// Maximum datagram size (bytes) classified as RTT-sensitive.
    pub rtt_size_threshold: usize,
    /// Always classify QUIC long-header packets (`contents[0] & 0x80 != 0`, i.e. Initial,
    /// 0-RTT, Handshake, Retry) as RTT-sensitive even when padded to >= 1200 bytes.
    pub duplicate_long_headers: bool,
    /// Bounded capacity for non-blocking telemetry events to the adaptation actor.
    pub telemetry_channel_capacity: usize,
    /// Capacity of the lock-free peer table (rounded up to a power of two).
    pub peer_table_capacity: usize,
}

impl Default for RedundancyConfig {
    fn default() -> Self {
        Self::client()
    }
}

impl RedundancyConfig {
    /// Preset for OxSSH clients connecting to an OxSSH server.
    pub fn client() -> Self {
        Self {
            enabled: true,
            per_peer_auto: false,
            initial_factor: 1,
            rtt_size_threshold: DEFAULT_RTT_SIZE_THRESHOLD,
            duplicate_long_headers: true,
            telemetry_channel_capacity: DEFAULT_TELEMETRY_CAPACITY,
            peer_table_capacity: 16,
        }
    }

    /// Preset for OxSSH servers serving both OxSSH and vanilla QUIC/SSH3 clients on one UDP port.
    pub fn server() -> Self {
        Self {
            enabled: true,
            per_peer_auto: true,
            initial_factor: 1,
            rtt_size_threshold: DEFAULT_RTT_SIZE_THRESHOLD,
            duplicate_long_headers: true,
            telemetry_channel_capacity: DEFAULT_TELEMETRY_CAPACITY,
            peer_table_capacity: DEFAULT_PEER_TABLE_CAPACITY,
        }
    }

    /// Preset with outbound redundancy framing disabled (vanilla QUIC / SSH3 passthrough).
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            per_peer_auto: false,
            initial_factor: 1,
            rtt_size_threshold: DEFAULT_RTT_SIZE_THRESHOLD,
            duplicate_long_headers: true,
            telemetry_channel_capacity: DEFAULT_TELEMETRY_CAPACITY,
            peer_table_capacity: 16,
        }
    }
}

/// Minimum packet size (bytes) for size-scaled loss threshold interpolation.
pub const LOSS_SCALE_MIN_BYTES: usize = 128;
/// Maximum packet size (bytes) for size-scaled loss threshold interpolation.
pub const LOSS_SCALE_MAX_BYTES: usize = 1200;
/// Loss threshold (ppm) to start 2x duplication for tiny `<= 128B` packets (1.5%).
pub const TINY_PKT_2X_LOSS_PPM: u32 = 15_000;
/// Loss threshold (ppm) to start 2x duplication for full-MTU `>= 1200B` bulk packets (10.0%).
pub const BULK_PKT_2X_LOSS_PPM: u32 = 100_000;
/// Loss threshold (ppm) to start 3x duplication for tiny `<= 128B` packets (8.0%).
pub const TINY_PKT_3X_LOSS_PPM: u32 = 80_000;
/// Loss threshold (ppm) to start 3x duplication for full-MTU `>= 1200B` bulk packets (22.0%).
pub const BULK_PKT_3X_LOSS_PPM: u32 = 220_000;

/// Compute size-dependent packet-loss thresholds `(threshold_2x_ppm, threshold_3x_ppm)`.
///
/// Smaller packets (keystrokes, TCP ACKs, control) start duplicating at low loss
/// (`1.5%` -> 2x, `8.0%` -> 3x), while larger bulk packets require progressively higher
/// packet loss before duplicating (scaling linearly up to `10.0%` -> 2x, `22.0%` -> 3x at 1200B).
#[inline]
pub fn size_scaled_loss_thresholds_ppm(packet_len: usize) -> (u32, u32) {
    let clamped = packet_len.clamp(LOSS_SCALE_MIN_BYTES, LOSS_SCALE_MAX_BYTES);
    let num = (clamped - LOSS_SCALE_MIN_BYTES) as u64;
    let den = (LOSS_SCALE_MAX_BYTES - LOSS_SCALE_MIN_BYTES) as u64;
    let t2 = TINY_PKT_2X_LOSS_PPM as u64
        + (BULK_PKT_2X_LOSS_PPM - TINY_PKT_2X_LOSS_PPM) as u64 * num / den;
    let t3 = TINY_PKT_3X_LOSS_PPM as u64
        + (BULK_PKT_3X_LOSS_PPM - TINY_PKT_3X_LOSS_PPM) as u64 * num / den;
    (t2 as u32, t3 as u32)
}

/// Determine `(copies, rtt_sensitive)` for an outbound datagram given its size, the
/// base redundancy factor, and the live observed packet loss rate (`observed_loss_ppm`).
#[inline]
pub fn redundancy_copies_for_packet(
    payload: &[u8],
    base_factor: u8,
    observed_loss_ppm: u32,
    rtt_size_threshold: usize,
    duplicate_long_headers: bool,
) -> (u8, bool) {
    let clamped_base = base_factor.clamp(1, MAX_REDUNDANCY_FACTOR);
    if duplicate_long_headers && !payload.is_empty() && (payload[0] & 0x80) != 0 {
        return (clamped_base, true);
    }

    let (t2_ppm, t3_ppm) = size_scaled_loss_thresholds_ppm(payload.len());
    let size_loss_factor: u8 = if observed_loss_ppm >= t3_ppm {
        3
    } else if observed_loss_ppm >= t2_ppm {
        2
    } else {
        1
    };

    if payload.len() <= rtt_size_threshold {
        // Small RTT-sensitive packets (TTY, TCP ACKs, control): respect both forced/base
        // factor and size-scaled loss threshold.
        let copies = clamped_base
            .max(size_loss_factor)
            .clamp(1, MAX_REDUNDANCY_FACTOR);
        (copies, true)
    } else {
        // Larger bulk packets: only duplicate when observed packet loss crosses the
        // higher size-scaled threshold (e.g. >=10% for 2x, >=22% for 3x at 1200B).
        let copies = size_loss_factor.clamp(1, MAX_REDUNDANCY_FACTOR);
        (copies, copies > 1)
    }
}

/// Classify whether a QUIC UDP datagram is RTT-sensitive and eligible for adaptive duplication.
#[inline]
pub fn is_rtt_sensitive_datagram(
    payload: &[u8],
    rtt_size_threshold: usize,
    duplicate_long_headers: bool,
) -> bool {
    if payload.len() <= rtt_size_threshold {
        return true;
    }
    if duplicate_long_headers && !payload.is_empty() && (payload[0] & 0x80) != 0 {
        return true;
    }
    false
}

/// Canonicalize IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) into plain IPv4 so dual-stack
/// sockets always hash the same peer identically across RX and TX paths.
#[inline]
pub(crate) fn canonical_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                SocketAddr::new(IpAddr::V4(v4), v6.port())
            } else {
                addr
            }
        }
        SocketAddr::V4(_) => addr,
    }
}

/// 100% safe, lock-free, linearizable O(1) sliding-ring deduplication window for `u32` sequence numbers.
///
/// `N` must be a power of two (e.g. `512` or `1024`). Each slot stores `0` (empty) or
/// `(1u64 << 32) | (seq as u64)`, avoiding multi-word atomic bitmap shifts while guaranteeing
/// exact per-sequence deduplication across arbitrary concurrent callers.
pub struct AtomicDedupWindow<const N: usize> {
    highest: AtomicU64,
    slots: Box<[AtomicU64; N]>,
}

impl<const N: usize> fmt::Debug for AtomicDedupWindow<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AtomicDedupWindow")
            .field("window_size", &N)
            .field("highest_seq", &self.highest_seq())
            .finish_non_exhaustive()
    }
}

impl<const N: usize> Default for AtomicDedupWindow<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> AtomicDedupWindow<N> {
    const PRESENT_BIT: u64 = 1u64 << 32;

    /// Construct an empty lock-free deduplication window of size `N` (must be a power of two).
    pub fn new() -> Self {
        assert!(
            N.is_power_of_two() && N <= (u32::MAX as usize / 2),
            "AtomicDedupWindow size N must be a power of two"
        );
        let vec: Vec<AtomicU64> = (0..N).map(|_| AtomicU64::new(0)).collect();
        let boxed: Box<[AtomicU64; N]> = vec.into_boxed_slice().try_into().expect("exact length N");
        Self {
            highest: AtomicU64::new(0),
            slots: boxed,
        }
    }

    #[inline]
    fn encode_tag(seq: u32) -> u64 {
        Self::PRESENT_BIT | (seq as u64)
    }

    /// Returns the highest sequence number observed so far, if any.
    pub fn highest_seq(&self) -> Option<u32> {
        let cur = self.highest.load(Ordering::Acquire);
        if cur == 0 { None } else { Some(cur as u32) }
    }

    /// Clear all recorded sequence numbers (used only when reclaiming an idle peer slot).
    pub fn reset(&self) {
        self.highest.store(0, Ordering::Release);
        for slot in self.slots.iter() {
            slot.store(0, Ordering::Relaxed);
        }
    }

    /// Atomically test and record `seq`.
    ///
    /// Returns `true` if `seq` is fresh (never seen before and within the `N`-packet window),
    /// or `false` if `seq` is a duplicate or older than the sliding window.
    pub fn check_and_insert(&self, seq: u32) -> bool {
        let tag = Self::encode_tag(seq);
        let window_size = N as u32;

        // Step 1: Atomically check window bounds and advance `highest` if `seq` is newer.
        loop {
            let cur = self.highest.load(Ordering::Acquire);
            if cur == 0 {
                if self
                    .highest
                    .compare_exchange_weak(0, tag, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    break;
                }
                continue;
            }

            let cur_seq = cur as u32;
            let diff = seq.wrapping_sub(cur_seq) as i32;
            if diff > 0 {
                if self
                    .highest
                    .compare_exchange_weak(cur, tag, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    break;
                }
            } else {
                let age = diff.unsigned_abs();
                if age >= window_size {
                    return false;
                }
                break;
            }
        }

        // Step 2: Atomically claim the direct-mapped ring slot for `seq`.
        let idx = (seq as usize) & (N - 1);
        let slot = &self.slots[idx];
        loop {
            let prev = slot.load(Ordering::Acquire);
            if prev == tag {
                return false;
            }
            if prev != 0 {
                let prev_seq = prev as u32;
                let diff = seq.wrapping_sub(prev_seq) as i32;
                if diff <= 0 {
                    // A newer or equal sequence number already occupies this ring slot.
                    return false;
                }
            }
            if slot
                .compare_exchange_weak(prev, tag, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return true;
            }
        }
    }
}

/// Lock-free per-peer state stored inside [`AtomicPeerTable`].
struct AtomicPeerSlot {
    /// Keyed 64-bit hash of the canonical `SocketAddr`.
    /// `0` = empty, `RECLAIMING_HASH` = transiently being reclaimed.
    addr_hash: AtomicU64,
    /// `true` once we have received a valid `RedundancyHeader`-framed datagram from this peer.
    redundancy_capable: AtomicBool,
    /// Per-peer adaptive redundancy factor (`0` = unset / defer to socket default; `1..=3` active).
    redundancy_factor: AtomicU8,
    /// Per-peer observed packet loss rate in parts-per-million (`0..=1_000_000`) for size-scaled bulk thresholds.
    observed_loss_ppm: AtomicU32,
    /// Per-peer monotonic outbound sequence counter so each peer sees a contiguous sequence stream.
    tx_seq: AtomicU32,
    /// Monotonic milliseconds since socket creation when this peer was last active.
    last_seen_ms: AtomicU64,
    /// Per-peer O(1) lock-free sliding deduplication window (heap-allocated 16,384 slots).
    dedup: AtomicDedupWindow<DEFAULT_DEDUP_WINDOW_SIZE>,
}

impl AtomicPeerSlot {
    fn new() -> Self {
        Self {
            addr_hash: AtomicU64::new(0),
            redundancy_capable: AtomicBool::new(false),
            redundancy_factor: AtomicU8::new(0),
            observed_loss_ppm: AtomicU32::new(0),
            tx_seq: AtomicU32::new(0),
            last_seen_ms: AtomicU64::new(0),
            dedup: AtomicDedupWindow::new(),
        }
    }

    fn reset_fields(&self, now_ms: u64) {
        self.redundancy_capable.store(false, Ordering::Relaxed);
        self.redundancy_factor.store(0, Ordering::Relaxed);
        self.observed_loss_ppm.store(0, Ordering::Relaxed);
        self.tx_seq.store(0, Ordering::Relaxed);
        self.last_seen_ms.store(now_ms, Ordering::Relaxed);
        self.dedup.reset();
    }
}

/// Fixed-size, open-addressed, lock-free peer hash table (zero locks, zero `unsafe`).
struct AtomicPeerTable {
    hasher: RandomState,
    slots: Box<[AtomicPeerSlot]>,
    mask: usize,
    max_probe: usize,
}

impl fmt::Debug for AtomicPeerTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AtomicPeerTable")
            .field("capacity", &self.slots.len())
            .finish_non_exhaustive()
    }
}

impl AtomicPeerTable {
    fn new(requested_capacity: usize) -> Self {
        let cap = requested_capacity.max(8).next_power_of_two();
        let slots: Vec<AtomicPeerSlot> = (0..cap).map(|_| AtomicPeerSlot::new()).collect();
        Self {
            hasher: RandomState::new(),
            slots: slots.into_boxed_slice(),
            mask: cap - 1,
            max_probe: cap.min(32),
        }
    }

    #[inline]
    fn hash_addr(&self, addr: SocketAddr) -> u64 {
        let canon = canonical_addr(addr);
        let raw = self.hasher.hash_one(canon);
        if raw == 0 || raw == RECLAIMING_HASH {
            1
        } else {
            raw
        }
    }

    fn get(&self, addr: SocketAddr) -> Option<&AtomicPeerSlot> {
        let key = self.hash_addr(addr);
        let start = (key as usize) & self.mask;
        for step in 0..self.max_probe {
            let slot = &self.slots[(start + step) & self.mask];
            let cur = slot.addr_hash.load(Ordering::Acquire);
            if cur == key {
                return Some(slot);
            }
            if cur == 0 {
                return None;
            }
        }
        None
    }

    fn get_or_insert(&self, addr: SocketAddr, now_ms: u64) -> Option<&AtomicPeerSlot> {
        let key = self.hash_addr(addr);
        let start = (key as usize) & self.mask;
        let mut reclaim_candidate: Option<(usize, u64)> = None;

        for step in 0..self.max_probe {
            let idx = (start + step) & self.mask;
            let slot = &self.slots[idx];
            let cur = slot.addr_hash.load(Ordering::Acquire);
            if cur == key {
                slot.last_seen_ms.store(now_ms, Ordering::Relaxed);
                return Some(slot);
            }
            if cur == 0 {
                match slot
                    .addr_hash
                    .compare_exchange(0, key, Ordering::AcqRel, Ordering::Acquire)
                {
                    Ok(_) => {
                        slot.last_seen_ms.store(now_ms, Ordering::Relaxed);
                        return Some(slot);
                    }
                    Err(actual) if actual == key => {
                        slot.last_seen_ms.store(now_ms, Ordering::Relaxed);
                        return Some(slot);
                    }
                    Err(_) => continue,
                }
            }
            if cur != RECLAIMING_HASH && reclaim_candidate.is_none() {
                let last = slot.last_seen_ms.load(Ordering::Relaxed);
                if now_ms.saturating_sub(last) >= PEER_IDLE_RECLAIM_MS {
                    reclaim_candidate = Some((idx, cur));
                }
            }
        }

        // Probe window full: attempt lock-free reclamation of an idle slot.
        if let Some((idx, stale_key)) = reclaim_candidate {
            let slot = &self.slots[idx];
            if slot
                .addr_hash
                .compare_exchange(
                    stale_key,
                    RECLAIMING_HASH,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                slot.reset_fields(now_ms);
                slot.addr_hash.store(key, Ordering::Release);
                return Some(slot);
            }
        }

        None
    }
}

const NO_DUP_RING_SIZE: usize = 64;
const NO_DUP_RING_MASK: usize = NO_DUP_RING_SIZE - 1;
const NO_DUP_TTL_MS: u64 = 100;

/// Lock-free fixed ring buffer tracking short-lived length ranges of unreliable
/// QUIC DATAGRAM frames (e.g. `-L udp:` / `-R udp:` UDP tunnels or non-TCP TUN packets)
/// that must NOT be duplicated at the outer redundancy layer (the inner/outer UDP
/// protocol handles its own packet drops cleanly).
struct AtomicNoDupRing {
    cursor: AtomicU64,
    slots: [AtomicU64; NO_DUP_RING_SIZE],
}

impl fmt::Debug for AtomicNoDupRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AtomicNoDupRing")
            .field("capacity", &NO_DUP_RING_SIZE)
            .finish_non_exhaustive()
    }
}

impl AtomicNoDupRing {
    fn new() -> Self {
        Self {
            cursor: AtomicU64::new(0),
            slots: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    #[inline]
    fn pack(expiry_ms: u32, min_len: u16, max_len: u16) -> u64 {
        let exp = if expiry_ms == 0 { 1 } else { expiry_ms };
        ((exp as u64) << 32) | ((max_len as u64) << 16) | (min_len as u64)
    }

    fn register(&self, app_datagram_len: usize, now_ms: u64) {
        // QUIC Short Header (1 + DCID 0..=20 + PN 1..=4 + DATAGRAM frame header 1..=3 + AEAD tag 16)
        // adds ~18..=96 bytes over the raw application datagram payload.
        let min_len = app_datagram_len.saturating_add(16).min(u16::MAX as usize) as u16;
        let max_len = app_datagram_len.saturating_add(96).min(u16::MAX as usize) as u16;
        let expiry_ms = now_ms.wrapping_add(NO_DUP_TTL_MS) as u32;
        let packed = Self::pack(expiry_ms, min_len, max_len);
        let idx = (self.cursor.fetch_add(1, Ordering::Relaxed) as usize) & NO_DUP_RING_MASK;
        self.slots[idx].store(packed, Ordering::Release);
    }

    fn peek_match(&self, wire_len: usize, now_ms: u64) -> Option<(usize, u64)> {
        let now32 = now_ms as u32;
        for (idx, slot) in self.slots.iter().enumerate() {
            let val = slot.load(Ordering::Acquire);
            if val == 0 {
                continue;
            }
            let expiry = (val >> 32) as u32;
            let expired = (expiry.wrapping_sub(now32) as i32) < 0;
            if expired {
                let _ = slot.compare_exchange(val, 0, Ordering::AcqRel, Ordering::Relaxed);
                continue;
            }
            let min_len = (val & 0xFFFF) as usize;
            let max_len = ((val >> 16) & 0xFFFF) as usize;
            if wire_len >= min_len && wire_len <= max_len {
                return Some((idx, val));
            }
        }
        None
    }

    fn consume_slot(&self, idx: usize, expected: u64) -> bool {
        self.slots[idx]
            .compare_exchange(expected, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

/// Lock-free fixed-capacity table of registered bulk sidecar QUIC DCID prefixes (8 bytes each).
///
/// Uses `[AtomicU64; 8]` (with `0` meaning empty slot) plus a dedicated `zero_registered`
/// flag for the all-zero 8-byte DCID prefix and an `active_count` fast-path atomic so
/// interactive-only sockets pay a single atomic load when no bulk sidecar is registered.
pub struct AtomicBulkDcidTable {
    active_count: AtomicU8,
    zero_registered: AtomicBool,
    slots: [AtomicU64; BULK_DCID_TABLE_CAPACITY],
}

impl fmt::Debug for AtomicBulkDcidTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AtomicBulkDcidTable")
            .field("active_count", &self.active_count.load(Ordering::Relaxed))
            .field("capacity", &BULK_DCID_TABLE_CAPACITY)
            .finish_non_exhaustive()
    }
}

impl AtomicBulkDcidTable {
    fn new() -> Self {
        Self {
            active_count: AtomicU8::new(0),
            zero_registered: AtomicBool::new(false),
            slots: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    #[inline]
    fn has_any(&self) -> bool {
        self.active_count.load(Ordering::Acquire) > 0
    }

    fn try_reserve_capacity(&self) -> bool {
        let mut cur = self.active_count.load(Ordering::Acquire);
        loop {
            if cur >= BULK_DCID_TABLE_CAPACITY as u8 {
                return false;
            }
            match self.active_count.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    pub fn register(&self, dcid_prefix: [u8; 8]) -> bool {
        let raw = u64::from_be_bytes(dcid_prefix);
        if raw == 0 {
            if self.zero_registered.load(Ordering::Acquire) {
                return true;
            }
            if !self.try_reserve_capacity() {
                return self.zero_registered.load(Ordering::Acquire);
            }
            if self
                .zero_registered
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                self.active_count.fetch_sub(1, Ordering::Release);
            }
            return true;
        }

        // Fast duplicate check before consuming capacity.
        if self.slots.iter().any(|s| s.load(Ordering::Acquire) == raw) {
            return true;
        }

        if !self.try_reserve_capacity() {
            return self.slots.iter().any(|s| s.load(Ordering::Acquire) == raw);
        }

        loop {
            for slot in &self.slots {
                let cur = slot.load(Ordering::Acquire);
                if cur == raw {
                    // Concurrent registration already inserted `raw`; undo our extra count.
                    self.active_count.fetch_sub(1, Ordering::Release);
                    return true;
                }
                if cur == 0
                    && slot
                        .compare_exchange(0, raw, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                {
                    return true;
                }
            }
            std::hint::spin_loop();
        }
    }

    pub fn unregister(&self, dcid_prefix: [u8; 8]) {
        let raw = u64::from_be_bytes(dcid_prefix);
        if raw == 0 {
            if self.zero_registered.swap(false, Ordering::AcqRel) {
                self.active_count.fetch_sub(1, Ordering::Release);
            }
            return;
        }

        for slot in &self.slots {
            if slot
                .compare_exchange(raw, 0, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                self.active_count.fetch_sub(1, Ordering::Release);
            }
        }
    }

    #[inline]
    fn matches_short_header_packet(&self, buf: &[u8]) -> bool {
        if self.active_count.load(Ordering::Acquire) == 0 {
            return false;
        }
        if buf.len() < 9 || (buf[0] & 0x80) != 0 {
            return false;
        }
        let raw = u64::from_be_bytes([
            buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8],
        ]);
        if raw == 0 {
            return self.zero_registered.load(Ordering::Acquire);
        }
        self.slots.iter().any(|s| s.load(Ordering::Acquire) == raw)
    }
}

/// Shared atomic state accessed lock-free by both the hot UDP datapath and the background
/// Telemetry & Adaptation Actor (no strong cycle to `telemetry_tx`).
#[derive(Debug)]
struct SocketSharedState {
    redundancy_factor: AtomicU8,
    observed_loss_ppm: AtomicU32,
    tx_seq: AtomicU32,
    peers: AtomicPeerTable,
    no_dup_ring: AtomicNoDupRing,
    bulk_dcids: Arc<AtomicBulkDcidTable>,
    packets_sent: AtomicU64,
    duplicates_sent: AtomicU64,
    unreliable_nodup_sent: AtomicU64,
    bulk_bypass_packets_sent: AtomicU64,
    duplicates_dropped_rx: AtomicU64,
    raw_packets_received: AtomicU64,
    wrapped_packets_received: AtomicU64,
}

/// Events sent non-blockingly (`try_send`) from the UDP hot path or Quinn loss feeder
/// to the single-owner background Telemetry & Adaptation Actor.
#[derive(Debug, Clone, Copy)]
enum TelemetryEvent {
    RxRedundancyHeader {
        peer: SocketAddr,
        header: RedundancyHeader,
    },
    QuicPathSample {
        peer: Option<SocketAddr>,
        loss_rate: f64,
        srtt_ms: f64,
    },
    QuicSrtt {
        srtt_ms: f64,
    },
    ForceFactor {
        peer: Option<SocketAddr>,
        factor: u8,
    },
}

struct PeerControllerState {
    controller: AdaptiveRedundancyController,
    expected_accum: u64,
    has_measured: bool,
    last_seen: Instant,
}

impl PeerControllerState {
    fn new(now: Instant) -> Self {
        Self {
            controller: AdaptiveRedundancyController::new(),
            expected_accum: 0,
            has_measured: false,
            last_seen: now,
        }
    }
}

async fn run_telemetry_actor(
    shared: Arc<SocketSharedState>,
    per_peer_auto: bool,
    mut rx: mpsc::Receiver<TelemetryEvent>,
    metrics_tx: watch::Sender<FlakyMetrics>,
) {
    let mut peer_controllers: HashMap<SocketAddr, PeerControllerState> = HashMap::new();
    let mut quic_controller = AdaptiveRedundancyController::new();
    let mut has_quic_measurement = false;
    let mut latest_wire_loss: f64 = 0.0;
    let mut latest_quic_loss: f64 = 0.0;
    let mut latest_srtt_ms: f64 = 0.0;

    let mut flush_interval = tokio::time::interval(Duration::from_millis(200));
    flush_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let publish =
        |tx: &watch::Sender<FlakyMetrics>, wire_loss: f64, quic_loss: f64, srtt_ms: f64| {
            let snapshot = FlakyMetrics {
                raw_loss_rate: wire_loss,
                quic_loss_rate: quic_loss,
                srtt_ms,
                redundancy_factor: shared.redundancy_factor.load(Ordering::Relaxed),
                packets_sent: shared.packets_sent.load(Ordering::Relaxed),
                duplicates_sent: shared.duplicates_sent.load(Ordering::Relaxed),
                duplicates_dropped_rx: shared.duplicates_dropped_rx.load(Ordering::Relaxed),
            };
            let _ = tx.send(snapshot);
        };

    loop {
        tokio::select! {
            maybe_event = rx.recv() => {
                let Some(event) = maybe_event else {
                    break;
                };
                match event {
                    TelemetryEvent::RxRedundancyHeader { peer, header } => {
                        let peer = canonical_addr(peer);
                        let now = Instant::now();
                        if !peer_controllers.contains_key(&peer)
                            && peer_controllers.len() >= MAX_TELEMETRY_PEERS
                        {
                            // Evict the oldest peer entry to keep memory strictly bounded.
                            if let Some(oldest) = peer_controllers
                                .iter()
                                .min_by_key(|(_, st)| st.last_seen)
                                .map(|(addr, _)| *addr)
                            {
                                peer_controllers.remove(&oldest);
                            }
                        }

                        let state = peer_controllers
                            .entry(peer)
                            .or_insert_with(|| PeerControllerState::new(now));
                        state.last_seen = now;
                        let prev_factor = state.controller.factor();
                        let prev_loss = state.controller.loss_rate();
                        state.controller.observe_inbound(header);
                        state.expected_accum =
                            state.expected_accum.saturating_add(header.total_copies as u64);

                        let completed_window = state.expected_accum >= 32
                            || state.controller.factor() != prev_factor
                            || (state.controller.loss_rate() - prev_loss).abs() > f64::EPSILON;

                        if completed_window {
                            state.has_measured = true;
                            if state.expected_accum >= 32 {
                                state.expected_accum = 0;
                            }
                            let wire_factor = state.controller.factor();
                            latest_wire_loss = state.controller.loss_rate();

                            let combined = if has_quic_measurement {
                                wire_factor.max(quic_controller.factor())
                            } else {
                                wire_factor
                            }
                            .clamp(1, MAX_REDUNDANCY_FACTOR);

                            let combined_loss = latest_wire_loss.max(if has_quic_measurement {
                                latest_quic_loss
                            } else {
                                0.0
                            });
                            let loss_ppm = (combined_loss.clamp(0.0, 1.0) * 1_000_000.0) as u32;

                            if let Some(slot) = shared.peers.get(peer) {
                                slot.redundancy_factor.store(combined, Ordering::Relaxed);
                                slot.observed_loss_ppm.store(loss_ppm, Ordering::Relaxed);
                            }
                            if !per_peer_auto {
                                shared.redundancy_factor.store(combined, Ordering::Relaxed);
                                shared.observed_loss_ppm.store(loss_ppm, Ordering::Relaxed);
                            } else {
                                shared.observed_loss_ppm.store(loss_ppm, Ordering::Relaxed);
                                // Track max active factor across observed peers for metrics visibility.
                                let max_factor = peer_controllers
                                    .values()
                                    .filter(|p| p.has_measured)
                                    .map(|p| p.controller.factor())
                                    .max()
                                    .unwrap_or(combined)
                                    .max(if has_quic_measurement {
                                        quic_controller.factor()
                                    } else {
                                        1
                                    })
                                    .clamp(1, MAX_REDUNDANCY_FACTOR);
                                shared.redundancy_factor.store(max_factor, Ordering::Relaxed);
                            }
                            publish(&metrics_tx, latest_wire_loss, latest_quic_loss, latest_srtt_ms);
                        }
                    }
                    TelemetryEvent::QuicPathSample {
                        peer,
                        loss_rate,
                        srtt_ms,
                    } => {
                        quic_controller.update_loss_sample(loss_rate);
                        has_quic_measurement = true;
                        latest_quic_loss = quic_controller.loss_rate();
                        if srtt_ms > 0.0 {
                            latest_srtt_ms = srtt_ms;
                        }
                        let quic_factor = quic_controller.factor();

                        let wire_factor = if let Some(addr) = peer.map(canonical_addr) {
                            peer_controllers
                                .get(&addr)
                                .filter(|p| p.has_measured)
                                .map(|p| p.controller.factor())
                                .unwrap_or(1)
                        } else {
                            peer_controllers
                                .values()
                                .filter(|p| p.has_measured)
                                .map(|p| p.controller.factor())
                                .max()
                                .unwrap_or(1)
                        };

                        let combined = wire_factor
                            .max(quic_factor)
                            .clamp(1, MAX_REDUNDANCY_FACTOR);

                        let combined_loss = latest_quic_loss.max(latest_wire_loss);
                        let loss_ppm = (combined_loss.clamp(0.0, 1.0) * 1_000_000.0) as u32;

                        if let Some(addr) = peer.map(canonical_addr)
                            && let Some(slot) = shared.peers.get(addr)
                        {
                            slot.redundancy_factor.store(combined, Ordering::Relaxed);
                            slot.observed_loss_ppm.store(loss_ppm, Ordering::Relaxed);
                        }
                        shared.redundancy_factor.store(combined, Ordering::Relaxed);
                        shared.observed_loss_ppm.store(loss_ppm, Ordering::Relaxed);
                        publish(&metrics_tx, latest_wire_loss, latest_quic_loss, latest_srtt_ms);
                    }
                    TelemetryEvent::QuicSrtt { srtt_ms } => {
                        if srtt_ms > 0.0 {
                            latest_srtt_ms = srtt_ms;
                            publish(&metrics_tx, latest_wire_loss, latest_quic_loss, latest_srtt_ms);
                        }
                    }
                    TelemetryEvent::ForceFactor { peer, factor } => {
                        let clamped = factor.clamp(1, MAX_REDUNDANCY_FACTOR);
                        if let Some(addr) = peer.map(canonical_addr) {
                            if let Some(slot) = shared.peers.get(addr) {
                                slot.redundancy_factor.store(clamped, Ordering::Relaxed);
                            }
                        } else {
                            shared.redundancy_factor.store(clamped, Ordering::Relaxed);
                        }
                        publish(&metrics_tx, latest_wire_loss, latest_quic_loss, latest_srtt_ms);
                    }
                }
            }
            _ = flush_interval.tick() => {
                publish(&metrics_tx, latest_wire_loss, latest_quic_loss, latest_srtt_ms);
            }
        }
    }
}

/// Lock-free adaptive redundancy UDP socket implementing [`quinn::AsyncUdpSocket`].
pub struct AdaptiveRedundancySocket {
    io: tokio::net::UdpSocket,
    inner: UdpSocketState,
    config: RedundancyConfig,
    enabled: AtomicBool,
    shared: Arc<SocketSharedState>,
    telemetry_tx: mpsc::Sender<TelemetryEvent>,
    metrics_rx: watch::Receiver<FlakyMetrics>,
    start_instant: Instant,
}

impl fmt::Debug for AdaptiveRedundancySocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdaptiveRedundancySocket")
            .field("local_addr", &self.io.local_addr())
            .field("enabled", &self.enabled.load(Ordering::Relaxed))
            .field(
                "redundancy_factor",
                &self.shared.redundancy_factor.load(Ordering::Relaxed),
            )
            .field("per_peer_auto", &self.config.per_peer_auto)
            .finish_non_exhaustive()
    }
}

impl AdaptiveRedundancySocket {
    /// Wrap an existing `std::net::UdpSocket` with adaptive redundancy framing and spawn the
    /// background lock-free Telemetry & Adaptation Actor on the current Tokio runtime.
    pub fn new(std_socket: std::net::UdpSocket, config: RedundancyConfig) -> Result<Arc<Self>> {
        Self::new_with_dcids(std_socket, config, Arc::new(AtomicBulkDcidTable::new()))
    }

    pub(crate) fn new_with_dcids(
        std_socket: std::net::UdpSocket,
        config: RedundancyConfig,
        bulk_dcids: Arc<AtomicBulkDcidTable>,
    ) -> Result<Arc<Self>> {
        std_socket.set_nonblocking(true)?;
        let inner = UdpSocketState::new((&std_socket).into())?;
        let io = tokio::net::UdpSocket::from_std(std_socket)?;
        Ok(Self::from_parts(io, inner, config, bulk_dcids))
    }

    /// Bind a new UDP socket (enabling dual-stack on IPv6 where supported) and wrap it in an
    /// [`AdaptiveRedundancySocket`].
    pub fn bind(addr: SocketAddr, config: RedundancyConfig) -> Result<Arc<Self>> {
        let sock = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
        if addr.is_ipv6()
            && let Err(e) = sock.set_only_v6(false)
        {
            tracing::debug!(%e, %addr, "unable to make IPv6 UDP socket dual-stack");
        }
        sock.bind(&addr.into())?;
        let _ = sock.set_recv_buffer_size(2 * 1024 * 1024);
        let _ = sock.set_send_buffer_size(2 * 1024 * 1024);
        sock.set_nonblocking(true)?;
        let std_sock: std::net::UdpSocket = sock.into();
        Self::new(std_sock, config)
    }

    fn from_parts(
        io: tokio::net::UdpSocket,
        inner: UdpSocketState,
        config: RedundancyConfig,
        bulk_dcids: Arc<AtomicBulkDcidTable>,
    ) -> Arc<Self> {
        let initial_factor = config.initial_factor.clamp(1, MAX_REDUNDANCY_FACTOR);
        let shared = Arc::new(SocketSharedState {
            redundancy_factor: AtomicU8::new(initial_factor),
            observed_loss_ppm: AtomicU32::new(0),
            tx_seq: AtomicU32::new(0),
            peers: AtomicPeerTable::new(config.peer_table_capacity),
            no_dup_ring: AtomicNoDupRing::new(),
            bulk_dcids,
            packets_sent: AtomicU64::new(0),
            duplicates_sent: AtomicU64::new(0),
            unreliable_nodup_sent: AtomicU64::new(0),
            bulk_bypass_packets_sent: AtomicU64::new(0),
            duplicates_dropped_rx: AtomicU64::new(0),
            raw_packets_received: AtomicU64::new(0),
            wrapped_packets_received: AtomicU64::new(0),
        });

        let (telemetry_tx, telemetry_rx) = mpsc::channel(config.telemetry_channel_capacity.max(64));
        let initial_metrics = FlakyMetrics {
            redundancy_factor: initial_factor,
            ..FlakyMetrics::default()
        };
        let (metrics_tx, metrics_rx) = watch::channel(initial_metrics);

        let actor_shared = Arc::clone(&shared);
        let per_peer_auto = config.per_peer_auto;
        tokio::spawn(run_telemetry_actor(
            actor_shared,
            per_peer_auto,
            telemetry_rx,
            metrics_tx,
        ));

        Arc::new(Self {
            io,
            inner,
            config,
            enabled: AtomicBool::new(config.enabled),
            shared,
            telemetry_tx,
            metrics_rx,
            start_instant: Instant::now(),
        })
    }

    /// Return the local bound UDP socket address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    /// Wait until the underlying UDP socket is writable.
    pub async fn writable(&self) -> io::Result<()> {
        self.io.writable().await
    }

    /// Return the immutable socket configuration.
    pub fn config(&self) -> RedundancyConfig {
        self.config
    }

    /// Whether outbound redundancy framing is currently enabled.
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    /// Enable or disable outbound redundancy framing lock-free.
    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Relaxed);
    }

    /// Current socket-wide redundancy factor (`1..=3`).
    pub fn redundancy_factor(&self) -> u8 {
        self.shared
            .redundancy_factor
            .load(Ordering::Relaxed)
            .clamp(1, MAX_REDUNDANCY_FACTOR)
    }

    /// Manually set the socket-wide redundancy factor (`1..=3`) lock-free.
    pub fn set_redundancy_factor(&self, factor: u8) {
        let clamped = factor.clamp(1, MAX_REDUNDANCY_FACTOR);
        self.shared
            .redundancy_factor
            .store(clamped, Ordering::Relaxed);
        let _ = self.telemetry_tx.try_send(TelemetryEvent::ForceFactor {
            peer: None,
            factor: clamped,
        });
    }

    /// Manually set the redundancy factor (`1..=3`) for a specific known peer.
    pub fn set_peer_redundancy_factor(&self, peer: SocketAddr, factor: u8) {
        let clamped = factor.clamp(1, MAX_REDUNDANCY_FACTOR);
        if let Some(slot) = self.shared.peers.get_or_insert(peer, self.elapsed_ms()) {
            slot.redundancy_factor.store(clamped, Ordering::Relaxed);
        }
        let _ = self.telemetry_tx.try_send(TelemetryEvent::ForceFactor {
            peer: Some(peer),
            factor: clamped,
        });
    }

    /// Returns `true` if `peer` has been observed sending OxSSH redundancy-framed datagrams.
    pub fn is_peer_redundancy_capable(&self, peer: SocketAddr) -> bool {
        self.shared
            .peers
            .get(peer)
            .is_some_and(|slot| slot.redundancy_capable.load(Ordering::Relaxed))
    }

    /// Current adaptive redundancy factor for `peer` (falling back to socket-wide factor).
    pub fn peer_redundancy_factor(&self, peer: SocketAddr) -> u8 {
        if let Some(slot) = self.shared.peers.get(peer) {
            let f = slot.redundancy_factor.load(Ordering::Relaxed);
            if f > 0 {
                return f.clamp(1, MAX_REDUNDANCY_FACTOR);
            }
        }
        self.redundancy_factor()
    }

    /// Feed a QUIC-level path loss rate sample and SRTT into the background Telemetry Actor.
    pub fn feed_quic_path_sample(&self, peer: Option<SocketAddr>, loss_rate: f64, srtt_ms: f64) {
        let _ = self.telemetry_tx.try_send(TelemetryEvent::QuicPathSample {
            peer,
            loss_rate: loss_rate.clamp(0.0, 1.0),
            srtt_ms,
        });
    }

    /// Feed an updated QUIC SRTT measurement (in milliseconds) without altering loss EWMA.
    pub fn feed_quic_srtt(&self, srtt_ms: f64) {
        let _ = self
            .telemetry_tx
            .try_send(TelemetryEvent::QuicSrtt { srtt_ms });
    }

    /// Snapshot live network flakiness and redundancy metrics lock-free.
    pub fn metrics(&self) -> FlakyMetrics {
        let mut m = *self.metrics_rx.borrow();
        m.redundancy_factor = self.redundancy_factor();
        m.packets_sent = self.shared.packets_sent.load(Ordering::Relaxed);
        m.duplicates_sent = self.shared.duplicates_sent.load(Ordering::Relaxed);
        m.duplicates_dropped_rx = self.shared.duplicates_dropped_rx.load(Ordering::Relaxed);
        m
    }

    /// Subscribe to live [`FlakyMetrics`] updates via a lock-free `watch::Receiver`.
    pub fn subscribe_metrics(&self) -> watch::Receiver<FlakyMetrics> {
        self.metrics_rx.clone()
    }

    /// Number of vanilla (unframed) UDP datagrams received and passed through untouched.
    pub fn raw_packets_received(&self) -> u64 {
        self.shared.raw_packets_received.load(Ordering::Relaxed)
    }

    /// Number of fresh OxSSH redundancy-framed datagrams unwrapped and delivered.
    pub fn wrapped_packets_received(&self) -> u64 {
        self.shared.wrapped_packets_received.load(Ordering::Relaxed)
    }

    /// Suppress outer packet duplication (`factor = 1`) for the next outgoing QUIC Short Header
    /// datagram matching an unreliable application datagram of `app_datagram_len` bytes (used by
    /// UDP socket tunnels `-L udp:` / `-R udp:` and non-TCP TUN packets so outer UDP handles its
    /// own packet loss without redundant duplication).
    ///
    /// QUIC Long Header handshake packets are NEVER suppressed.
    pub fn suppress_next_datagram_duplication(&self, app_datagram_len: usize) {
        self.shared
            .no_dup_ring
            .register(app_datagram_len, self.elapsed_ms());
    }

    /// Number of unreliable UDP-tunnel datagrams sent at 1x (duplication suppressed).
    pub fn unreliable_nodup_sent(&self) -> u64 {
        self.shared.unreliable_nodup_sent.load(Ordering::Relaxed)
    }

    /// Keep a registration alive across endpoint migration without retaining the old socket.
    pub fn bulk_dcid_table(&self) -> Arc<AtomicBulkDcidTable> {
        Arc::clone(&self.shared.bulk_dcids)
    }

    /// Register an 8-byte QUIC Destination Connection ID (DCID) prefix belonging to a bulk
    /// sidecar connection so its short-header packets completely bypass `RedundancyHeader`
    /// wrapping, duplication, and `AtomicDedupWindow`, while preserving UDP GSO.
    ///
    /// Returns `true` if registered (or already present), or `false` if all
    /// [`BULK_DCID_TABLE_CAPACITY`] (8) slots are occupied.
    pub fn register_bulk_dcid(&self, dcid_prefix: [u8; 8]) -> bool {
        self.shared.bulk_dcids.register(dcid_prefix)
    }

    /// Unregister a previously registered bulk sidecar QUIC DCID prefix.
    pub fn unregister_bulk_dcid(&self, dcid_prefix: [u8; 8]) {
        self.shared.bulk_dcids.unregister(dcid_prefix);
    }

    /// Returns `true` if at least one bulk sidecar DCID prefix is currently registered.
    #[inline]
    pub fn has_bulk_dcids(&self) -> bool {
        self.shared.bulk_dcids.has_any()
    }

    /// Number of bulk sidecar datagrams transmitted verbatim (1x, bypassing redundancy framing).
    pub fn bulk_bypass_packets_sent(&self) -> u64 {
        self.shared.bulk_bypass_packets_sent.load(Ordering::Relaxed)
    }

    #[inline]
    fn is_bulk_bypass_packet(&self, payload: &[u8]) -> bool {
        self.shared.bulk_dcids.matches_short_header_packet(payload)
    }

    #[inline]
    fn elapsed_ms(&self) -> u64 {
        self.start_instant.elapsed().as_millis() as u64
    }

    /// Determine whether an outbound transmit to `destination` should be wrapped, along with
    /// the redundancy factor and optional peer slot for per-peer sequence numbering.
    fn resolve_outbound_mode(
        &self,
        destination: SocketAddr,
    ) -> (bool, u8, Option<&AtomicPeerSlot>) {
        if !self.enabled.load(Ordering::Relaxed) {
            return (false, 1, None);
        }

        if self.config.per_peer_auto {
            if let Some(slot) = self.shared.peers.get(destination)
                && slot.redundancy_capable.load(Ordering::Relaxed)
            {
                let peer_factor = slot.redundancy_factor.load(Ordering::Relaxed);
                let factor = if peer_factor > 0 {
                    peer_factor
                } else {
                    self.shared.redundancy_factor.load(Ordering::Relaxed)
                }
                .clamp(1, MAX_REDUNDANCY_FACTOR);
                return (true, factor, Some(slot));
            }
            return (false, 1, None);
        }

        let factor = self
            .shared
            .redundancy_factor
            .load(Ordering::Relaxed)
            .clamp(1, MAX_REDUNDANCY_FACTOR);
        (true, factor, None)
    }

    fn send_wrapped_datagram(
        &self,
        transmit: &Transmit<'_>,
        payload: &[u8],
        factor: u8,
        peer_slot: Option<&AtomicPeerSlot>,
    ) -> io::Result<()> {
        let is_long_hdr = !payload.is_empty() && (payload[0] & 0x80) != 0;
        let nodup_match = if is_long_hdr {
            None
        } else {
            self.shared
                .no_dup_ring
                .peek_match(payload.len(), self.elapsed_ms())
        };
        let observed_loss_ppm = match peer_slot {
            Some(slot) => slot
                .observed_loss_ppm
                .load(Ordering::Relaxed)
                .max(self.shared.observed_loss_ppm.load(Ordering::Relaxed)),
            None => self.shared.observed_loss_ppm.load(Ordering::Relaxed),
        };
        let (copies, rtt_sensitive) = if nodup_match.is_some() {
            (1, false)
        } else {
            redundancy_copies_for_packet(
                payload,
                factor,
                observed_loss_ppm,
                self.config.rtt_size_threshold,
                self.config.duplicate_long_headers,
            )
        };

        let seq = match peer_slot {
            Some(slot) => slot.tx_seq.fetch_add(1, Ordering::Relaxed),
            None => self.shared.tx_seq.fetch_add(1, Ordering::Relaxed),
        };

        let total_len = REDUNDANCY_HEADER_LEN + payload.len();
        let mut stack_buf = [0u8; STACK_TX_BUF_LEN];
        let mut heap_buf: Vec<u8>;
        let buf: &mut [u8] = if total_len <= STACK_TX_BUF_LEN {
            &mut stack_buf[..total_len]
        } else {
            heap_buf = vec![0u8; total_len];
            &mut heap_buf[..total_len]
        };

        buf[REDUNDANCY_HEADER_LEN..].copy_from_slice(payload);

        for copy_idx in 0..copies {
            let hdr = RedundancyHeader {
                seq,
                copy_idx,
                total_copies: copies,
                rtt_sensitive,
            };
            buf[..REDUNDANCY_HEADER_LEN].copy_from_slice(&hdr.encode());

            let wrapped = Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: buf,
                segment_size: None,
                src_ip: transmit.src_ip,
            };

            let send_res = self.io.try_io(Interest::WRITABLE, || {
                self.inner.send((&self.io).into(), &wrapped)
            });

            match send_res {
                Ok(()) => {
                    if copy_idx == 0 {
                        if let Some((slot_idx, expected)) = nodup_match {
                            let _ = self.shared.no_dup_ring.consume_slot(slot_idx, expected);
                            self.shared
                                .unreliable_nodup_sent
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        self.shared.packets_sent.fetch_add(1, Ordering::Relaxed);
                    } else {
                        self.shared.duplicates_sent.fetch_add(1, Ordering::Relaxed);
                    }
                }
                Err(e) => {
                    if copy_idx == 0 {
                        return Err(e);
                    }
                    // Extra redundant copies are best-effort: never fail or stall the primary
                    // datagram if the kernel TX queue momentarily returns WouldBlock.
                    break;
                }
            }
        }

        Ok(())
    }

    /// Process a decoded `RedundancyHeader` on RX. Returns `true` if fresh, `false` if duplicate.
    fn handle_wrapped_rx(&self, peer: SocketAddr, header: RedundancyHeader, now_ms: u64) -> bool {
        // Always feed every received copy (including duplicates!) to the Telemetry Actor so
        // `AdaptiveRedundancyController::observe_inbound` computes accurate raw wire loss.
        let _ = self
            .telemetry_tx
            .try_send(TelemetryEvent::RxRedundancyHeader { peer, header });

        let fresh = if let Some(slot) = self.shared.peers.get_or_insert(peer, now_ms) {
            slot.redundancy_capable.store(true, Ordering::Relaxed);
            slot.dedup.check_and_insert(header.seq)
        } else {
            // Peer table saturated with active peers: pass through without dropping valid packets.
            true
        };

        if fresh {
            self.shared
                .wrapped_packets_received
                .fetch_add(1, Ordering::Relaxed);
        } else {
            self.shared
                .duplicates_dropped_rx
                .fetch_add(1, Ordering::Relaxed);
        }
        fresh
    }

    /// Strip redundancy headers and filter duplicates in-place across a received batch of
    /// `count` messages (supporting both single datagrams and GRO-coalesced batches).
    fn process_rx_batch(
        &self,
        count: usize,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> usize {
        let mut write_idx = 0usize;
        let now_ms = self.elapsed_ms();

        for read_idx in 0..count {
            let orig_meta = meta[read_idx];
            let orig_len = orig_meta.len;
            if orig_len == 0 || orig_len > bufs[read_idx].len() {
                continue;
            }
            let orig_stride = if orig_meta.stride == 0 {
                orig_len
            } else {
                orig_meta.stride
            };

            if orig_len <= orig_stride {
                // Fast path: single UDP datagram in this buffer slot.
                // Registered bulk sidecar packets bypass redundancy decoding and AtomicDedupWindow.
                let decoded = if self.is_bulk_bypass_packet(&bufs[read_idx][..orig_len]) {
                    None
                } else {
                    RedundancyHeader::decode(&bufs[read_idx][..orig_len]).map(|(h, _)| h)
                };
                match decoded {
                    Some(hdr) => {
                        let new_len = orig_len - REDUNDANCY_HEADER_LEN;
                        if new_len > bufs[write_idx].len()
                            || !self.handle_wrapped_rx(orig_meta.addr, hdr, now_ms)
                        {
                            continue;
                        }
                        if write_idx == read_idx {
                            bufs[read_idx].copy_within(REDUNDANCY_HEADER_LEN..orig_len, 0);
                        } else {
                            let (left, right) = bufs.split_at_mut(read_idx);
                            left[write_idx][..new_len]
                                .copy_from_slice(&right[0][REDUNDANCY_HEADER_LEN..orig_len]);
                        }
                        let mut updated = orig_meta;
                        updated.len = new_len;
                        updated.stride = new_len;
                        meta[write_idx] = updated;
                        write_idx += 1;
                    }
                    None => {
                        if orig_len > bufs[write_idx].len() {
                            continue;
                        }
                        self.shared
                            .raw_packets_received
                            .fetch_add(1, Ordering::Relaxed);
                        if write_idx != read_idx {
                            let (left, right) = bufs.split_at_mut(read_idx);
                            left[write_idx][..orig_len].copy_from_slice(&right[0][..orig_len]);
                        }
                        let mut updated = orig_meta;
                        updated.len = orig_len;
                        updated.stride = orig_len;
                        meta[write_idx] = updated;
                        write_idx += 1;
                    }
                }
            } else {
                if orig_len > bufs[write_idx].len() {
                    continue;
                }
                // GRO coalesced batch: process each sub-datagram of `orig_stride` bytes.
                let (new_len, new_stride) = self.process_gro_slot(
                    &mut bufs[read_idx][..orig_len],
                    orig_stride,
                    orig_meta.addr,
                    now_ms,
                );
                if new_len == 0 {
                    continue;
                }
                if write_idx != read_idx {
                    let (left, right) = bufs.split_at_mut(read_idx);
                    left[write_idx][..new_len].copy_from_slice(&right[0][..new_len]);
                }
                let mut updated = orig_meta;
                updated.len = new_len;
                updated.stride = new_stride;
                meta[write_idx] = updated;
                write_idx += 1;
            }
        }

        write_idx
    }

    /// Compact and deduplicate a GRO-coalesced buffer in-place.
    /// Returns `(new_total_len, new_stride)`.
    fn process_gro_slot(
        &self,
        buf: &mut [u8],
        orig_stride: usize,
        peer: SocketAddr,
        now_ms: u64,
    ) -> (usize, usize) {
        let total = buf.len();
        let mut src_off = 0usize;
        let mut dst_off = 0usize;
        let mut out_stride: Option<usize> = None;
        let mut prev_was_short = false;

        while src_off < total {
            let end = (src_off + orig_stride).min(total);
            let chunk_len = end - src_off;
            let decoded = if self.is_bulk_bypass_packet(&buf[src_off..end]) {
                None
            } else {
                RedundancyHeader::decode(&buf[src_off..end]).map(|(h, _)| h)
            };

            let (payload_start, payload_len, expected_stride) = match decoded {
                Some(_) => (
                    src_off + REDUNDANCY_HEADER_LEN,
                    chunk_len - REDUNDANCY_HEADER_LEN,
                    orig_stride.saturating_sub(REDUNDANCY_HEADER_LEN),
                ),
                None => (src_off, chunk_len, orig_stride),
            };

            if payload_len == 0 {
                src_off = end;
                continue;
            }

            // Ensure every non-last chunk in the compacted GRO slot shares the exact same stride.
            if let Some(s) = out_stride
                && (prev_was_short || payload_len > s || expected_stride != s)
            {
                // Guard against forged mixed wrapped/vanilla datagrams inside one GRO buffer.
                src_off = end;
                continue;
            }

            // Rejected mixed-stride chunks must not change capability or replay state.
            if let Some(header) = decoded {
                if !self.handle_wrapped_rx(peer, header, now_ms) {
                    src_off = end;
                    continue;
                }
            } else {
                self.shared
                    .raw_packets_received
                    .fetch_add(1, Ordering::Relaxed);
            }
            if out_stride.is_none() {
                out_stride = Some(if payload_len == expected_stride {
                    expected_stride
                } else {
                    payload_len
                });
            }

            if dst_off != payload_start {
                buf.copy_within(payload_start..(payload_start + payload_len), dst_off);
            }
            dst_off += payload_len;
            if let Some(s) = out_stride
                && payload_len < s
            {
                prev_was_short = true;
            }
            src_off = end;
        }

        let final_stride = out_stride.unwrap_or(dst_off).min(dst_off);
        (dst_off, final_stride)
    }
}

type WritableFut = Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync + 'static>>;

/// Reusable lock-free [`UdpPoller`] notifying callers when the underlying Tokio UDP socket is writable.
struct WritablePoller {
    socket: Arc<AdaptiveRedundancySocket>,
    fut: Option<WritableFut>,
}

impl fmt::Debug for WritablePoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WritablePoller").finish_non_exhaustive()
    }
}

impl UdpPoller for WritablePoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let fut = this.fut.get_or_insert_with(|| {
            let socket = Arc::clone(&this.socket);
            Box::pin(async move { socket.io.writable().await })
        });
        let res = fut.as_mut().poll(cx);
        if res.is_ready() {
            this.fut = None;
        }
        res
    }
}

impl AsyncUdpSocket for AdaptiveRedundancySocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(WritablePoller {
            socket: self,
            fut: None,
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let (wrap, factor, peer_slot) = self.resolve_outbound_mode(transmit.destination);
        let all_bulk_bypass = if self.has_bulk_dcids() {
            match transmit.segment_size {
                Some(seg) if seg > 0 && seg < transmit.contents.len() => transmit
                    .contents
                    .chunks(seg)
                    .all(|chunk| self.is_bulk_bypass_packet(chunk)),
                _ => self.is_bulk_bypass_packet(transmit.contents),
            }
        } else {
            false
        };

        if !wrap || all_bulk_bypass {
            self.io.try_io(Interest::WRITABLE, || {
                self.inner.send((&self.io).into(), transmit)
            })?;
            let datagrams = match transmit.segment_size {
                Some(seg) if seg > 0 && seg < transmit.contents.len() => {
                    transmit.contents.len().div_ceil(seg) as u64
                }
                _ => 1,
            };
            self.shared
                .packets_sent
                .fetch_add(datagrams, Ordering::Relaxed);
            if all_bulk_bypass {
                self.shared
                    .bulk_bypass_packets_sent
                    .fetch_add(datagrams, Ordering::Relaxed);
            }
            return Ok(());
        }

        match transmit.segment_size {
            Some(seg) if seg > 0 && seg < transmit.contents.len() => {
                for (idx, chunk) in transmit.contents.chunks(seg).enumerate() {
                    let res = if self.is_bulk_bypass_packet(chunk) {
                        let raw_tx = Transmit {
                            destination: transmit.destination,
                            ecn: transmit.ecn,
                            contents: chunk,
                            segment_size: None,
                            src_ip: transmit.src_ip,
                        };
                        let send_res = self.io.try_io(Interest::WRITABLE, || {
                            self.inner.send((&self.io).into(), &raw_tx)
                        });
                        if send_res.is_ok() {
                            self.shared.packets_sent.fetch_add(1, Ordering::Relaxed);
                            self.shared
                                .bulk_bypass_packets_sent
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        send_res
                    } else {
                        self.send_wrapped_datagram(transmit, chunk, factor, peer_slot)
                    };
                    if let Err(e) = res {
                        if idx == 0 {
                            return Err(e);
                        }
                        break;
                    }
                }
                Ok(())
            }
            _ => self.send_wrapped_datagram(transmit, transmit.contents, factor, peer_slot),
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            ready!(self.io.poll_recv_ready(cx))?;
            let count = match self.io.try_io(Interest::READABLE, || {
                self.inner.recv((&self.io).into(), bufs, meta)
            }) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Poll::Ready(Err(e)),
            };
            let kept = self.process_rx_batch(count, bufs, meta);
            if kept > 0 {
                return Poll::Ready(Ok(kept));
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }

    fn max_transmit_segments(&self) -> usize {
        if !self.enabled.load(Ordering::Relaxed) || self.has_bulk_dcids() {
            // Preserve UDP GSO when redundancy framing is disabled or bulk DCID bypass is active.
            // Framed interactive sends are still split into individual 1-segment writes inside
            // `try_send` so `RedundancyHeader` never spans GSO segments.
            self.inner.max_gso_segments()
        } else {
            // Split segments in Quinn when redundancy framing is active so each datagram
            // receives its own 5-byte RedundancyHeader and clean WouldBlock semantics.
            1
        }
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.gro_segments()
    }
}

/// Check the socket bounds at compile time.
#[allow(dead_code)]
fn _assert_send_sync() {
    fn assert_impl<T: Send + Sync + AsyncUdpSocket>() {}
    assert_impl::<AdaptiveRedundancySocket>();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::poll_fn;
    use std::net::{Ipv4Addr, Ipv6Addr};

    async fn send_one(sock: &Arc<AdaptiveRedundancySocket>, transmit: &Transmit<'_>) {
        let mut poller = Arc::clone(sock).create_io_poller();
        loop {
            match sock.try_send(transmit) {
                Ok(()) => return,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    poll_fn(|cx| poller.as_mut().poll_writable(cx))
                        .await
                        .expect("poll_writable");
                }
                Err(e) => panic!("unexpected try_send error: {e}"),
            }
        }
    }

    async fn recv_one(sock: &AdaptiveRedundancySocket) -> (Vec<u8>, RecvMeta) {
        let mut storage = vec![0u8; 4096];
        let mut metas = [RecvMeta::default(); 1];
        let n = poll_fn(|cx| {
            let mut iovs = [IoSliceMut::new(&mut storage)];
            sock.poll_recv(cx, &mut iovs, &mut metas)
        })
        .await
        .expect("poll_recv");
        assert_eq!(n, 1);
        (storage[..metas[0].len].to_vec(), metas[0])
    }

    #[test]
    fn atomic_dedup_window_in_order_duplicates_reordering_and_wraparound() {
        let w = AtomicDedupWindow::<1024>::new();
        assert_eq!(w.highest_seq(), None);

        // Fresh, duplicate, out-of-order within window
        assert!(w.check_and_insert(10));
        assert_eq!(w.highest_seq(), Some(10));
        assert!(!w.check_and_insert(10));
        assert!(w.check_and_insert(15));
        assert!(w.check_and_insert(12));
        assert!(!w.check_and_insert(12));

        // Sequence 0 works (distinguished from empty sentinel 0)
        let w0 = AtomicDedupWindow::<64>::new();
        assert!(w0.check_and_insert(0));
        assert!(!w0.check_and_insert(0));
        assert!(w0.check_and_insert(1));

        // Advance past window evicts old sequence
        assert!(w.check_and_insert(10 + 1024));
        assert!(!w.check_and_insert(10));

        // Extreme diff == i32::MIN must NOT panic with overflow
        assert!(!w.check_and_insert(10u32.wrapping_add(1024).wrapping_add(0x8000_0000)));

        // u32::MAX wraparound
        let wrap = AtomicDedupWindow::<64>::new();
        assert!(wrap.check_and_insert(u32::MAX - 1));
        assert!(wrap.check_and_insert(0));
        assert!(wrap.check_and_insert(u32::MAX));
        assert!(!wrap.check_and_insert(u32::MAX));
        assert!(!wrap.check_and_insert(u32::MAX - 1));
        assert!(wrap.check_and_insert(1));
        assert!(!wrap.check_and_insert(0));
    }

    #[test]
    fn atomic_dedup_window_concurrent_threads_exactly_one_winner() {
        let w = Arc::new(AtomicDedupWindow::<1024>::new());
        let winners = Arc::new(AtomicU32::new(0));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let w = Arc::clone(&w);
            let winners = Arc::clone(&winners);
            handles.push(std::thread::spawn(move || {
                for seq in 0..500u32 {
                    if w.check_and_insert(seq) {
                        winners.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(winners.load(Ordering::Relaxed), 500);
    }

    #[test]
    fn rtt_sensitivity_classification() {
        // Small packet (ACK / interactive keystroke): RTT-sensitive
        assert!(is_rtt_sensitive_datagram(&[0x40; 64], 512, true));
        assert!(is_rtt_sensitive_datagram(&[0x40; 512], 512, true));

        // Large QUIC short-header bulk packet: NOT RTT-sensitive
        assert!(!is_rtt_sensitive_datagram(&[0x40; 1200], 512, true));

        // Large QUIC Initial/Handshake long-header packet (bit 7 = 1): RTT-sensitive!
        assert!(is_rtt_sensitive_datagram(&[0xc0; 1200], 512, true));
        assert!(!is_rtt_sensitive_datagram(&[0xc0; 1200], 512, false));
    }

    #[test]
    fn canonical_addr_maps_ipv4_mapped_v6() {
        let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4433);
        let mapped = SocketAddr::new(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), 4433);
        assert_eq!(canonical_addr(mapped), v4);
        let pure_v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 4433);
        assert_eq!(canonical_addr(pure_v6), pure_v6);
    }

    #[tokio::test]
    async fn redundancy_duplication_and_dedup_strip_cleanly() {
        let rx_sock = AdaptiveRedundancySocket::bind(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            RedundancyConfig::server(),
        )
        .unwrap();
        let rx_addr = rx_sock.local_addr().unwrap();

        let mut tx_cfg = RedundancyConfig::client();
        tx_cfg.initial_factor = 3;
        let tx_sock =
            AdaptiveRedundancySocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), tx_cfg)
                .unwrap();

        // Send 5 small RTT-sensitive packets at 3x redundancy (15 wire datagrams -> 5 fresh delivered).
        for i in 0..5u8 {
            let payload = [0x40, i, 0xaa, 0xbb, 0xcc];
            let transmit = Transmit {
                destination: rx_addr,
                ecn: None,
                contents: &payload,
                segment_size: None,
                src_ip: None,
            };
            send_one(&tx_sock, &transmit).await;
        }

        let tx_metrics = tx_sock.metrics();
        assert_eq!(tx_metrics.packets_sent, 5);
        assert_eq!(tx_metrics.duplicates_sent, 10);

        for i in 0..5u8 {
            let (data, _meta) = recv_one(&rx_sock).await;
            assert_eq!(data, vec![0x40, i, 0xaa, 0xbb, 0xcc]);
        }

        // Send one more fresh packet so any trailing duplicates in kernel RX buffer are drained.
        let sentinel = [0x40, 0xfe, 0xef];
        send_one(
            &tx_sock,
            &Transmit {
                destination: rx_addr,
                ecn: None,
                contents: &sentinel,
                segment_size: None,
                src_ip: None,
            },
        )
        .await;
        let (data, _meta) = recv_one(&rx_sock).await;
        assert_eq!(data, sentinel);

        let rx_metrics = rx_sock.metrics();
        assert_eq!(rx_sock.wrapped_packets_received(), 6);
        assert!(
            rx_metrics.duplicates_dropped_rx >= 10,
            "expected >= 10 dropped duplicates, got {}",
            rx_metrics.duplicates_dropped_rx
        );
        assert!(rx_sock.is_peer_redundancy_capable(tx_sock.local_addr().unwrap()));
    }

    #[tokio::test]
    async fn bulk_short_header_packets_are_not_duplicated() {
        let raw_rx = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let rx_addr = raw_rx.local_addr().unwrap();

        let mut tx_cfg = RedundancyConfig::client();
        tx_cfg.initial_factor = 3;
        let tx_sock =
            AdaptiveRedundancySocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), tx_cfg)
                .unwrap();

        // Large QUIC short-header packet (> 512B, bit 7 == 0): must transmit 1 copy only!
        let bulk = vec![0x40u8; 1100];
        send_one(
            &tx_sock,
            &Transmit {
                destination: rx_addr,
                ecn: None,
                contents: &bulk,
                segment_size: None,
                src_ip: None,
            },
        )
        .await;

        // Large QUIC Initial long-header packet (bit 7 == 1): must transmit 3 copies!
        let initial = vec![0xc0u8; 1200];
        send_one(
            &tx_sock,
            &Transmit {
                destination: rx_addr,
                ecn: None,
                contents: &initial,
                segment_size: None,
                src_ip: None,
            },
        )
        .await;

        let m = tx_sock.metrics();
        assert_eq!(m.packets_sent, 2);
        assert_eq!(m.duplicates_sent, 2); // 0 dups for bulk + 2 dups for Initial!

        // Verify wire format on raw UDP receiver.
        let mut wire = [0u8; 2048];
        let (n1, _) = raw_rx.recv_from(&mut wire).await.unwrap();
        let (h1, p1) = RedundancyHeader::decode(&wire[..n1]).unwrap();
        assert!(!h1.rtt_sensitive);
        assert_eq!(h1.total_copies, 1);
        assert_eq!(p1.len(), 1100);

        for expected_copy in 0..3u8 {
            let (n, _) = raw_rx.recv_from(&mut wire).await.unwrap();
            let (h, p) = RedundancyHeader::decode(&wire[..n]).unwrap();
            assert!(h.rtt_sensitive);
            assert_eq!(h.total_copies, 3);
            assert_eq!(h.copy_idx, expected_copy);
            assert_eq!(p.len(), 1200);
        }
    }

    #[tokio::test]
    async fn vanilla_quic_packets_pass_through_untouched_and_server_auto_demuxes() {
        let server_sock = AdaptiveRedundancySocket::bind(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            RedundancyConfig::server(),
        )
        .unwrap();
        let server_addr = server_sock.local_addr().unwrap();

        // Vanilla QUIC/SSH3 client (raw UDP socket, no redundancy header).
        let vanilla_client = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let vanilla_addr = vanilla_client.local_addr().unwrap();

        // Standard QUIC Initial (0xc0...) and Short Header (0x40...) packets.
        let quic_initial = [0xc0, 0x00, 0x00, 0x00, 0x01, 0x11, 0x22, 0x33];
        let quic_short = [0x40, 0xde, 0xad, 0xbe, 0xef, 0x01, 0x02];
        vanilla_client
            .send_to(&quic_initial, server_addr)
            .await
            .unwrap();
        vanilla_client
            .send_to(&quic_short, server_addr)
            .await
            .unwrap();

        let (d1, m1) = recv_one(&server_sock).await;
        assert_eq!(d1, quic_initial);
        assert_eq!(m1.addr, vanilla_addr);

        let (d2, m2) = recv_one(&server_sock).await;
        assert_eq!(d2, quic_short);
        assert_eq!(m2.addr, vanilla_addr);

        assert_eq!(server_sock.raw_packets_received(), 2);
        assert!(!server_sock.is_peer_redundancy_capable(vanilla_addr));

        // Server reply to vanilla peer MUST be sent raw (unwrapped)!
        let reply = [0x40, 0x99, 0x88, 0x77];
        send_one(
            &server_sock,
            &Transmit {
                destination: vanilla_addr,
                ecn: None,
                contents: &reply,
                segment_size: None,
                src_ip: None,
            },
        )
        .await;

        let mut rx_buf = [0u8; 64];
        let (rn, _) = vanilla_client.recv_from(&mut rx_buf).await.unwrap();
        assert_eq!(&rx_buf[..rn], &reply);
        assert!(RedundancyHeader::decode(&rx_buf[..rn]).is_none());

        // Disabled client socket also sends completely untouched bytes.
        let disabled_client = AdaptiveRedundancySocket::bind(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            RedundancyConfig::disabled(),
        )
        .unwrap();
        send_one(
            &disabled_client,
            &Transmit {
                destination: vanilla_addr,
                ecn: None,
                contents: &quic_short,
                segment_size: None,
                src_ip: None,
            },
        )
        .await;
        let (dn, _) = vanilla_client.recv_from(&mut rx_buf).await.unwrap();
        assert_eq!(&rx_buf[..dn], &quic_short);
    }

    #[tokio::test]
    async fn batch_compaction_respects_unequal_receive_buffers() {
        let sock = AdaptiveRedundancySocket::bind(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            RedundancyConfig::server(),
        )
        .unwrap();
        let mut small = [0; 8];
        let mut large = [0x41; 32];
        let mut bufs = [IoSliceMut::new(&mut small), IoSliceMut::new(&mut large)];
        let mut meta = [RecvMeta::default(); 2];
        meta[0].len = 9;
        meta[1].len = 32;
        assert_eq!(sock.process_rx_batch(2, &mut bufs, &mut meta), 0);
        meta[1].len = 8;
        assert_eq!(sock.process_rx_batch(2, &mut bufs, &mut meta), 1);
        assert_eq!(small, [0x41; 8]);
    }

    #[tokio::test]
    async fn rejected_gro_chunk_does_not_mark_peer_or_consume_sequence() {
        let sock = AdaptiveRedundancySocket::bind(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            RedundancyConfig::server(),
        )
        .unwrap();
        let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 55555));
        let header = RedundancyHeader {
            seq: 42,
            copy_idx: 0,
            total_copies: 2,
            rtt_sensitive: true,
        };
        let mut batch = [0x41; 50];
        batch[25..25 + REDUNDANCY_HEADER_LEN].copy_from_slice(&header.encode());
        assert_eq!(sock.process_gro_slot(&mut batch, 25, peer, 1), (25, 25));
        assert!(!sock.is_peer_redundancy_capable(peer));
        assert_eq!(
            sock.process_gro_slot(&mut batch[25..], 25, peer, 2),
            (20, 20)
        );
        assert!(sock.is_peer_redundancy_capable(peer));
    }

    #[tokio::test]
    async fn gro_batch_compaction_and_dedup() {
        let sock = AdaptiveRedundancySocket::bind(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            RedundancyConfig::server(),
        )
        .unwrap();
        let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 55555));

        // Build a synthetic GRO-coalesced buffer with 3 datagrams of stride 25:
        // chunk 0: seq 1 copy 0 (fresh, payload 20B)
        // chunk 1: seq 1 copy 1 (duplicate -> dropped)
        // chunk 2: seq 2 copy 0 (fresh, payload 12B, trailing short packet)
        let mut gro = Vec::new();
        let h1_c0 = RedundancyHeader {
            seq: 1,
            copy_idx: 0,
            total_copies: 2,
            rtt_sensitive: true,
        }
        .encode();
        gro.extend_from_slice(&h1_c0);
        gro.extend_from_slice(&[0x41u8; 20]);

        let h1_c1 = RedundancyHeader {
            seq: 1,
            copy_idx: 1,
            total_copies: 2,
            rtt_sensitive: true,
        }
        .encode();
        gro.extend_from_slice(&h1_c1);
        gro.extend_from_slice(&[0x41u8; 20]);

        let h2_c0 = RedundancyHeader {
            seq: 2,
            copy_idx: 0,
            total_copies: 2,
            rtt_sensitive: true,
        }
        .encode();
        gro.extend_from_slice(&h2_c0);
        gro.extend_from_slice(&[0x42u8; 12]);

        let (new_len, new_stride) = sock.process_gro_slot(&mut gro, 25, peer, 1);
        assert_eq!(new_stride, 20);
        assert_eq!(new_len, 32);
        assert_eq!(&gro[..20], &[0x41u8; 20]);
        assert_eq!(&gro[20..32], &[0x42u8; 12]);
        assert_eq!(sock.metrics().duplicates_dropped_rx, 1);
    }

    #[tokio::test]
    async fn unreliable_udp_tunnel_suppresses_duplication_while_tty_and_handshakes_duplicate() {
        let mut cfg = RedundancyConfig::client();
        cfg.initial_factor = 3;
        let sender =
            AdaptiveRedundancySocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), cfg)
                .unwrap();
        let receiver = tokio::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let dst = receiver.local_addr().unwrap();

        // 1. Unreliable UDP tunnel datagram (app payload 80B -> encrypted QUIC Short Header ~110B):
        //    must be sent ONLY once (factor 1, zero duplicates)!
        sender.suppress_next_datagram_duplication(80);
        let mut udp_tunnel_short = vec![0x40u8; 110]; // Short Header (bit 7 = 0, bit 6 = 1)
        udp_tunnel_short[1] = 0xAA;
        send_one(
            &sender,
            &Transmit {
                destination: dst,
                ecn: None,
                contents: &udp_tunnel_short,
                segment_size: None,
                src_ip: None,
            },
        )
        .await;
        assert_eq!(sender.unreliable_nodup_sent(), 1);
        assert_eq!(sender.metrics().duplicates_sent, 0);

        // 2. Interactive TTY / TCP Short Header packet (110B, not suppressed):
        //    must send 3 copies (2 duplicates)!
        let mut tty_short = vec![0x40u8; 110];
        tty_short[1] = 0xBB;
        send_one(
            &sender,
            &Transmit {
                destination: dst,
                ecn: None,
                contents: &tty_short,
                segment_size: None,
                src_ip: None,
            },
        )
        .await;
        assert_eq!(sender.metrics().duplicates_sent, 2);

        // 3. QUIC Long Header handshake packet MUST NEVER be suppressed even if a UDP tunnel slot is queued!
        sender.suppress_next_datagram_duplication(80);
        let mut long_hdr = vec![0xC0u8; 110]; // Long Header (bit 7 = 1, bit 6 = 1)
        long_hdr[1] = 0xCC;
        send_one(
            &sender,
            &Transmit {
                destination: dst,
                ecn: None,
                contents: &long_hdr,
                segment_size: None,
                src_ip: None,
            },
        )
        .await;
        assert_eq!(sender.unreliable_nodup_sent(), 1); // still 1 (Long Header was NOT suppressed!)
        assert_eq!(sender.metrics().duplicates_sent, 4); // +2 duplicates for the Long Header!
    }

    #[test]
    fn size_scaled_loss_thresholds_duplicate_bulk_only_at_high_loss() {
        let (t2_tiny, t3_tiny) = size_scaled_loss_thresholds_ppm(100);
        let (t2_med, t3_med) = size_scaled_loss_thresholds_ppm(512);
        let (t2_bulk, t3_bulk) = size_scaled_loss_thresholds_ppm(1200);
        assert!(t2_tiny < t2_med && t2_med < t2_bulk);
        assert!(t3_tiny < t3_med && t3_med < t3_bulk);

        let tiny = vec![0x40u8; 100];
        let med = vec![0x40u8; 512];
        let bulk = vec![0x40u8; 1200];

        // At 3% loss: tiny (100B) duplicates 2x; medium (512B) & bulk (1200B) stay 1x.
        assert_eq!(
            redundancy_copies_for_packet(&tiny, 1, 30_000, 512, true).0,
            2
        );
        assert_eq!(
            redundancy_copies_for_packet(&med, 1, 30_000, 512, true).0,
            1
        );
        assert_eq!(
            redundancy_copies_for_packet(&bulk, 1, 30_000, 512, true).0,
            1
        );

        // At 12% loss: tiny (100B) -> 3x, medium (512B) -> 2x, large bulk (1200B) -> 2x!
        assert_eq!(
            redundancy_copies_for_packet(&tiny, 1, 120_000, 512, true).0,
            3
        );
        assert_eq!(
            redundancy_copies_for_packet(&med, 1, 120_000, 512, true).0,
            2
        );
        assert_eq!(
            redundancy_copies_for_packet(&bulk, 1, 120_000, 512, true).0,
            2
        );

        // At 25% loss: even 1200B bulk packets upgrade to 3x!
        assert_eq!(
            redundancy_copies_for_packet(&bulk, 1, 250_000, 512, true).0,
            3
        );
    }

    #[tokio::test]
    async fn bulk_dcid_registration_survives_socket_migration() {
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let old = AdaptiveRedundancySocket::bind(addr, RedundancyConfig::client()).unwrap();
        let table = old.bulk_dcid_table();
        assert!(table.register([9; 8]));
        let new = AdaptiveRedundancySocket::new_with_dcids(
            std::net::UdpSocket::bind(addr).unwrap(),
            old.config(),
            old.bulk_dcid_table(),
        )
        .unwrap();
        drop(old);
        assert!(new.has_bulk_dcids());
        table.unregister([9; 8]);
        assert!(!new.has_bulk_dcids());
    }

    #[tokio::test]
    async fn bulk_dcid_bypass_sends_raw_1x_while_interactive_duplicates_and_rx_skips_dedup() {
        let raw_rx = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let rx_addr = raw_rx.local_addr().unwrap();

        let mut tx_cfg = RedundancyConfig::client();
        tx_cfg.initial_factor = 3;
        let tx_sock =
            AdaptiveRedundancySocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), tx_cfg)
                .unwrap();

        // Without bulk DCIDs registered, enabled framing keeps max_transmit_segments at 1.
        assert!(!tx_sock.has_bulk_dcids());
        assert_eq!(tx_sock.max_transmit_segments(), 1);

        // Register bulk DCID prefix (plus verify capacity = 8, idempotency, and all-zero DCID).
        let bulk_dcid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        assert!(tx_sock.register_bulk_dcid(bulk_dcid));
        assert!(tx_sock.register_bulk_dcid(bulk_dcid)); // idempotent
        assert!(tx_sock.has_bulk_dcids());
        assert_eq!(
            tx_sock.max_transmit_segments(),
            tx_sock.inner.max_gso_segments()
        );

        // Fill remaining 7 slots including all-zero DCID; 9th distinct DCID must return false.
        assert!(tx_sock.register_bulk_dcid([0u8; 8]));
        for i in 2u8..8 {
            assert!(tx_sock.register_bulk_dcid([i; 8]));
        }
        assert!(!tx_sock.register_bulk_dcid([0xfe; 8]));
        for i in 2u8..8 {
            tx_sock.unregister_bulk_dcid([i; 8]);
        }
        tx_sock.unregister_bulk_dcid([0u8; 8]);

        // 1. Small QUIC short-header packet with registered bulk DCID:
        //    even though size <= 512B and initial_factor == 3, MUST bypass wrapping & send 1x raw!
        let mut bulk_pkt = vec![0x40u8; 64];
        bulk_pkt[1..9].copy_from_slice(&bulk_dcid);
        bulk_pkt[9..13].copy_from_slice(b"BULK");
        send_one(
            &tx_sock,
            &Transmit {
                destination: rx_addr,
                ecn: None,
                contents: &bulk_pkt,
                segment_size: None,
                src_ip: None,
            },
        )
        .await;
        assert_eq!(tx_sock.bulk_bypass_packets_sent(), 1);
        assert_eq!(tx_sock.metrics().duplicates_sent, 0);

        let mut wire = [0u8; 2048];
        let (n, _) = raw_rx.recv_from(&mut wire).await.unwrap();
        assert_eq!(&wire[..n], &bulk_pkt);
        assert!(RedundancyHeader::decode(&wire[..n]).is_none());

        // 2. Interactive short-header packet with a different DCID (even differing only in LSB):
        //    MUST still be wrapped and duplicated 3x!
        let mut interactive_pkt = vec![0x40u8; 64];
        let mut other_dcid = bulk_dcid;
        other_dcid[7] ^= 1;
        interactive_pkt[1..9].copy_from_slice(&other_dcid);
        send_one(
            &tx_sock,
            &Transmit {
                destination: rx_addr,
                ecn: None,
                contents: &interactive_pkt,
                segment_size: None,
                src_ip: None,
            },
        )
        .await;
        assert_eq!(tx_sock.metrics().duplicates_sent, 2);
        for copy in 0..3u8 {
            let (n, _) = raw_rx.recv_from(&mut wire).await.unwrap();
            let (hdr, inner) = RedundancyHeader::decode(&wire[..n]).expect("wrapped");
            assert_eq!(hdr.copy_idx, copy);
            assert_eq!(hdr.total_copies, 3);
            assert_eq!(inner, interactive_pkt.as_slice());
        }

        // 3. QUIC long-header packet (bit 7 = 1) with matching bytes 1..9 MUST NOT bypass!
        let mut long_hdr = vec![0xC0u8; 64];
        long_hdr[1..9].copy_from_slice(&bulk_dcid);
        send_one(
            &tx_sock,
            &Transmit {
                destination: rx_addr,
                ecn: None,
                contents: &long_hdr,
                segment_size: None,
                src_ip: None,
            },
        )
        .await;
        assert_eq!(tx_sock.metrics().duplicates_sent, 4);
        for _ in 0..3 {
            let (n, _) = raw_rx.recv_from(&mut wire).await.unwrap();
            assert!(RedundancyHeader::decode(&wire[..n]).is_some());
        }

        // 4. Inbound RX verification: registered bulk packets (even if fixed bit is greased to 0x28!)
        //    must pass through verbatim and never enter AtomicDedupWindow.
        let srv_sock = AdaptiveRedundancySocket::bind(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            RedundancyConfig::server(),
        )
        .unwrap();
        assert!(srv_sock.register_bulk_dcid(bulk_dcid));
        let srv_addr = srv_sock.local_addr().unwrap();

        let mut greased_bulk = vec![0x28u8; 32]; // bit 7 = 0, matches RedundancyHeader magic 0x20!
        greased_bulk[1..9].copy_from_slice(&bulk_dcid);
        // Send twice: if it wrongly entered AtomicDedupWindow, the second would be dropped.
        raw_rx.send_to(&greased_bulk, srv_addr).await.unwrap();
        raw_rx.send_to(&greased_bulk, srv_addr).await.unwrap();

        let (d1, _) = recv_one(&srv_sock).await;
        let (d2, _) = recv_one(&srv_sock).await;
        assert_eq!(d1, greased_bulk);
        assert_eq!(d2, greased_bulk);
        assert_eq!(srv_sock.wrapped_packets_received(), 0);
        assert_eq!(srv_sock.metrics().duplicates_dropped_rx, 0);
        assert_eq!(srv_sock.raw_packets_received(), 2);

        // 5. Unregistering bulk DCID restores wrapping and resets max_transmit_segments to 1.
        tx_sock.unregister_bulk_dcid(bulk_dcid);
        assert!(!tx_sock.has_bulk_dcids());
        assert_eq!(tx_sock.max_transmit_segments(), 1);
        send_one(
            &tx_sock,
            &Transmit {
                destination: rx_addr,
                ecn: None,
                contents: &bulk_pkt,
                segment_size: None,
                src_ip: None,
            },
        )
        .await;
        let (n, _) = raw_rx.recv_from(&mut wire).await.unwrap();
        assert!(RedundancyHeader::decode(&wire[..n]).is_some());
    }

    #[test]
    fn atomic_dedup_window_16384_reordering_and_wrap_safety() {
        // Construct on a small-stack thread (512 KiB) to verify heap allocation never overflows stack.
        let handle = std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(|| {
                let w = AtomicDedupWindow::<DEFAULT_DEDUP_WINDOW_SIZE>::new();
                assert_eq!(DEFAULT_DEDUP_WINDOW_SIZE, 16_384);

                // Receive seq 0, jump ahead by 16,000 packets (well past old 512 limit!),
                // and verify delayed packets within the 16,384 window are still accepted.
                assert!(w.check_and_insert(0));
                assert!(w.check_and_insert(16_000));
                assert!(!w.check_and_insert(0)); // duplicate
                assert!(w.check_and_insert(1)); // delayed by 15,999 -> accepted!
                assert!(!w.check_and_insert(1)); // duplicate
                assert!(w.check_and_insert(8_192));
                assert!(!w.check_and_insert(8_192));

                // Advance to 16_385: seq 1 (age 16_384) is now outside window, seq 2 (age 16_383) is inside.
                assert!(w.check_and_insert(16_385));
                assert!(!w.check_and_insert(1));
                assert!(w.check_and_insert(2));

                // Wraparound across u32::MAX with 16,384 window.
                let wrap = AtomicDedupWindow::<DEFAULT_DEDUP_WINDOW_SIZE>::new();
                assert!(wrap.check_and_insert(u32::MAX - 10_000));
                assert!(wrap.check_and_insert(5_000)); // diff = 15_001 < 16_384
                assert!(wrap.check_and_insert(u32::MAX)); // delayed across wrap, age = 5_001
                assert!(!wrap.check_and_insert(u32::MAX));
                assert!(!wrap.check_and_insert(u32::MAX - 10_000)); // already seen
                assert!(wrap.check_and_insert(u32::MAX - 9_999)); // unseen within window
            })
            .unwrap();
        handle.join().unwrap();
    }
}
