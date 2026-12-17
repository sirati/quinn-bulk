//! Standalone `quinn::TransportConfig` builder (`BulkTransportConfig`) and driver
//! configuration (`BulkConfig`, `DelayTargetMode`).

use std::sync::Arc;
use std::time::Duration;

use oxbulk_core::{MemoryBudget, ObjectCompression, PathKind};
use quinn::{AckFrequencyConfig, IdleTimeout, MtuDiscoveryConfig, TransportConfig, VarInt};

use crate::cc::{CcTelemetryBridge, LossTolerantBbrFactory};

/// Default QUIC DATAGRAM send and receive buffer size for bulk sidecars (8 MiB).
pub const BULK_DATAGRAM_BUFFER_BYTES: usize = 8 * 1024 * 1024;

/// Default initial QUIC MTU (RFC 9000 safe minimum).
pub const BULK_INITIAL_MTU: u16 = 1200;

/// Default PMTU discovery upper bound (leaves room for VPN/WireGuard/QMUX framing).
pub const BULK_MTU_UPPER_BOUND: u16 = 1392;

/// Queue-delay target policy for [`BulkTransportConfig`] and [`crate::BulkSidecarDriver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DelayTargetMode {
    /// Standard bulk mode (`q_thresh = max(0.20 * min_rtt, 25 ms)` on direct UDP).
    #[default]
    Throughput,
    /// Interactive shell coexistence mode (`q_thresh = 25 ms`, conservative probe gain `1.02`).
    InteractiveCoexistence,
}

/// Builder producing a bulk-tuned [`quinn::TransportConfig`] backed by [`LossTolerantBbrFactory`].
#[derive(Debug, Clone)]
pub struct BulkTransportConfig {
    rtt_hint: Duration,
    ram_budget: MemoryBudget,
    path_kind: PathKind,
    delay_target_mode: DelayTargetMode,
    datagram_send_buffer_bytes: usize,
    datagram_receive_buffer_bytes: Option<usize>,
    initial_mtu: u16,
    mtu_upper_bound: u16,
    idle_timeout: Option<Duration>,
    keep_alive_interval: Option<Duration>,
}

impl BulkTransportConfig {
    /// Create a bulk sidecar transport config tuned for `rtt_hint` and `ram_budget`.
    pub fn new(rtt_hint: Duration, ram_budget: MemoryBudget) -> Self {
        Self {
            rtt_hint: rtt_hint.max(Duration::from_millis(5)),
            ram_budget,
            path_kind: PathKind::DirectUdp,
            delay_target_mode: DelayTargetMode::Throughput,
            datagram_send_buffer_bytes: BULK_DATAGRAM_BUFFER_BYTES,
            datagram_receive_buffer_bytes: Some(BULK_DATAGRAM_BUFFER_BYTES),
            initial_mtu: BULK_INITIAL_MTU,
            mtu_upper_bound: BULK_MTU_UPPER_BOUND,
            idle_timeout: Some(Duration::from_secs(120)),
            keep_alive_interval: Some(Duration::from_secs(15)),
        }
    }

    pub fn with_path_kind(mut self, kind: PathKind) -> Self {
        self.path_kind = kind;
        self
    }

    pub fn with_delay_target(mut self, mode: DelayTargetMode) -> Self {
        self.delay_target_mode = mode;
        self
    }

    pub fn with_mtu_upper_bound(mut self, upper_bound: u16) -> Self {
        self.mtu_upper_bound = upper_bound.max(self.initial_mtu);
        self
    }

    pub fn with_datagram_buffers(mut self, send_bytes: usize, recv_bytes: Option<usize>) -> Self {
        self.datagram_send_buffer_bytes = send_bytes;
        self.datagram_receive_buffer_bytes = recv_bytes;
        self
    }

    /// Disable QUIC DATAGRAM support on this transport config (forces parallel uni-stream fallback).
    pub fn with_datagrams_disabled(mut self) -> Self {
        self.datagram_receive_buffer_bytes = None;
        self
    }

    pub fn with_idle_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.idle_timeout = timeout;
        self
    }

    pub fn with_keep_alive_interval(mut self, interval: Option<Duration>) -> Self {
        self.keep_alive_interval = interval;
        self
    }

    /// Build the [`quinn::TransportConfig`] and its lock-free [`CcTelemetryBridge`].
    pub fn build(&self) -> (TransportConfig, Arc<CcTelemetryBridge>) {
        let mut cfg = TransportConfig::default();
        let is_mux = self.path_kind == PathKind::ReliableUnderlayMux;
        let delay_target = self.delay_target_mode == DelayTargetMode::InteractiveCoexistence;

        // Attach loss-tolerant BBRv2 congestion controller with lock-free atomic telemetry bridge.
        let init_win = (self.ram_budget.max_tx_bytes as u64 / 4).clamp(128 * 1024, 4 * 1024 * 1024);
        let factory = LossTolerantBbrFactory::new(self.rtt_hint, init_win, is_mux, delay_target);
        let bridge = factory.telemetry();
        cfg.congestion_controller_factory(Arc::new(factory));

        // ACK coalescing: threshold 16 packets, max ACK delay 25 ms, underlay-aware reordering.
        let mut ack_freq = AckFrequencyConfig::default();
        ack_freq
            .ack_eliciting_threshold(VarInt::from_u32(16))
            .max_ack_delay(Some(Duration::from_millis(25)))
            .reordering_threshold(VarInt::from_u32(if is_mux { 32 } else { 4 }));
        cfg.ack_frequency_config(Some(ack_freq));

        // On a high-BDP link a few ms of reordering can span dozens of
        // packets. Premature loss declarations hide those deliveries from
        // Quinn's ACK-based rate estimator. Time-based loss detection still
        // bounds recovery of dropped control frames on a sparse queue.
        cfg.packet_threshold(if is_mux {
            32
        } else if self.rtt_hint >= Duration::from_millis(100) {
            64
        } else {
            6
        });
        cfg.time_threshold(if is_mux { 2.0 } else { 1.25 });
        cfg.initial_rtt(self.rtt_hint);
        cfg.persistent_congestion_threshold(3);

        // Idle timeout & keepalive.
        if let Some(t) = self.idle_timeout {
            let idle = IdleTimeout::try_from(t).unwrap_or_else(|_| IdleTimeout::from(VarInt::MAX));
            cfg.max_idle_timeout(Some(idle));
        } else {
            cfg.max_idle_timeout(None);
        }
        cfg.keep_alive_interval(self.keep_alive_interval);

        // Generous DATAGRAM buffers (8 MiB default) so send_datagram_wait runs smoothly.
        cfg.datagram_send_buffer_size(self.datagram_send_buffer_bytes);
        cfg.datagram_receive_buffer_size(self.datagram_receive_buffer_bytes);

        // Generous stream/connection windows for control bi-stream and K=4 uni-stream fallback.
        let conn_win =
            (self.ram_budget.max_rx_bytes as u32).clamp(4 * 1024 * 1024, 32 * 1024 * 1024);
        let stream_win = (conn_win / 2).max(2 * 1024 * 1024);
        cfg.max_concurrent_bidi_streams(VarInt::from_u32(32));
        cfg.max_concurrent_uni_streams(VarInt::from_u32(64));
        cfg.stream_receive_window(VarInt::from_u32(stream_win));
        cfg.receive_window(VarInt::from_u32(conn_win));
        cfg.send_window(u64::from(conn_win));

        // Safe 1200 B initial MTU with PMTU discovery up to 1392 B.
        cfg.initial_mtu(self.initial_mtu);
        cfg.min_mtu(self.initial_mtu);
        let mut mtud = MtuDiscoveryConfig::default();
        mtud.upper_bound(self.mtu_upper_bound)
            .interval(Duration::from_secs(300))
            .black_hole_cooldown(Duration::from_secs(5));
        cfg.mtu_discovery_config(Some(mtud));

        (cfg, bridge)
    }
}

/// High-level transfer policy for [`crate::BulkSidecarDriver`].
#[derive(Debug, Clone)]
pub struct BulkConfig {
    pub budget: MemoryBudget,
    /// Target plaintext payload size per chunk (automatically clamped to `conn.max_datagram_size()`).
    pub chunk_size: usize,
    pub compression: ObjectCompression,
    pub delay_target_mode: DelayTargetMode,
    /// Number of parallel unidirectional QUIC streams used when DATAGRAMs are disabled (default `4`).
    pub fallback_uni_streams: usize,
    pub rtt_hint: Duration,
    pub path_kind: PathKind,
    /// Hard decompression-bomb output ceiling per independent frame (default 1 MiB).
    pub max_decompressed_frame_bytes: usize,
}

impl Default for BulkConfig {
    fn default() -> Self {
        #[cfg(feature = "zstd")]
        let compression = ObjectCompression::ZstdFrames {
            frame_raw_bytes: 256 * 1024,
        };
        #[cfg(not(feature = "zstd"))]
        let compression = ObjectCompression::Raw;

        Self {
            budget: MemoryBudget::default(),
            chunk_size: 1088,
            compression,
            delay_target_mode: DelayTargetMode::Throughput,
            fallback_uni_streams: 4,
            rtt_hint: Duration::from_millis(100),
            path_kind: PathKind::DirectUdp,
            max_decompressed_frame_bytes: 1024 * 1024,
        }
    }
}
