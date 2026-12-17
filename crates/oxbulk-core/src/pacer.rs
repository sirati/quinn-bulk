//! Per-path BBRv2-style loss-tolerant pacer, congestion-vs-random-loss separator,
//! and blackout freeze/recovery state machine.

use std::collections::VecDeque;

use crate::wire::DEFAULT_CHUNK_PAYLOAD_BYTES;

/// Sliding window length for `min_owd_offset` and `min_rtt_us` tracking (10 seconds).
const MIN_WINDOW_US: u64 = 10_000_000;

/// Minimum pacing / bandwidth estimate floor (250 KB/s = 2 Mbps).
const MIN_BW_BPS: f64 = 250_000.0;

/// Default conservative initial bandwidth estimate (2 MB/s = 16 Mbps).
const DEFAULT_INIT_BW_BPS: f64 = 2_000_000.0;

/// Blackout probe interval (10 Hz = 100 ms).
pub const BLACKOUT_PROBE_INTERVAL_US: u64 = 100_000;

/// Underlay transport characteristics of a bulk transfer path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    /// Direct UDP / QUIC datagram path (may suffer non-congestive random or bursty packet loss).
    DirectUdp,
    /// Reliable TCP-mux underlay (e.g. 20-link `oxssh-udpmux` / `QMUX`).
    /// Underlay retransmits lost segments; proactive FEC is strictly disabled (`R5`).
    ReliableUnderlayMux,
}

/// Static configuration for one sender/receiver bulk path.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PathConfig {
    pub path_id: u16,
    pub kind: PathKind,
    pub base_rtt_us: u64,
    /// Optional initial bandwidth hint in bytes per second.
    pub initial_bw_bps: Option<f64>,
    /// True if any hop along this path traverses a TCP-mux leg (even if outer leg is UDP).
    pub has_tcp_mux_leg: bool,
}

impl PathConfig {
    pub fn direct_udp(path_id: u16, base_rtt_us: u64) -> Self {
        Self {
            path_id,
            kind: PathKind::DirectUdp,
            base_rtt_us: base_rtt_us.max(5_000),
            initial_bw_bps: None,
            has_tcp_mux_leg: false,
        }
    }

    pub fn reliable_underlay_mux(path_id: u16, base_rtt_us: u64) -> Self {
        Self {
            path_id,
            kind: PathKind::ReliableUnderlayMux,
            base_rtt_us: base_rtt_us.max(10_000),
            initial_bw_bps: None,
            has_tcp_mux_leg: true,
        }
    }
}

/// Telemetry extracted from an incoming [`crate::wire::BulkFeedback`] for [`PathPacer`].
#[derive(Debug, Clone, Copy, Default)]
pub struct PacerFeedbackInput {
    pub min_owd_send_us: u32,
    pub min_owd_rx_us: u32,
    /// Optional explicit RTT sample in microseconds (if known from sender echo).
    pub explicit_rtt_us: Option<u64>,
    pub delivered_bytes_total: u64,
    pub n_new_acked: usize,
    pub n_new_nacks: usize,
    pub n_new_late_cancels: usize,
    pub l_burst: f64,
    pub ecn_marked: bool,
    pub rx_jitter_p99_us: u64,
    pub delay_target_mode: bool,
}

/// Per-path BBRv2-style pacer separating non-congestive random loss from bottleneck congestion.
///
/// Bandwidth fields (`bw_est_bps`, `pacing_bps`) are expressed in **bytes per second**.
#[derive(Debug, Clone)]
pub struct PathPacer {
    path_id: u16,
    kind: PathKind,
    has_tcp_mux_leg: bool,
    base_rtt_us: u64,
    min_rtt_us: u64,
    srtt_us: f64,
    min_rtt_window: VecDeque<(u64, u64)>,
    /// 10-second sliding window of `(now_us, fwd_owd_offset_i32)` immune to clock skew.
    min_owd_window: VecDeque<(u64, i32)>,
    /// Last 3 `interval_min_owd` queue delay samples for 3-sample median filtering.
    q_delay_samples: VecDeque<u64>,
    last_q_delay_us: u64,
    /// Estimated bottleneck bandwidth in bytes per second.
    bw_est_bps: f64,
    /// Active pacing rate in bytes per second.
    pacing_bps: f64,
    in_startup: bool,
    startup_plateau_rounds: u32,
    prev_round_bw: f64,
    round_end_us: u64,
    probe_cycle_idx: u32,
    last_deliv_us: u64,
    last_deliv_bytes: u64,
    bw_samples: VecDeque<(u64, f64)>,
    congested_until_us: u64,
    /// Clean non-congestive random loss rate estimate `p_clean` in `0.0005..=0.40`.
    p_clean_est: f64,
    sampled_loss: Option<f64>,
    p_late_est: f64,
    last_feedback_us: u64,
    first_send_us: Option<u64>,
    app_limited_until_us: u64,
    in_blackout: bool,
    blackout_recovery_rounds: u32,
    next_send_us: u64,
    next_tx_seq: u32,
    /// Non-leaking sliding in-flight window `(send_us, wire_bytes)`.
    inflight_window: VecDeque<(u64, usize)>,
    inflight_bytes: usize,
    burst_mean_pkts: f64,
    rx_jitter_p99_us: u64,
    chunk_payload_bytes: usize,
}

impl PathPacer {
    pub fn new(config: PathConfig) -> Self {
        let init_bw = config
            .initial_bw_bps
            .unwrap_or(DEFAULT_INIT_BW_BPS)
            .max(MIN_BW_BPS);
        let init_rtt = config.base_rtt_us.max(5_000);
        let is_mux = config.kind == PathKind::ReliableUnderlayMux;
        Self {
            path_id: config.path_id,
            kind: config.kind,
            has_tcp_mux_leg: config.has_tcp_mux_leg || is_mux,
            base_rtt_us: init_rtt,
            min_rtt_us: init_rtt,
            srtt_us: init_rtt as f64,
            min_rtt_window: VecDeque::with_capacity(32),
            min_owd_window: VecDeque::with_capacity(64),
            q_delay_samples: VecDeque::with_capacity(4),
            last_q_delay_us: 0,
            bw_est_bps: init_bw,
            pacing_bps: init_bw * 1.75,
            in_startup: true,
            startup_plateau_rounds: 0,
            prev_round_bw: init_bw,
            round_end_us: init_rtt,
            probe_cycle_idx: 0,
            last_deliv_us: 0,
            last_deliv_bytes: 0,
            bw_samples: VecDeque::with_capacity(64),
            congested_until_us: 0,
            sampled_loss: None,
            p_clean_est: if is_mux { 0.001 } else { 0.01 },
            p_late_est: 0.0,
            last_feedback_us: 0,
            first_send_us: None,
            app_limited_until_us: 0,
            in_blackout: false,
            blackout_recovery_rounds: 0,
            next_send_us: 0,
            next_tx_seq: 1,
            inflight_window: VecDeque::with_capacity(256),
            inflight_bytes: 0,
            burst_mean_pkts: 1.0,
            rx_jitter_p99_us: 15_000,
            chunk_payload_bytes: DEFAULT_CHUNK_PAYLOAD_BYTES,
        }
    }

    pub fn set_chunk_payload_bytes(&mut self, bytes: usize) {
        self.chunk_payload_bytes = bytes.max(64);
    }

    pub fn path_id(&self) -> u16 {
        self.path_id
    }

    pub fn kind(&self) -> PathKind {
        self.kind
    }

    pub fn is_reliable_underlay(&self) -> bool {
        self.kind == PathKind::ReliableUnderlayMux
    }

    pub fn has_tcp_mux_leg(&self) -> bool {
        self.has_tcp_mux_leg
    }

    pub fn base_rtt_us(&self) -> u64 {
        self.base_rtt_us
    }

    pub fn min_rtt_us(&self) -> u64 {
        self.min_rtt_us
    }

    pub fn srtt_us(&self) -> u64 {
        self.srtt_us as u64
    }

    /// Estimated bottleneck bandwidth in bytes per second.
    pub fn bw_est_bps(&self) -> f64 {
        self.bw_est_bps
    }

    /// Active pacing rate in bytes per second.
    pub fn pacing_bps(&self) -> f64 {
        self.pacing_bps
    }

    pub fn in_startup(&self) -> bool {
        self.in_startup
    }

    pub fn in_blackout(&self) -> bool {
        self.in_blackout
    }

    pub(crate) fn seed_loss(&mut self, loss: f64) {
        if self.first_send_us.is_none() && !self.is_reliable_underlay() && loss.is_finite() {
            self.p_clean_est = loss.clamp(0.0005, 0.10);
        }
    }

    /// Prefer pre-FEC loss over NACK counts. Use the complete rolling
    /// observation instead of repeatedly adding overlapping samples.
    pub(crate) fn update_path_loss(&mut self, now_us: u64, lost: u16, span: u16) {
        if span >= 96
            && !self.is_reliable_underlay()
            && !self.is_congested(now_us)
            && !self.in_blackout
            && self.blackout_recovery_rounds == 0
        {
            let loss = f64::from(lost) / f64::from(span);
            self.p_clean_est = loss.clamp(0.0005, 0.40);
            self.sampled_loss = Some(self.p_clean_est);
        }
    }

    /// Receiver-measured raw packet loss. None for legacy or brief transfers.
    pub fn sampled_loss(&self) -> Option<f64> {
        self.sampled_loss
    }

    pub fn p_clean(&self) -> f64 {
        self.p_clean_est
    }

    pub fn p_late(&self) -> f64 {
        self.p_late_est
    }

    pub fn burst_mean_pkts(&self) -> f64 {
        self.burst_mean_pkts
    }

    pub fn rx_jitter_p99_us(&self) -> u64 {
        self.rx_jitter_p99_us
    }

    pub fn q_delay_us(&self) -> u64 {
        self.last_q_delay_us
    }

    pub fn inflight_bytes(&self) -> usize {
        self.inflight_bytes
    }

    pub fn next_send_us(&self) -> u64 {
        self.next_send_us
    }

    pub fn set_next_send_us(&mut self, ts: u64) {
        self.next_send_us = ts;
    }

    pub fn last_feedback_us(&self) -> u64 {
        self.last_feedback_us
    }

    pub fn alloc_tx_seq(&mut self) -> u32 {
        let seq = self.next_tx_seq;
        self.next_tx_seq = self.next_tx_seq.wrapping_add(1).max(1);
        seq
    }

    pub fn is_congested(&self, now_us: u64) -> bool {
        now_us < self.congested_until_us
    }

    pub fn bdp_bytes(&self) -> f64 {
        self.bw_est_bps * (self.min_rtt_us as f64 / 1_000_000.0)
    }

    pub fn bdp_pkts(&self) -> u32 {
        (self.bdp_bytes() / (self.chunk_payload_bytes as f64)).max(4.0) as u32
    }

    /// Queue delay threshold separating genuine congestion from normal jitter / per-slot HOL.
    pub fn q_thresh_us(&self, delay_target_mode: bool) -> u64 {
        if delay_target_mode {
            25_000
        } else if self.has_tcp_mux_leg {
            // R5: exceeds one TCP-mux leg fast-retransmit (~250 ms) so per-slot HOL never collapses CC.
            (self.min_rtt_us * 9 / 10).max(320_000)
        } else {
            (self.min_rtt_us / 5).max(25_000)
        }
    }

    /// Mark the path application-limited (e.g. RAM credit pause or tail wait).
    /// App-limited samples can raise `bw_est_bps` but never lower it or force Startup exit.
    pub fn mark_app_limited(&mut self, now_us: u64) {
        let hold = self.min_rtt_us.max(100_000);
        self.app_limited_until_us = self.app_limited_until_us.max(now_us.saturating_add(hold));
    }

    pub fn is_app_limited(&self, now_us: u64) -> bool {
        now_us < self.app_limited_until_us
            || self.inflight_bytes < (self.bdp_bytes() * 0.55) as usize
    }

    /// Record a packet transmitted on this path and compute next pacing timestamp.
    pub fn record_sent(&mut self, now_us: u64, wire_bytes: usize, extra_spacing_us: u64) -> u64 {
        if self.first_send_us.is_none() {
            self.next_send_us = now_us;
            self.first_send_us = Some(now_us);
            if self.last_feedback_us == 0 {
                self.last_feedback_us = now_us;
            }
            if self.round_end_us < now_us {
                self.round_end_us = now_us.saturating_add(self.min_rtt_us.max(50_000));
            }
        }
        self.inflight_window.push_back((now_us, wire_bytes));
        self.inflight_bytes = self.inflight_bytes.saturating_add(wire_bytes);
        self.prune_inflight(now_us);

        let gap_us = ((wire_bytes as f64) * 1_000_000.0 / self.pacing_bps.max(MIN_BW_BPS))
            .ceil()
            .max(5.0) as u64;
        // Preserve the pacing clock across timer granularity. Charging every
        // send from the actual wakeup time caps a Tokio driver at ~1 packet/ms.
        // Bound catch-up to 2 ms or 16 packets and never shorten tail spacing.
        let catch_up = if extra_spacing_us == 0 {
            gap_us.saturating_mul(16).min(2_000)
        } else {
            0
        };
        self.next_send_us = self
            .next_send_us
            .max(now_us.saturating_sub(catch_up))
            .saturating_add(gap_us)
            .saturating_add(extra_spacing_us);
        self.next_send_us
    }

    /// Prune expired packets from the non-leaking sliding in-flight window.
    pub fn prune_inflight(&mut self, now_us: u64) {
        let horizon = (self.srtt_us as u64)
            .max(self.min_rtt_us)
            .saturating_add(40_000);
        while let Some(&(ts, sz)) = self.inflight_window.front() {
            if now_us.saturating_sub(ts) > horizon {
                self.inflight_window.pop_front();
                self.inflight_bytes = self.inflight_bytes.saturating_sub(sz);
            } else {
                break;
            }
        }
    }

    /// Check if feedback silence exceeds `max(2.2 * srtt, 800 ms)` (Regime `R4: Blackout`).
    ///
    /// When triggered, freezes `bw_est_bps` and `min_rtt_us` without decaying them and
    /// switches the path to 10 Hz probing (`BLACKOUT_PROBE_INTERVAL_US`).
    pub fn check_blackout(&mut self, now_us: u64, has_unacked_data: bool) -> bool {
        if !has_unacked_data || self.first_send_us.is_none() {
            return false;
        }
        let silence_us = now_us.saturating_sub(self.last_feedback_us);
        let threshold_us = ((self.srtt_us * 2.2) as u64).max(800_000);
        if silence_us > threshold_us {
            self.in_blackout = true;
            true
        } else {
            self.in_blackout
        }
    }

    /// Advance next send time after emitting a blackout probe (10 Hz).
    pub fn record_blackout_probe(&mut self, now_us: u64) -> u64 {
        self.next_send_us = now_us.saturating_add(BLACKOUT_PROBE_INTERVAL_US);
        self.next_send_us
    }

    /// Force an upper cap on pacing/bw estimate (used by Trusted ProxyJump sender `A`
    /// to match downstream relay `bc_rate_bps`).
    pub fn cap_rate_bps(&mut self, cap_bps: f64) {
        let cap = cap_bps.max(MIN_BW_BPS);
        if self.pacing_bps > cap {
            self.pacing_bps = cap;
        }
    }

    /// Ingest feedback telemetry and update RTT, 3-sample median `q_delay`, `bw_est_bps`,
    /// congestion state (`R3`), blackout recovery (`R4`), and clean loss rate `p_clean`.
    pub fn on_feedback(&mut self, now_us: u64, input: &PacerFeedbackInput) {
        self.last_feedback_us = now_us;
        self.prune_inflight(now_us);

        // R4 blackout recovery: resume at 0.70 * bw_est_bps, ramping to 0.98 * bw_est_bps over 2 RTTs.
        if self.in_blackout {
            self.in_blackout = false;
            self.blackout_recovery_rounds = 2;
            self.round_end_us = now_us.saturating_add(self.min_rtt_us.max(50_000));
            self.pacing_bps = (self.bw_est_bps * 0.70).max(MIN_BW_BPS);
            self.last_deliv_us = now_us;
            self.last_deliv_bytes = input.delivered_bytes_total;
        }

        // 1. Update windowed min_owd_offset and 3-sample median q_delay from interval_min_owd.
        //    Works with arbitrary clock skew between sender and receiver because
        //    `(clock_rx - clock_tx)` cancels out in `fwd_offset.wrapping_sub(min_fwd_offset)`.
        if input.min_owd_send_us != 0 || input.min_owd_rx_us != 0 {
            let fwd_offset = input.min_owd_rx_us.wrapping_sub(input.min_owd_send_us) as i32;
            self.min_owd_window.push_back((now_us, fwd_offset));
            while let Some(&(ts, _)) = self.min_owd_window.front() {
                if now_us.saturating_sub(ts) > MIN_WINDOW_US {
                    self.min_owd_window.pop_front();
                } else {
                    break;
                }
            }
            // Find windowed minimum using wrapping signed comparison.
            let mut min_off = fwd_offset;
            for &(_, off) in &self.min_owd_window {
                if off.wrapping_sub(min_off) < 0 {
                    min_off = off;
                }
            }
            let interval_q_delay = fwd_offset.wrapping_sub(min_off).max(0) as u64;
            if interval_q_delay < 3_000_000 {
                if self.q_delay_samples.len() >= 3 {
                    self.q_delay_samples.pop_front();
                }
                self.q_delay_samples.push_back(interval_q_delay);
                self.last_q_delay_us = median_small(&self.q_delay_samples);
            }
        }

        // Update windowed min_rtt_us & srtt_us (avoiding RTT inflation during blackout).
        let rtt_sample = input.explicit_rtt_us.or_else(|| {
            if input.min_owd_send_us != 0 {
                let delta = (now_us as u32).wrapping_sub(input.min_owd_send_us) as u64;
                if delta > 0 && delta < self.base_rtt_us.saturating_mul(4).max(1_500_000) {
                    Some(delta)
                } else {
                    None
                }
            } else {
                None
            }
        });
        if let Some(rtt_us) = rtt_sample {
            let rtt_us = rtt_us.max(1_000);
            self.min_rtt_window.push_back((now_us, rtt_us));
            while let Some(&(ts, _)) = self.min_rtt_window.front() {
                if now_us.saturating_sub(ts) > MIN_WINDOW_US {
                    self.min_rtt_window.pop_front();
                } else {
                    break;
                }
            }
            if let Some(w_min) = self.min_rtt_window.iter().map(|&(_, r)| r).min() {
                self.min_rtt_us = w_min;
            }
            self.srtt_us = 0.875 * self.srtt_us + 0.125 * (rtt_us as f64);
        }

        let q_delay_us = self.last_q_delay_us;
        self.burst_mean_pkts = input.l_burst.max(1.0);
        if input.rx_jitter_p99_us > 0 {
            self.rx_jitter_p99_us = input.rx_jitter_p99_us;
        }

        // 2. Delivery rate estimation from receiver-confirmed delivered bytes.
        let mut instant_deliv_bps = None;
        if input.delivered_bytes_total > self.last_deliv_bytes && now_us > self.last_deliv_us {
            let dt_us = now_us - self.last_deliv_us;
            if dt_us >= 20_000 {
                let dbytes = (input.delivered_bytes_total - self.last_deliv_bytes) as f64;
                let rate = dbytes * 1_000_000.0 / (dt_us as f64);
                instant_deliv_bps = Some(rate);
                self.last_deliv_us = now_us;
                self.last_deliv_bytes = input.delivered_bytes_total;
            }
        } else if self.last_deliv_us == 0 {
            self.last_deliv_us = now_us;
            self.last_deliv_bytes = input.delivered_bytes_total;
        }

        // 3. Congestion vs Random-Loss Separation.
        let q_thresh_us = self.q_thresh_us(input.delay_target_mode);
        let is_app_limited = self.is_app_limited(now_us);

        let rate_dropped_sharply = !is_app_limited
            && instant_deliv_bps.is_some_and(|r| {
                r < self.bw_est_bps * 0.55 && (input.ecn_marked || q_delay_us > 15_000)
            });
        let congested_now = input.ecn_marked || q_delay_us > q_thresh_us || rate_dropped_sharply;

        // Compensate delivery rate by `1 / max(0.50, 1 - p_clean)` on non-congested direct UDP paths.
        let wire_rate_sample = instant_deliv_bps.map(|r| {
            if !congested_now && !self.is_reliable_underlay() {
                r / (1.0 - self.p_clean_est).max(0.50)
            } else {
                r
            }
        });

        // Standard BBR app-limited rule: app-limited samples may RAISE `bw_est_bps`,
        // but NEVER lower `bw_est_bps` or force premature Startup exit!
        if let Some(wr) = wire_rate_sample
            && (!is_app_limited || wr >= self.bw_est_bps)
        {
            self.bw_samples.push_back((now_us, wr));
            let win_us = self.min_rtt_us.saturating_mul(8).max(1_200_000);
            while let Some(&(ts, _)) = self.bw_samples.front() {
                if now_us.saturating_sub(ts) > win_us {
                    self.bw_samples.pop_front();
                } else {
                    break;
                }
            }
        }

        if congested_now {
            // R3: Congestion freeze (r = 0, k = 1, drain at 0.84 * bw_est).
            self.congested_until_us = now_us.saturating_add(self.min_rtt_us.max(100_000));
            self.in_startup = false;
            self.blackout_recovery_rounds = 0;
            if let Some(r) = instant_deliv_bps {
                self.bw_est_bps = (0.35 * self.bw_est_bps + 0.65 * r).max(MIN_BW_BPS);
                self.bw_samples.clear();
                self.bw_samples.push_back((now_us, self.bw_est_bps));
            } else {
                self.bw_est_bps = (self.bw_est_bps * 0.85).max(MIN_BW_BPS);
            }
            self.pacing_bps = (self.bw_est_bps * 0.84).max(MIN_BW_BPS);
        } else {
            if let Some(max_bw) = self
                .bw_samples
                .iter()
                .map(|&(_, r)| r)
                .fold(None, |acc: Option<f64>, x| {
                    Some(acc.map_or(x, |m| m.max(x)))
                })
            {
                let capped = if self.in_startup {
                    max_bw.min(self.bw_est_bps * 2.2)
                } else {
                    max_bw.min(self.bw_est_bps * 1.30)
                };
                if capped > self.bw_est_bps || (!self.in_startup && !is_app_limited) {
                    self.bw_est_bps = capped.max(MIN_BW_BPS);
                }
            }

            if self.blackout_recovery_rounds > 0 {
                // Ramp smoothly 0.70 -> 0.84 -> 0.98 * bw_est over 2 RTTs.
                if now_us >= self.round_end_us {
                    self.round_end_us = now_us.saturating_add(self.min_rtt_us.max(50_000));
                    self.blackout_recovery_rounds -= 1;
                    let gain = if self.blackout_recovery_rounds == 1 {
                        0.84
                    } else {
                        0.98
                    };
                    self.pacing_bps = (self.bw_est_bps * gain).max(MIN_BW_BPS);
                }
            } else if self.in_startup {
                self.pacing_bps = (self.bw_est_bps * 1.75).max(MIN_BW_BPS);
                if now_us >= self.round_end_us {
                    self.round_end_us = now_us.saturating_add(self.min_rtt_us.max(50_000));
                    if !is_app_limited && self.bw_samples.len() >= 2 {
                        if self.bw_est_bps < self.prev_round_bw * 1.15 {
                            self.startup_plateau_rounds += 1;
                            if self.startup_plateau_rounds >= 2 {
                                self.in_startup = false;
                                self.pacing_bps = (self.bw_est_bps * 0.98).max(MIN_BW_BPS);
                            }
                        } else {
                            self.startup_plateau_rounds = 0;
                        }
                        self.prev_round_bw = self.bw_est_bps;
                    }
                }
            } else if now_us >= self.round_end_us {
                self.round_end_us = now_us.saturating_add(self.min_rtt_us.max(50_000));
                self.probe_cycle_idx = (self.probe_cycle_idx + 1) % 6;
                let gain = if input.delay_target_mode {
                    match self.probe_cycle_idx {
                        0 => 1.02,
                        1 => 0.92,
                        _ => 0.96,
                    }
                } else {
                    match self.probe_cycle_idx {
                        0 => 1.07,
                        1 => 0.93,
                        _ => 0.99,
                    }
                };
                self.pacing_bps = (self.bw_est_bps * gain).max(MIN_BW_BPS);
            }
        }

        // 4. Asymmetric EWMA `p_clean` strictly excluding congestion intervals & RamFull drops,
        //    subtracting late cancellations (`n_late`).
        let total_obs = input.n_new_acked + input.n_new_nacks;
        if total_obs >= 8 && now_us >= self.congested_until_us {
            let eff_lost = input.n_new_nacks.saturating_sub(input.n_new_late_cancels);
            let sample_p = (eff_lost as f64) / (total_obs as f64);
            let alpha = if sample_p > self.p_clean_est {
                0.20
            } else {
                0.12
            };
            self.p_clean_est =
                ((1.0 - alpha) * self.p_clean_est + alpha * sample_p).clamp(0.0005, 0.40);
        }
        if input.n_new_nacks + input.n_new_late_cancels > 0 {
            let late_ratio = (input.n_new_late_cancels as f64)
                / ((input.n_new_nacks + input.n_new_late_cancels) as f64);
            self.p_late_est = 0.80 * self.p_late_est + 0.20 * late_ratio;
        }
        if self.is_reliable_underlay() {
            self.p_clean_est = self.p_clean_est.min(0.002);
        }
    }
}

fn median_small(q: &VecDeque<u64>) -> u64 {
    match q.len() {
        0 => 0,
        1 => q[0],
        2 => (q[0] + q[1]) / 2,
        _ => {
            let mut arr = [q[0], q[1], q[2]];
            arr.sort_unstable();
            arr[1]
        }
    }
}
