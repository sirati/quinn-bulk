//! Loss-tolerant BBRv2-style QUIC congestion controller (`LossTolerantBbrController`)
//! and lock-free atomic telemetry bridge (`CcTelemetryBridge`) for `quinn`.
//!
//! Zero locks (`AtomicU64` / `AtomicU8` only) and `#![forbid(unsafe_code)]`.

use std::any::Any;
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use quinn::congestion::{Controller, ControllerFactory, ControllerMetrics};
use quinn_proto::RttEstimator;

const FLAG_CONGESTED: u8 = 1 << 0;
const FLAG_BLACKOUT_FROZEN: u8 = 1 << 1;
const FLAG_DELAY_TARGET: u8 = 1 << 2;
const FLAG_RELIABLE_UNDERLAY: u8 = 1 << 3;

const MIN_BW_BPS: f64 = 250_000.0; // 250 KB/s (2 Mbps) floor
const DEFAULT_INIT_BW_BPS: f64 = 4_000_000.0; // 4 MB/s (32 Mbps)
const MAX_WINDOW_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB safety ceiling

/// Point-in-time snapshot read lock-free from [`CcTelemetryBridge`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CcTelemetrySnapshot {
    /// Active pacing rate in bytes per second.
    pub pacing_rate_bps: u64,
    /// Estimated bottleneck bandwidth in bytes per second.
    pub bw_est_bps: u64,
    /// Clean non-congestive random loss rate (`0.0..=1.0`).
    pub p_clean: f64,
    /// Minimum observed RTT in microseconds.
    pub min_rtt_us: u64,
    /// Smoothed RTT in microseconds.
    pub srtt_us: u64,
    /// True while bottleneck congestion (ECN-CE or queuing above threshold) is active.
    pub congested: bool,
    /// True while persistent congestion / blackout freeze is active.
    pub blackout_frozen: bool,
    /// True while interactive shell coexistence 25 ms delay-target mode is engaged.
    pub delay_target_mode: bool,
    /// True when running over a reliable TCP-mux underlay (`R5`).
    pub is_reliable_underlay: bool,
}

/// Lock-free atomic telemetry bridge shared between [`LossTolerantBbrController`] (inside `quinn`)
/// and the single-owner [`crate::BulkSidecarDriver`] actor.
#[derive(Debug)]
pub struct CcTelemetryBridge {
    pacing_rate_bps: AtomicU64,
    bw_est_bps: AtomicU64,
    p_clean_ppm: AtomicU64,
    min_rtt_us: AtomicU64,
    srtt_us: AtomicU64,
    flags: AtomicU8,
}

impl CcTelemetryBridge {
    pub fn new(rtt_hint: Duration, is_reliable_underlay: bool, delay_target_mode: bool) -> Self {
        let rtt_us = (rtt_hint.as_micros() as u64).max(5_000);
        let mut flags = 0u8;
        if delay_target_mode {
            flags |= FLAG_DELAY_TARGET;
        }
        if is_reliable_underlay {
            flags |= FLAG_RELIABLE_UNDERLAY;
        }
        Self {
            pacing_rate_bps: AtomicU64::new((DEFAULT_INIT_BW_BPS * 1.75) as u64),
            bw_est_bps: AtomicU64::new(DEFAULT_INIT_BW_BPS as u64),
            p_clean_ppm: AtomicU64::new(if is_reliable_underlay { 1_000 } else { 10_000 }),
            min_rtt_us: AtomicU64::new(rtt_us),
            srtt_us: AtomicU64::new(rtt_us),
            flags: AtomicU8::new(flags),
        }
    }

    #[inline]
    pub fn pacing_rate_bps(&self) -> u64 {
        self.pacing_rate_bps.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn bw_est_bps(&self) -> u64 {
        self.bw_est_bps.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn p_clean(&self) -> f64 {
        (self.p_clean_ppm.load(Ordering::Relaxed) as f64) / 1_000_000.0
    }

    /// Update `p_clean` from the `oxbulk-core` receiver-verified clean loss estimator.
    #[inline]
    pub fn set_p_clean(&self, p_clean: f64) {
        let ppm = (p_clean.clamp(0.0, 0.45) * 1_000_000.0).round() as u64;
        self.p_clean_ppm.store(ppm, Ordering::Relaxed);
    }

    /// Toggle 25 ms interactive coexistence delay-target mode lock-free at runtime.
    #[inline]
    pub fn set_delay_target_mode(&self, enabled: bool) {
        if enabled {
            self.flags.fetch_or(FLAG_DELAY_TARGET, Ordering::Relaxed);
        } else {
            self.flags.fetch_and(!FLAG_DELAY_TARGET, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn is_delay_target_mode(&self) -> bool {
        (self.flags.load(Ordering::Relaxed) & FLAG_DELAY_TARGET) != 0
    }

    #[inline]
    pub fn is_congested(&self) -> bool {
        (self.flags.load(Ordering::Relaxed) & FLAG_CONGESTED) != 0
    }

    #[inline]
    pub fn is_blackout_frozen(&self) -> bool {
        (self.flags.load(Ordering::Relaxed) & FLAG_BLACKOUT_FROZEN) != 0
    }

    #[inline]
    pub fn snapshot(&self) -> CcTelemetrySnapshot {
        let f = self.flags.load(Ordering::Acquire);
        CcTelemetrySnapshot {
            pacing_rate_bps: self.pacing_rate_bps.load(Ordering::Relaxed),
            bw_est_bps: self.bw_est_bps.load(Ordering::Relaxed),
            p_clean: (self.p_clean_ppm.load(Ordering::Relaxed) as f64) / 1_000_000.0,
            min_rtt_us: self.min_rtt_us.load(Ordering::Relaxed),
            srtt_us: self.srtt_us.load(Ordering::Relaxed),
            congested: (f & FLAG_CONGESTED) != 0,
            blackout_frozen: (f & FLAG_BLACKOUT_FROZEN) != 0,
            delay_target_mode: (f & FLAG_DELAY_TARGET) != 0,
            is_reliable_underlay: (f & FLAG_RELIABLE_UNDERLAY) != 0,
        }
    }

    #[inline]
    fn publish_state(
        &self,
        pacing_bps: f64,
        bw_bps: f64,
        min_rtt_us: u64,
        srtt_us: u64,
        congested: bool,
        blackout_frozen: bool,
    ) {
        self.pacing_rate_bps
            .store(pacing_bps.max(MIN_BW_BPS) as u64, Ordering::Relaxed);
        self.bw_est_bps
            .store(bw_bps.max(MIN_BW_BPS) as u64, Ordering::Relaxed);
        self.min_rtt_us
            .store(min_rtt_us.max(1_000), Ordering::Relaxed);
        self.srtt_us.store(srtt_us.max(1_000), Ordering::Relaxed);
        let mut mask = self.flags.load(Ordering::Relaxed);
        mask &= !(FLAG_CONGESTED | FLAG_BLACKOUT_FROZEN);
        if congested {
            mask |= FLAG_CONGESTED;
        }
        if blackout_frozen {
            mask |= FLAG_BLACKOUT_FROZEN;
        }
        self.flags.store(mask, Ordering::Release);
    }
}

/// Factory attaching [`LossTolerantBbrController`] to a `quinn::TransportConfig`.
#[derive(Debug, Clone)]
pub struct LossTolerantBbrFactory {
    telemetry: Arc<CcTelemetryBridge>,
    initial_window_bytes: u64,
    is_reliable_underlay: bool,
}

impl LossTolerantBbrFactory {
    pub fn new(
        rtt_hint: Duration,
        initial_window_bytes: u64,
        is_reliable_underlay: bool,
        delay_target_mode: bool,
    ) -> Self {
        let telemetry = Arc::new(CcTelemetryBridge::new(
            rtt_hint,
            is_reliable_underlay,
            delay_target_mode,
        ));
        Self {
            telemetry,
            initial_window_bytes: initial_window_bytes.clamp(32 * 1024, 8 * 1024 * 1024),
            is_reliable_underlay,
        }
    }

    pub fn with_bridge(
        telemetry: Arc<CcTelemetryBridge>,
        initial_window_bytes: u64,
        is_reliable_underlay: bool,
    ) -> Self {
        Self {
            telemetry,
            initial_window_bytes: initial_window_bytes.clamp(32 * 1024, 8 * 1024 * 1024),
            is_reliable_underlay,
        }
    }

    pub fn telemetry(&self) -> Arc<CcTelemetryBridge> {
        Arc::clone(&self.telemetry)
    }
}

impl ControllerFactory for LossTolerantBbrFactory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(LossTolerantBbrController::new(
            now,
            current_mtu,
            Arc::clone(&self.telemetry),
            self.initial_window_bytes,
            self.is_reliable_underlay,
        ))
    }
}

/// Loss-tolerant BBRv2-style `quinn::congestion::Controller`.
///
/// Key differences from Cubic/NewReno:
/// - Does NOT collapse `cwnd` on non-congestive random UDP packet loss (only ECN-CE or
///   standing queueing delay above `q_thresh` triggers congestion backoff `0.84 * bw_est`).
/// - Compensates non-congested delivery-rate samples by `1 / max(0.50, 1.0 - p_clean)`.
/// - App-limited samples can raise `bw_est` but never lower it or force Startup exit.
/// - On persistent congestion (blackout), freezes `bw_est` and `min_rtt` and resumes
///   smoothly (`0.70 -> 0.98 * bw_est`) on the first returning ACK.
#[derive(Debug, Clone)]
pub struct LossTolerantBbrController {
    telemetry: Arc<CcTelemetryBridge>,
    is_reliable_underlay: bool,
    current_mtu: u64,
    initial_window: u64,
    min_window: u64,
    cwnd: u64,
    bw_est_bps: f64,
    pacing_bps: f64,
    in_startup: bool,
    startup_plateau_rounds: u32,
    prev_round_bw: f64,
    round_end_time: Instant,
    probe_cycle_idx: u32,
    min_rtt_us: u64,
    srtt_us: u64,
    last_rtt_sample_us: u64,
    min_rtt_window: VecDeque<(Instant, u64)>,
    bw_window: VecDeque<(Instant, f64)>,
    ack_batch_bytes: u64,
    ack_batch_earliest_sent: Option<Instant>,
    ack_batch_latest_sent: Option<Instant>,
    last_ack_time: Option<Instant>,
    congested_until: Option<Instant>,
    blackout_frozen: bool,
    blackout_recovery_rounds: u32,
}

impl LossTolerantBbrController {
    pub fn new(
        now: Instant,
        current_mtu: u16,
        telemetry: Arc<CcTelemetryBridge>,
        initial_window: u64,
        is_reliable_underlay: bool,
    ) -> Self {
        let mtu = u64::from(current_mtu).max(1200);
        let init_win = initial_window.max(mtu * 16);
        let min_win = (mtu * 8).max(16 * 1024);
        let snap = telemetry.snapshot();
        let init_rtt = snap.min_rtt_us.max(10_000);
        let init_bw = (snap.bw_est_bps as f64).max(DEFAULT_INIT_BW_BPS);

        Self {
            telemetry,
            is_reliable_underlay,
            current_mtu: mtu,
            initial_window: init_win,
            min_window: min_win,
            cwnd: init_win,
            bw_est_bps: init_bw,
            pacing_bps: init_bw * 1.75,
            in_startup: true,
            startup_plateau_rounds: 0,
            prev_round_bw: init_bw,
            round_end_time: now + Duration::from_micros(init_rtt),
            probe_cycle_idx: 0,
            min_rtt_us: init_rtt,
            srtt_us: init_rtt,
            last_rtt_sample_us: init_rtt,
            min_rtt_window: VecDeque::with_capacity(32),
            bw_window: VecDeque::with_capacity(64),
            ack_batch_bytes: 0,
            ack_batch_earliest_sent: None,
            ack_batch_latest_sent: None,
            last_ack_time: None,
            congested_until: None,
            blackout_frozen: false,
            blackout_recovery_rounds: 0,
        }
    }

    fn q_thresh_us(&self) -> u64 {
        if self.telemetry.is_delay_target_mode() {
            25_000
        } else if self.is_reliable_underlay {
            (self.min_rtt_us * 9 / 10).max(320_000)
        } else {
            (self.min_rtt_us / 5).max(25_000)
        }
    }

    fn is_congested(&self, now: Instant) -> bool {
        self.congested_until.is_some_and(|until| now < until)
    }

    /// Quinn may acknowledge a dozen packets every millisecond. Preserve the
    /// entire byte count across those ACKs until the sampling interval closes.
    /// Averaging across several ACK frames limits bias from ACK compression.
    fn delivery_sample(&mut self, now: Instant) -> Option<f64> {
        let start = self.last_ack_time.get_or_insert(now);
        let dt = now.saturating_duration_since(*start).as_micros() as u64;
        if dt < (self.min_rtt_us / 16).clamp(2_000, 20_000) {
            return None;
        }
        let bytes = std::mem::take(&mut self.ack_batch_bytes);
        let earliest = self.ack_batch_earliest_sent.take()?;
        *start = now;
        let latest = self.ack_batch_latest_sent.take()?;
        // Bound amplification from compressed ACK trains, allowing 25%
        // of a sample interval for reordering at the edges of the batch.
        let send_span = latest.saturating_duration_since(earliest).as_micros() as u64;
        let interval = dt.max(send_span.saturating_sub(dt / 4));
        Some((bytes as f64) * 1_000_000.0 / interval as f64)
    }

    fn recompute_cwnd(&mut self) {
        let gain = if self.blackout_frozen {
            0.25
        } else if self.in_startup {
            2.25
        } else if self.telemetry.is_delay_target_mode() {
            1.5
        } else {
            2.0
        };
        let bdp = self.bw_est_bps * (self.min_rtt_us as f64 / 1_000_000.0);
        let target = (bdp * gain) as u64;
        self.cwnd = target.clamp(self.min_window, MAX_WINDOW_BYTES);
        if self.in_startup {
            self.cwnd = self.cwnd.max(self.initial_window);
        }
    }
}

impl Controller for LossTolerantBbrController {
    fn on_sent(&mut self, _now: Instant, _bytes: u64, _last_packet_number: u64) {}

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.ack_batch_bytes = self.ack_batch_bytes.saturating_add(bytes);
        self.ack_batch_earliest_sent = Some(match self.ack_batch_earliest_sent {
            Some(prev) => prev.min(sent),
            None => sent,
        });

        self.ack_batch_latest_sent = Some(self.ack_batch_latest_sent.map_or(sent, |t| t.max(sent)));
        let srtt = (rtt.get().as_micros() as u64).max(1_000);
        let latest = now.saturating_duration_since(sent).as_micros() as u64;
        self.srtt_us = srtt;
        if latest > 0 {
            self.last_rtt_sample_us = latest;
            // Do not corrupt min_rtt during blackout recovery probe.
            if !self.blackout_frozen {
                // A monotone queue retains the same rolling minimum without
                // scanning ten seconds of ACKs for every acknowledged datagram.
                while self
                    .min_rtt_window
                    .back()
                    .is_some_and(|&(_, r)| r >= latest)
                {
                    self.min_rtt_window.pop_back();
                }
                self.min_rtt_window.push_back((now, latest));
                while self.min_rtt_window.front().is_some_and(|&(ts, _)| {
                    now.saturating_duration_since(ts) > Duration::from_secs(10)
                }) {
                    self.min_rtt_window.pop_front();
                }
                if let Some(&(_, m)) = self.min_rtt_window.front() {
                    self.min_rtt_us = m.max(1_000);
                }
            }
        }
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        _in_flight: u64,
        app_limited: bool,
        _largest_packet_num_acked: Option<u64>,
    ) {
        if self.ack_batch_bytes == 0 {
            return;
        }

        // Recover smoothly from blackout freeze on first returning ACK.
        if self.blackout_frozen {
            self.blackout_frozen = false;
            self.blackout_recovery_rounds = 2;
            self.pacing_bps = (self.bw_est_bps * 0.70).max(MIN_BW_BPS);
            self.round_end_time = now + Duration::from_micros(self.min_rtt_us.max(50_000));
            self.last_ack_time = Some(now);
            self.ack_batch_bytes = 0;
            self.ack_batch_earliest_sent = None;
            self.ack_batch_latest_sent = None;
            self.recompute_cwnd();
            self.telemetry.publish_state(
                self.pacing_bps,
                self.bw_est_bps,
                self.min_rtt_us,
                self.srtt_us,
                self.is_congested(now),
                false,
            );
            return;
        }

        let deliv_bps = self.delivery_sample(now);
        let q_delay = self.last_rtt_sample_us.saturating_sub(self.min_rtt_us);
        let congested_now = self.is_congested(now) || q_delay > self.q_thresh_us();

        if let Some(raw_rate) = deliv_bps {
            let p_clean = self.telemetry.p_clean();
            let comp_rate = if !congested_now && !self.is_reliable_underlay {
                raw_rate / (1.0 - p_clean).max(0.50)
            } else {
                raw_rate
            };

            // Standard BBR app_limited rule: app_limited samples may raise bw_est, never lower it.
            if !app_limited || comp_rate >= self.bw_est_bps {
                self.bw_window.push_back((now, comp_rate));
                let win = Duration::from_micros(self.min_rtt_us.saturating_mul(8).max(1_200_000));
                while let Some(&(ts, _)) = self.bw_window.front() {
                    if now.saturating_duration_since(ts) > win {
                        self.bw_window.pop_front();
                    } else {
                        break;
                    }
                }
            }
        }

        if q_delay > self.q_thresh_us() {
            self.congested_until = Some(now + Duration::from_micros(self.min_rtt_us.max(100_000)));
            self.in_startup = false;
            self.blackout_recovery_rounds = 0;
            self.pacing_bps = (self.bw_est_bps * 0.84).max(MIN_BW_BPS);
        } else if !self.is_congested(now) {
            if let Some(max_bw) = self
                .bw_window
                .iter()
                .map(|&(_, r)| r)
                .fold(None, |acc: Option<f64>, x| {
                    Some(acc.map_or(x, |m| m.max(x)))
                })
            {
                let cap = if self.in_startup {
                    max_bw.min(self.bw_est_bps * 2.2)
                } else {
                    max_bw.min(self.bw_est_bps * 1.30)
                };
                if cap > self.bw_est_bps || (!self.in_startup && !app_limited) {
                    self.bw_est_bps = cap.max(MIN_BW_BPS);
                }
            }

            if self.blackout_recovery_rounds > 0 {
                if now >= self.round_end_time {
                    self.round_end_time = now + Duration::from_micros(self.min_rtt_us.max(50_000));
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
                if now >= self.round_end_time {
                    self.round_end_time = now + Duration::from_micros(self.min_rtt_us.max(50_000));
                    if !app_limited && self.bw_window.len() >= 2 {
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
            } else if now >= self.round_end_time {
                self.round_end_time = now + Duration::from_micros(self.min_rtt_us.max(50_000));
                self.probe_cycle_idx = (self.probe_cycle_idx + 1) % 6;
                let gain = if self.telemetry.is_delay_target_mode() {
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

        self.recompute_cwnd();
        self.telemetry.publish_state(
            self.pacing_bps,
            self.bw_est_bps,
            self.min_rtt_us,
            self.srtt_us,
            self.is_congested(now),
            self.blackout_frozen,
        );
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        if is_persistent_congestion {
            // R4 Blackout freeze: preserve `bw_est_bps` and `min_rtt_us` instead of collapsing!
            self.blackout_frozen = true;
            self.cwnd = self.min_window;
            self.telemetry.publish_state(
                self.pacing_bps,
                self.bw_est_bps,
                self.min_rtt_us,
                self.srtt_us,
                false,
                true,
            );
            return;
        }

        // `lost_bytes == 0` signals an ECN-CE mark from the bottleneck router.
        let q_delay = self.last_rtt_sample_us.saturating_sub(self.min_rtt_us);
        let genuine_congestion = lost_bytes == 0 || q_delay > self.q_thresh_us();

        // One queue episode can trigger many per-packet loss callbacks. Do
        // not cut the same bandwidth estimate repeatedly within one RTT.
        if genuine_congestion && !self.is_congested(now) {
            self.congested_until = Some(now + Duration::from_micros(self.min_rtt_us.max(100_000)));
            self.in_startup = false;
            self.bw_est_bps = (self.bw_est_bps * 0.88).max(MIN_BW_BPS);
            self.pacing_bps = (self.bw_est_bps * 0.84).max(MIN_BW_BPS);
            self.recompute_cwnd();
            self.telemetry.publish_state(
                self.pacing_bps,
                self.bw_est_bps,
                self.min_rtt_us,
                self.srtt_us,
                true,
                self.blackout_frozen,
            );
        }
        // Non-congestive random UDP packet loss: do NOT collapse cwnd or bw_est_bps!
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.current_mtu = u64::from(new_mtu).max(1200);
        self.min_window = (self.current_mtu * 8).max(16 * 1024);
        self.cwnd = self.cwnd.max(self.min_window);
    }

    fn window(&self) -> u64 {
        self.cwnd
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut m = ControllerMetrics::default();
        m.congestion_window = self.cwnd;
        // Quinn qlog pacing_rate is in bits/second.
        m.pacing_rate = Some((self.pacing_bps * 8.0) as u64);
        m
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.initial_window
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn controller(now: Instant) -> LossTolerantBbrController {
        LossTolerantBbrController::new(
            now,
            1200,
            Arc::new(CcTelemetryBridge::new(
                Duration::from_millis(350),
                false,
                false,
            )),
            2 << 20,
            false,
        )
    }

    #[test]
    fn frequent_acks_preserve_every_byte_across_sampling_intervals() {
        let start = Instant::now();
        let mut cc = controller(start);
        let first = start + Duration::from_millis(350);
        cc.last_ack_time = Some(first);
        for i in 1..=20 {
            let time = Duration::from_millis(i);
            cc.ack_batch_bytes += 10_000;
            cc.ack_batch_earliest_sent.get_or_insert(start + time);
            cc.ack_batch_latest_sent = Some(start + time);
            let sample = cc.delivery_sample(first + time);
            if i < 20 {
                assert!(sample.is_none());
            } else {
                assert_eq!(sample, Some(10_000_000.0));
            }
        }
        assert_eq!(cc.ack_batch_bytes, 0);
    }

    #[test]
    fn congestion_callbacks_reduce_bandwidth_only_once_per_rtt() {
        let start = Instant::now();
        let mut cc = controller(start);
        cc.on_congestion_event(start, start, false, 0);
        let reduced = cc.window();
        for delay in 1..350 {
            cc.on_congestion_event(start + Duration::from_millis(delay), start, false, 0);
        }
        assert_eq!(cc.window(), reduced);
        cc.on_congestion_event(start + Duration::from_millis(350), start, false, 0);
        assert!(cc.window() < reduced);
    }
}
