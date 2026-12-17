//! Dynamic regime switcher, tail recovery planner, and Blest asymmetric multipath guard.

use crate::gf256::{calc_mds_parity, calc_tail_repeat_k};

/// Active operational regime of the OxBulk adaptive state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Regime {
    /// Clean direct UDP (`p_clean < 0.2%`, `!congested`, `!udpmux`): 1x uncoded, zero FEC CPU.
    R0Clean,
    /// Lossy WAN default bulk (`p_clean >= 0.2%`, `max_rx_ram > 1.2 * BDP`): 1x Pass 0 + Reactive MDS tail.
    R1LossyWan,
    /// Single isolated tiny object (`T_tx <= 0.5 * RTT`, `p >= 1%`): proactive small-object MDS.
    R1TinyProactive,
    /// Tight sub-BDP RAM cap (`max_rx_ram <= 1.2 * BDP`, `p >= 2%`): proactive block MDS to avoid credit stalls.
    R1TightRamProactive,
    /// Bursty Gilbert-Elliott fade (`L_burst >= 2.5` or `T_burst >= 5 ms`): inflated `p_eff` & inter-copy spacing.
    R2BurstyFade,
    /// Active congestion (`ECN-CE` or `q_delay > q_thresh`): freeze FEC (`r = 0, k = 1`), drain at `0.84 * bw_est`.
    R3Congestion,
    /// Mid-transfer blackout (silence `> max(2.2 * srtt, 800 ms)`): freeze `bw_est`/`min_rtt`, 10 Hz probe.
    R4Blackout,
    /// Reliable underlay (`udpmux` / `QMUX` or `n_late / n_nacked > 0.5`): zero proactive FEC, wide reorder window.
    R5ReliableUnderlay,
    /// Heterogeneous multipath (`>= 2` healthy paths): proportional Pass 0 + Blest guard + lowest-OWD repairs.
    R6Multipath,
}

/// Tail recovery action planned by [`RegimeController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TailPlan {
    /// Stream missing chunks once (`k = 1`, zero parity) — used for large tails, clean links, R3, R5.
    MultiPass1x,
    /// Emit `M` missing chunks once plus `parity_count` Cauchy GF(2^8) parities (`4 <= M <= 192`).
    ReactiveMds { parity_count: u32 },
    /// Repeat tiny tail (`M <= 3`) `copies` times spaced by `spacing_us` microseconds.
    RepeatK { copies: u32, spacing_us: u64 },
    /// Stopping guardrail: emitted budget covers `<= 1 RTT`, pause until feedback arrives.
    StopAndWaitFeedback { wait_until_us: u64 },
}

/// Inputs required by [`RegimeController::classify`].
#[derive(Debug, Clone, Copy)]
pub struct RegimeInputs {
    pub in_blackout: bool,
    pub is_congested: bool,
    pub is_reliable_underlay: bool,
    pub late_fp_ratio: f64,
    pub p_clean: f64,
    pub l_burst: f64,
    pub burst_duration_us: u64,
    pub max_rx_ram_bytes: usize,
    pub bdp_bytes: f64,
    pub is_single_tiny_object: bool,
    pub healthy_path_count: usize,
}

/// Stateless adaptive regime classifier and tail recovery planner.
#[derive(Debug, Clone, Copy, Default)]
pub struct RegimeController;

impl RegimeController {
    pub const fn new() -> Self {
        Self
    }

    /// Classify the current transfer state into an explicit [`Regime`].
    pub fn classify(&self, inp: &RegimeInputs) -> Regime {
        if inp.in_blackout {
            return Regime::R4Blackout;
        }
        if inp.is_congested {
            return Regime::R3Congestion;
        }
        if inp.is_reliable_underlay || inp.late_fp_ratio > 0.50 {
            return Regime::R5ReliableUnderlay;
        }
        if inp.is_single_tiny_object && inp.p_clean >= 0.01 {
            return Regime::R1TinyProactive;
        }
        if inp.bdp_bytes > 0.0
            && (inp.max_rx_ram_bytes as f64) <= 1.2 * inp.bdp_bytes
            && inp.p_clean >= 0.02
        {
            return Regime::R1TightRamProactive;
        }
        if inp.healthy_path_count >= 2 {
            return Regime::R6Multipath;
        }
        if inp.l_burst >= 2.5 || inp.burst_duration_us >= 5_000 {
            return Regime::R2BurstyFade;
        }
        if inp.p_clean < 0.002 {
            return Regime::R0Clean;
        }
        Regime::R1LossyWan
    }

    /// Compute effective burst-inflated loss probability `p_eff` for MDS / repeat sizing.
    pub fn effective_loss(&self, regime: Regime, p_clean: f64, l_burst: f64) -> f64 {
        let burst = l_burst.max(1.0);
        if regime == Regime::R2BurstyFade || burst >= 2.5 {
            (p_clean * (1.0 + 0.12 * (burst - 1.0))).clamp(0.0005, 0.40)
        } else {
            p_clean.clamp(0.0005, 0.40)
        }
    }

    /// Plan the tail / gap-repair transmission strategy for `missing_count` chunks.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_tail(
        &self,
        regime: Regime,
        missing_count: u32,
        p_clean: f64,
        l_burst: f64,
        bdp_pkts: u32,
        pacing_bps: f64,
        srtt_us: u64,
        fb_cadence_us: u64,
        chunk_bytes: usize,
        is_final_tail: bool,
        now_us: u64,
        wait_until_us: u64,
    ) -> TailPlan {
        if regime == Regime::R4Blackout {
            return TailPlan::StopAndWaitFeedback {
                wait_until_us: now_us.saturating_add(100_000),
            };
        }
        if now_us < wait_until_us {
            return TailPlan::StopAndWaitFeedback { wait_until_us };
        }
        if missing_count == 0
            || matches!(
                regime,
                Regime::R3Congestion | Regime::R5ReliableUnderlay | Regime::R0Clean
            )
        {
            return TailPlan::MultiPass1x;
        }

        let p_eff = self.effective_loss(regime, p_clean, l_burst);

        // Medium tails (4 <= M <= 192): Reactive Cauchy MDS parity-on-demand.
        if (4..=192).contains(&missing_count) && missing_count < (bdp_pkts / 2).max(192) {
            let target_q = if is_final_tail { 0.999 } else { 0.99 };
            let parity_count = calc_mds_parity(missing_count, p_eff, target_q);
            if parity_count > 0 {
                return TailPlan::ReactiveMds { parity_count };
            }
            return TailPlan::MultiPass1x;
        }

        // Tiny final tails (1 <= M <= 3): exact k_blind repeat with burst spacing.
        if is_final_tail && missing_count <= 3 {
            let k_star = calc_tail_repeat_k(missing_count, p_eff, 0.999).min(6);
            let r_fb_s = srtt_us.saturating_add(fb_cadence_us) as f64 / 1_000_000.0;
            let blind_budget = ((pacing_bps * r_fb_s)
                / ((missing_count as usize * chunk_bytes).max(1) as f64))
                .floor()
                .max(1.0) as u32;
            let copies = k_star.min(blind_budget).max(1);
            if copies <= 1 {
                return TailPlan::MultiPass1x;
            }
            let spacing_us = if l_burst >= 1.8 || regime == Regime::R2BurstyFade {
                let t_burst_us = ((l_burst.max(1.0) * (chunk_bytes as f64) * 1_000_000.0)
                    / pacing_bps.max(1.0)) as u64;
                let tx_one_pass_us = (((missing_count as u64) * (chunk_bytes as u64) * 1_000_000)
                    as f64
                    / pacing_bps.max(1.0)) as u64;
                let max_spread = srtt_us / (4 * u64::from(copies.saturating_sub(1).max(1)));
                tx_one_pass_us.max((2 * t_burst_us).min(max_spread).max(6_000))
            } else {
                0
            };
            return TailPlan::RepeatK { copies, spacing_us };
        }

        TailPlan::MultiPass1x
    }

    /// Stopping guardrail duration: when burst serialization time `< srtt_us`, return the
    /// timestamp until which the sender pauses for feedback instead of over-transmitting.
    pub fn tail_stop_wait_until(
        &self,
        total_pkts: u32,
        chunk_bytes: usize,
        pacing_bps: f64,
        srtt_us: u64,
        fb_cadence_us: u64,
        now_us: u64,
    ) -> Option<u64> {
        let burst_us = (((total_pkts as u64) * (chunk_bytes as u64) * 1_000_000) as f64
            / pacing_bps.max(1.0)) as u64;
        if burst_us < srtt_us {
            Some(
                now_us
                    .saturating_add(burst_us)
                    .saturating_add(srtt_us)
                    .saturating_add(fb_cadence_us),
            )
        } else {
            None
        }
    }

    /// Proactive MDS parity count for `R1TinyProactive` or `R1TightRamProactive` blocks.
    pub fn proactive_mds_parity(
        &self,
        regime: Regime,
        block_k: u32,
        p_clean: f64,
        l_burst: f64,
    ) -> u32 {
        match regime {
            Regime::R1TinyProactive | Regime::R1TightRamProactive => {
                let p_eff = self.effective_loss(regime, p_clean, l_burst);
                // A short transfer can contain dozens of independent blocks.
                // Keep the probability of *any* unrepaired block low enough
                // to avoid introducing a full extra WAN RTT on most windows.
                calc_mds_parity(block_k, p_eff, 0.9995)
            }
            _ => 0,
        }
    }

    /// Blest asymmetric multipath tail guard: returns `true` when the slow path should stop
    /// accepting fresh chunks because the fast path can finish all remaining bytes sooner:
    /// `rem_bytes < bw_fast * (rtt_slow - rtt_fast) * 1.15`.
    pub fn blest_should_skip_slow_path(
        &self,
        rem_bytes: u64,
        bw_fast_bps: f64,
        rtt_fast_us: u64,
        rtt_slow_us: u64,
    ) -> bool {
        if rtt_slow_us <= rtt_fast_us {
            return false;
        }
        let rtt_diff_s = (rtt_slow_us - rtt_fast_us) as f64 / 1_000_000.0;
        (rem_bytes as f64) < bw_fast_bps * rtt_diff_s * 1.15
    }
}
