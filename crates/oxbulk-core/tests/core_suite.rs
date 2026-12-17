#![forbid(unsafe_code)]

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};

use bytes::Bytes;
use oxbulk_core::{
    BLACKOUT_PROBE_INTERVAL_US, BULK_DATAGRAM_HEADER_LEN, BulkDatagramHeader, BulkError, BulkEvent,
    BulkFeedback, BulkObjectSpec, BulkReceiver, BulkSender, CommitAck, ControlMessage,
    FLAG_IS_COMPRESSED_FRAME, FLAG_IS_E2E_ENCRYPTED, FLAG_IS_PARITY, FLAG_IS_RETX,
    FLAG_IS_TAIL_BEAT, FrameMeta, GenDescriptor, Gf256Codec, MAX_PARITY_SHARDS, MAX_SOURCE_SHARDS,
    MemoryBudget, ObjectCompression, ObjectDeliveryMode, ObjectManifest, PacerFeedbackInput,
    ParitySubHeader, PathConfig, PathKind, PathPacer, Regime, RegimeController, RegimeInputs,
    RelayCustodyConfig, RelayCustodyEngine, RelayFeedback, RelayIngressOutcome, RelayTransmitCmd,
    RxHandleOutcome, TailPlan, TransmitCmd, WireDatagram, calc_mds_parity, calc_tail_repeat_k,
};

#[cfg(feature = "zstd")]
use oxbulk_core::{ZstdFrameConfig, ZstdFramePipeline};

// Simple deterministic PRNG (SplitMix64) for reproducible loss/burst tests.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_f64(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) * (1.0 / ((1u64 << 53) as f64))
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

// ============================================================================
// 1. Wire encoding & decoding tests
// ============================================================================

#[test]
fn wire_header_exact_24_bytes_and_flags() {
    let hdr = BulkDatagramHeader {
        transfer_id: 0x1122_3344,
        object_id: 7,
        chunk_id: 98765,
        path_tx_seq: 4242,
        send_time_us: 0xdead_beef,
        flags: FLAG_IS_PARITY
            | FLAG_IS_RETX
            | FLAG_IS_TAIL_BEAT
            | FLAG_IS_COMPRESSED_FRAME
            | FLAG_IS_E2E_ENCRYPTED,
        gen_id: 513,
        reserved: 0,
    };
    let raw = hdr.to_bytes();
    assert_eq!(raw.len(), BULK_DATAGRAM_HEADER_LEN);
    assert_eq!(raw.len(), 24);
    let dec = BulkDatagramHeader::decode(&raw).unwrap();
    assert_eq!(dec, hdr);
    assert!(dec.is_parity());
    assert!(dec.is_retx());
    assert!(dec.is_tail_beat());
    assert!(dec.is_compressed_frame());
    assert!(dec.is_e2e_encrypted());
    assert!(!dec.is_probe());
    assert!(matches!(
        BulkDatagramHeader::decode(&raw[..23]),
        Err(BulkError::WireTooShort { .. })
    ));
}

#[test]
fn wire_feedback_compact_size_and_roundtrip() {
    let fb = BulkFeedback {
        transfer_id: 99,
        path_id: 2,
        min_owd_send_us: 1_000_000,
        min_owd_rx_us: 1_175_000,
        cum_prefix: 500,
        sack_ranges: vec![(502, 520), (525, 600)],
        nacks: vec![500, 501, 520, 521, 522, 523, 524],
        n_late: 3,
        rx_free_bytes: 12 * 1024 * 1024,
        rx_ram_fill_permille: 250,
        high_leverage_objects: vec![(0, 2, 240_000), (1, 5, 180_000)],
        l_burst_x100: 275,
        ecn_marked: true,
        delivered_bytes_total: 42_000_000,
        all_done: false,
        decoded_gens: vec![1, 2],
        gen_deficits: vec![(3, 2)],
        path_sample: Some((12, 300)),
    };
    let encoded = fb.encode();
    // Compact typical feedback stays <= 160 B!
    assert!(
        encoded.len() <= 160,
        "typical BulkFeedback too large: {} bytes",
        encoded.len()
    );
    let decoded = BulkFeedback::decode(&encoded).unwrap();
    assert_eq!(decoded, fb);
    // New peers can consume feedback from the original codec, which had
    // neither the optional trailing sample nor its presence flag.
    let mut legacy = fb.clone();
    legacy.path_sample = None;
    let legacy_bytes = legacy.encode();
    assert_eq!(legacy_bytes.len() + 4, encoded.len());
    assert_eq!(BulkFeedback::decode(&legacy_bytes).unwrap(), legacy);
    assert!(BulkFeedback::decode(&encoded[..encoded.len() - 1]).is_err());
    let mut invalid = fb.clone();
    invalid.path_sample = Some((11, 10));
    assert!(BulkFeedback::decode(&invalid.encode()).is_err());

    // 512 NACKs monotonic delta-coded fits well inside a single 1200 B datagram.
    let mut big_fb = fb.clone();
    big_fb.nacks = (1000..1512).map(|x| x * 2).collect();
    let big_enc = big_fb.encode();
    assert!(
        big_enc.len() < 1000,
        "512 NACKs encoded to {} B",
        big_enc.len()
    );
    assert_eq!(BulkFeedback::decode(&big_enc).unwrap(), big_fb);
}

#[test]
fn wire_relay_feedback_manifest_commit_and_envelope_roundtrip() {
    let rfb = RelayFeedback {
        transfer_id: 77,
        b_cum_custody: 1200,
        b_sack_ranges: vec![(1205, 1250), (1260, 1300)],
        relay_free_below_80pct: 4 * 1024 * 1024,
        bc_rate_bps: 11_500_000,
        bc_stalls: 4,
        nacks_ab: vec![1200, 1201, 1255],
    };
    let wire_rfb = WireDatagram::RelayFeedback(rfb.clone()).encode();
    assert_eq!(
        WireDatagram::decode(wire_rfb).unwrap(),
        WireDatagram::RelayFeedback(rfb)
    );

    let manifest = ObjectManifest {
        transfer_id: 77,
        object_id: 3,
        base_linear_cid: 100,
        total_raw_bytes: 512 * 1024,
        total_wire_bytes: 200 * 1024,
        chunk_size: 1200,
        total_chunks: 171,
        frame_chunks: 86,
        compression: ObjectCompression::ZstdFrames {
            frame_raw_bytes: 256 * 1024,
        },
        delivery_mode: ObjectDeliveryMode::IndependentFrames,
        e2e_encrypted: true,
        priority: 10,
        deps: vec![0, 1],
        blake3_hash: [0xAB; 32],
        frames: vec![FrameMeta {
            raw_offset: 0,
            raw_len: 256 * 1024,
            wire_len: 100 * 1024,
            start_chunk: 0,
            chunk_count: 86,
            is_compressed: true,
            frame_blake3: [0xCD; 32],
        }],
    };
    let mut truncated = manifest.encode().to_vec();
    truncated.truncate(truncated.len() - 57);
    let count = truncated.len() - 4;
    truncated[count..].copy_from_slice(&262_144u32.to_be_bytes());
    assert!(matches!(
        ObjectManifest::decode(&truncated),
        Err(BulkError::InvalidWireFormat(_))
    ));
    let ctrl_m = ControlMessage::ObjectManifest(manifest);
    let framed = ctrl_m.encode_frame();
    let (dec_m, consumed) = ControlMessage::decode_frame(&framed).unwrap();
    assert_eq!(consumed, framed.len());
    assert_eq!(dec_m, ctrl_m);

    let ack = CommitAck {
        transfer_id: 77,
        object_id: 3,
        ok: true,
        bytes_committed: 512 * 1024,
        verified_blake3: [0xAB; 32],
        e2e_mac: Some([0xEF; 32]),
        error_code: 0,
    };
    let mut malformed = ack.encode().to_vec();
    malformed[8] = 2;
    assert!(CommitAck::decode(&malformed).is_err());
    malformed[8] = 1;
    malformed.push(0);
    assert!(CommitAck::decode(&malformed).is_err());
    let ctrl_ack = ControlMessage::CommitAck(ack);
    let framed_ack = ctrl_ack.encode_frame();
    let (dec_ack, _) = ControlMessage::decode_frame(&framed_ack).unwrap();
    assert_eq!(dec_ack, ctrl_ack);
}

// ============================================================================
// 2. Pure-safe GF(2^8) Cauchy MDS tests
// ============================================================================

#[test]
fn gf256_field_inverses_and_max_192_64_burst_recovery() {
    let codec = Gf256Codec::new();
    for a in 1..=255u8 {
        let inv = codec.inv(a);
        assert_eq!(codec.mul(a, inv), 1, "bad inverse for {a}");
    }

    // Maximum supported parameters: k = 192 source shards, r = 64 parities, 64 consecutive burst drops!
    let k = MAX_SOURCE_SHARDS;
    let r = MAX_PARITY_SHARDS;
    let shard_len = 1200;
    let mut rng = SplitMix64(0x1234_5678_9abc_def0);
    let sources: Vec<Vec<u8>> = (0..k)
        .map(|i| {
            // Make last shard shorter to verify zero-padding & exact trimming.
            let len = if i == k - 1 { 777 } else { shard_len };
            let mut v = vec![0u8; len];
            rng.fill_bytes(&mut v);
            v
        })
        .collect();

    let src_refs: Vec<&[u8]> = sources.iter().map(Vec::as_slice).collect();
    let parities = codec.encode_parity(&src_refs, r, shard_len).unwrap();
    assert_eq!(parities.len(), r);

    // Drop a deep 64-packet contiguous burst starting at shard 128 (including the short final shard 191!).
    let missing: Vec<usize> = (128..192).collect();
    let mut present: Vec<(usize, &[u8])> = Vec::new();
    for (i, src) in sources.iter().enumerate().take(128) {
        present.push((i, src.as_slice()));
    }
    for (p_idx, p_data) in parities.iter().enumerate() {
        present.push((k + p_idx, p_data.as_slice()));
    }

    let recovered = codec
        .decode_missing(&present, &missing, k, shard_len)
        .unwrap();
    assert_eq!(recovered.len(), missing.len());
    for (&m_idx, rec) in missing.iter().zip(recovered.iter()) {
        let orig = &sources[m_idx];
        assert_eq!(
            &rec[..orig.len()],
            orig.as_slice(),
            "mismatch at shard {m_idx}"
        );
        if orig.len() < shard_len {
            assert!(rec[orig.len()..].iter().all(|&b| b == 0));
        }
    }

    // Insufficient rank (only 63 parities for 64 missing shards) must return FecInsufficientRank.
    let err = codec.decode_missing(&present[..present.len() - 1], &missing, k, shard_len);
    assert!(matches!(
        err,
        Err(BulkError::FecInsufficientRank {
            needed: 64,
            available: 63
        })
    ));
}

#[test]
fn mds_parity_and_tail_repeat_math_matches_spec() {
    // Spec Section 2: M=1 at p=1%, Q=0.9999 -> k=2.
    assert_eq!(calc_tail_repeat_k(1, 0.01, 0.9999), 2);
    // Spec Section 2: M=20 at p=5%, Q=0.999 -> r=6 (26 pkts vs 80 pkts under k=4 repeat).
    assert_eq!(calc_mds_parity(20, 0.05, 0.999), 6);
    // Spec Section 2: M=100 at p=5%, Q=0.999 -> r=14 (114 pkts vs 400 pkts).
    assert_eq!(calc_mds_parity(100, 0.05, 0.999), 14);
    // Spec Section 2: M=100 at p=10%, Q=0.999 -> r=24.
    assert_eq!(calc_mds_parity(100, 0.10, 0.999), 24);

    // Verify TailPlan regime decisions across ReactiveMds, RepeatK, MultiPass1x, StopAndWaitFeedback.
    let rc = RegimeController::new();
    assert_eq!(
        rc.plan_tail(
            Regime::R1LossyWan,
            20,
            0.05,
            1.0,
            200,
            10_000_000.0,
            350_000,
            35_000,
            1200,
            true,
            1_000_000,
            0
        ),
        TailPlan::ReactiveMds { parity_count: 6 }
    );
    assert!(matches!(
        rc.plan_tail(Regime::R2BurstyFade, 2, 0.05, 4.0, 200, 10_000_000.0, 350_000, 35_000, 1200, true, 1_000_000, 0),
        TailPlan::RepeatK { copies, spacing_us } if copies >= 2 && spacing_us > 0
    ));
    assert_eq!(
        rc.plan_tail(
            Regime::R3Congestion,
            20,
            0.05,
            1.0,
            200,
            10_000_000.0,
            350_000,
            35_000,
            1200,
            true,
            1_000_000,
            0
        ),
        TailPlan::MultiPass1x
    );
    assert_eq!(
        rc.plan_tail(
            Regime::R1LossyWan,
            20,
            0.05,
            1.0,
            200,
            10_000_000.0,
            350_000,
            35_000,
            1200,
            true,
            1_000_000,
            1_200_000
        ),
        TailPlan::StopAndWaitFeedback {
            wait_until_us: 1_200_000
        }
    );
}

// ============================================================================
// 3. Zstd independent frames, raw bypass, and decompression-bomb rejection
// ============================================================================

#[cfg(feature = "zstd")]
#[test]
fn zstd_independent_frames_roundtrip_bypass_and_bomb_rejection() {
    let cfg = ZstdFrameConfig::with_frame_size(256 * 1024, 256 * 1024);
    let mut pipe = ZstdFramePipeline::new(cfg).unwrap();

    // 1. Compressible multi-frame payload (700 KiB -> 3 independent frames).
    let mut compressible = Vec::with_capacity(700 * 1024);
    for i in 0..(700 * 1024) {
        compressible.push(((i / 17) ^ (i % 7)) as u8);
    }
    let frames = pipe.compress_all_frames(&compressible).unwrap();
    assert_eq!(frames.len(), 3);
    assert!(frames.iter().all(|f| f.is_compressed));

    // Decompress frame 2 BEFORE frame 0 (proving frame independence!).
    let f2 = pipe
        .decompress_frame(&frames[2].payload, frames[2].is_compressed)
        .unwrap();
    assert_eq!(f2, &compressible[512 * 1024..]);
    let full = pipe.decompress_all_frames(&frames).unwrap();
    assert_eq!(full, compressible);
    let mut malformed = frames.clone();
    malformed[0].raw_len = usize::MAX;
    assert!(pipe.decompress_all_frames(&malformed).is_err());

    // 2. Incompressible pseudorandom data must trigger raw bypass (> 96% rule).
    let mut rng = SplitMix64(0xfeed_face_cafe_babe);
    let mut random_buf = vec![0u8; 256 * 1024];
    rng.fill_bytes(&mut random_buf);
    let raw_frame = pipe.compress_frame(&random_buf).unwrap();
    assert!(!raw_frame.is_compressed, "random data must bypass zstd");
    assert_eq!(raw_frame.payload.as_ref(), random_buf.as_slice());
    assert_eq!(
        pipe.decompress_frame(&raw_frame.payload, false).unwrap(),
        random_buf
    );

    // 3. Decompression bomb: compress 2 MiB of zeros (tiny zstd frame ~100 bytes),
    //    then feed into a pipeline whose max_decompressed_bytes = 256 KiB.
    let bomb_raw = vec![0u8; 2 * 1024 * 1024];
    let bomb_compressed = zstd::bulk::compress(&bomb_raw, 3).unwrap();
    assert!(bomb_compressed.len() < 1024);
    let err = pipe.decompress_frame(&bomb_compressed, true);
    assert!(
        matches!(err, Err(BulkError::DecompressionBomb { limit }) if limit == 256 * 1024),
        "expected DecompressionBomb, got {err:?}"
    );
}

// ============================================================================
// 4. BBRv2 PathPacer: app_limited, p_clean compensation, R3, R4, R5
// ============================================================================

#[test]
fn pacer_app_limited_and_p_clean_compensation_prevent_collapse() {
    let mut pacer = PathPacer::new(PathConfig {
        path_id: 0,
        kind: PathKind::DirectUdp,
        base_rtt_us: 200_000,
        initial_bw_bps: Some(10_000_000.0), // 10 MB/s = 80 Mbps
        has_tcp_mux_leg: false,
    });
    // Record enough in-flight bytes during non-app-limited phase.
    pacer.record_sent(100_000, 1_500_000, 0);

    // Simulate 10% non-congestive loss (zero queuing delay, arbitrary +500s receiver clock skew!).
    let clock_skew_us: u32 = 500_000_000;
    let mut deliv_bytes = 0u64;
    let mut now = 200_000u64;
    for _ in 0..10 {
        now += 100_000; // 100 ms intervals
        // True wire rate 10 MB/s with 10% random loss -> 9 MB/s delivered -> 900_000 B per 100 ms.
        deliv_bytes += 900_000;
        let send_t = (now - 200_000) as u32;
        let rx_t = send_t.wrapping_add(100_000).wrapping_add(clock_skew_us);
        pacer.record_sent(now, 1_000_000, 0);
        pacer.on_feedback(
            now,
            &PacerFeedbackInput {
                min_owd_send_us: send_t,
                min_owd_rx_us: rx_t,
                explicit_rtt_us: Some(200_000),
                delivered_bytes_total: deliv_bytes,
                n_new_acked: 90,
                n_new_nacks: 10,
                n_new_late_cancels: 0,
                l_burst: 1.0,
                ecn_marked: false,
                rx_jitter_p99_us: 10_000,
                delay_target_mode: false,
            },
        );
    }
    // Compensated delivery rate (~9 MB/s / 0.9 = ~10 MB/s) must NOT decay exponentially!
    assert!(
        pacer.bw_est_bps() >= 9_500_000.0,
        "bw_est decayed under random loss: {}",
        pacer.bw_est_bps()
    );
    assert!(pacer.p_clean() > 0.05 && pacer.p_clean() < 0.15);
    assert!(!pacer.is_congested(now));

    // Now mark app_limited (RAM/tail pause) and feed a low 1 MB/s delivery sample:
    // bw_est_bps must NEVER drop, and Startup must not be broken by app_limited!
    let bw_before_pause = pacer.bw_est_bps();
    pacer.mark_app_limited(now);
    now += 100_000;
    deliv_bytes += 100_000; // only 1 MB/s during pause
    let send_t = (now - 200_000) as u32;
    let rx_t = send_t.wrapping_add(100_000).wrapping_add(clock_skew_us);
    pacer.on_feedback(
        now,
        &PacerFeedbackInput {
            min_owd_send_us: send_t,
            min_owd_rx_us: rx_t,
            explicit_rtt_us: Some(200_000),
            delivered_bytes_total: deliv_bytes,
            n_new_acked: 10,
            n_new_nacks: 0,
            n_new_late_cancels: 0,
            l_burst: 1.0,
            ecn_marked: false,
            rx_jitter_p99_us: 10_000,
            delay_target_mode: false,
        },
    );
    assert!(
        pacer.bw_est_bps() >= bw_before_pause * 0.99,
        "app_limited sample lowered bw_est from {bw_before_pause} to {}",
        pacer.bw_est_bps()
    );

    // Congestion freeze (R3) via ECN-CE: cuts pacing to 0.84 * bw_est and freezes p_clean!
    let p_clean_before_cong = pacer.p_clean();
    now += 50_000;
    deliv_bytes += 200_000;
    pacer.on_feedback(
        now,
        &PacerFeedbackInput {
            min_owd_send_us: (now - 200_000) as u32,
            min_owd_rx_us: (now - 100_000) as u32 + clock_skew_us,
            explicit_rtt_us: Some(200_000),
            delivered_bytes_total: deliv_bytes,
            n_new_acked: 10,
            n_new_nacks: 40, // congestion drop burst must NOT pollute p_clean!
            n_new_late_cancels: 0,
            l_burst: 1.0,
            ecn_marked: true,
            rx_jitter_p99_us: 10_000,
            delay_target_mode: false,
        },
    );
    assert!(pacer.is_congested(now));
    assert!(
        (pacer.pacing_bps() - pacer.bw_est_bps() * 0.84).abs() < 10.0,
        "R3 must pace at 0.84 * bw_est"
    );
    assert!(
        (pacer.p_clean() - p_clean_before_cong).abs() < 1e-9,
        "p_clean must freeze during congestion"
    );
}

#[test]
fn pacer_r5_reliable_underlay_ignores_single_tcp_hol_and_disables_fec() {
    let mut pacer = PathPacer::new(PathConfig::reliable_underlay_mux(0, 250_000));
    assert!(pacer.q_thresh_us(false) >= 320_000);
    assert!(pacer.is_reliable_underlay());

    // Baseline feedback establishing min_owd_offset.
    pacer.record_sent(100_000, 120_000, 0);
    for i in 1..=4u64 {
        let now = i * 50_000 + 250_000;
        let send_t = (now - 250_000) as u32;
        // Single-slot 250 ms TCP HOL adds +240 ms delay on one interval (< 320 ms R5 threshold).
        let extra = if i == 3 { 240_000 } else { 0 };
        pacer.on_feedback(
            now,
            &PacerFeedbackInput {
                min_owd_send_us: send_t,
                min_owd_rx_us: send_t.wrapping_add(125_000 + extra),
                explicit_rtt_us: Some(250_000 + extra as u64),
                delivered_bytes_total: i * 100_000,
                n_new_acked: 50,
                n_new_nacks: 5,
                n_new_late_cancels: 5,
                l_burst: 1.0,
                ecn_marked: false,
                rx_jitter_p99_us: 200_000,
                delay_target_mode: false,
            },
        );
    }
    assert!(
        !pacer.is_congested(450_000),
        "R5 must not false-cut on <320 ms HOL"
    );
    assert!(pacer.p_clean() <= 0.002);

    let rc = RegimeController::new();
    let reg = rc.classify(&RegimeInputs {
        in_blackout: false,
        is_congested: false,
        is_reliable_underlay: true,
        late_fp_ratio: 0.6,
        p_clean: pacer.p_clean(),
        l_burst: 1.0,
        burst_duration_us: 0,
        max_rx_ram_bytes: 4 * 1024 * 1024,
        bdp_bytes: 5_000_000.0,
        is_single_tiny_object: true,
        healthy_path_count: 1,
    });
    assert_eq!(reg, Regime::R5ReliableUnderlay);
    assert_eq!(rc.proactive_mds_parity(reg, 64, 0.05, 1.0), 0);
}

#[test]
fn pacer_r4_blackout_freezes_bw_and_resumes_smoothly() {
    let mut pacer = PathPacer::new(PathConfig {
        path_id: 0,
        kind: PathKind::DirectUdp,
        base_rtt_us: 200_000,
        initial_bw_bps: Some(12_000_000.0),
        has_tcp_mux_leg: false,
    });
    pacer.record_sent(100_000, 1200, 0);
    let frozen_bw = pacer.bw_est_bps();
    let frozen_min_rtt = pacer.min_rtt_us();

    // 2 seconds of complete feedback silence (> max(2.2 * 200ms, 800ms) = 800ms).
    let t_bo = 1_500_000u64;
    assert!(pacer.check_blackout(t_bo, true));
    assert!(pacer.in_blackout());
    let next_probe = pacer.record_blackout_probe(t_bo);
    assert_eq!(next_probe, t_bo + BLACKOUT_PROBE_INTERVAL_US);
    assert_eq!(
        pacer.bw_est_bps(),
        frozen_bw,
        "bw_est must stay frozen during blackout"
    );
    assert_eq!(
        pacer.min_rtt_us(),
        frozen_min_rtt,
        "min_rtt must stay frozen during blackout"
    );

    // First probe echo arrives at t = 2.5 s -> resume at 0.70 * bw_est!
    let t_resume = 2_500_000u64;
    pacer.on_feedback(
        t_resume,
        &PacerFeedbackInput {
            min_owd_send_us: (t_resume - 200_000) as u32,
            min_owd_rx_us: (t_resume - 100_000) as u32,
            explicit_rtt_us: Some(200_000),
            delivered_bytes_total: 100_000,
            n_new_acked: 1,
            n_new_nacks: 0,
            n_new_late_cancels: 0,
            l_burst: 1.0,
            ecn_marked: false,
            rx_jitter_p99_us: 10_000,
            delay_target_mode: false,
        },
    );
    assert!(!pacer.in_blackout());
    assert!((pacer.pacing_bps() - frozen_bw * 0.70).abs() < 100.0);

    // After 2 RTTs of recovery, pacing ramps up to 0.98 * bw_est!
    for round in 1..=2u64 {
        let t = t_resume + round * 210_000;
        pacer.on_feedback(
            t,
            &PacerFeedbackInput {
                min_owd_send_us: (t - 200_000) as u32,
                min_owd_rx_us: (t - 100_000) as u32,
                explicit_rtt_us: Some(200_000),
                delivered_bytes_total: 100_000 + round * 2_000_000,
                n_new_acked: 20,
                n_new_nacks: 0,
                n_new_late_cancels: 0,
                l_burst: 1.0,
                ecn_marked: false,
                rx_jitter_p99_us: 10_000,
                delay_target_mode: false,
            },
        );
    }
    assert!(
        pacer.pacing_bps() >= frozen_bw * 0.95,
        "expected pacing >= 0.95 * frozen_bw after 2 RTTs, got {}",
        pacer.pacing_bps()
    );
}

// ============================================================================
// 5. Discrete-event sans-IO end-to-end harness (tight RAM, blackout, multipath, DAG)
// ============================================================================

struct NetPathSpec {
    path_id: u16,
    one_way_us: u64,
    iid_loss: f64,
    blackout_window: Option<(u64, u64)>,
}

enum HarnessEvent {
    SenderPoll,
    DeliverToRx { path_id: u16, cmd: TransmitCmd },
    DeliverFeedback { fb: BulkFeedback },
    RxFeedbackTick,
}

struct Scheduled(u64, u64, HarnessEvent);
impl PartialEq for Scheduled {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0 && self.1 == other.1
    }
}
impl Eq for Scheduled {}
impl PartialOrd for Scheduled {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Scheduled {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.cmp(&other.0).then_with(|| self.1.cmp(&other.1))
    }
}

type DeliveredMap = BTreeMap<u32, BTreeMap<u32, Bytes>>;

fn run_sans_io_transfer(
    sender: &mut BulkSender,
    receiver: &mut BulkReceiver,
    net_paths: &[NetPathSpec],
    seed: u64,
    max_time_us: u64,
) -> (DeliveredMap, Vec<BulkEvent>, Vec<u64>) {
    let mut rng = SplitMix64(seed);
    let mut heap: BinaryHeap<Reverse<Scheduled>> = BinaryHeap::new();
    let mut seq = 0u64;
    let mut push = |h: &mut BinaryHeap<Reverse<Scheduled>>, due: u64, ev: HarnessEvent| {
        seq += 1;
        h.push(Reverse(Scheduled(due, seq, ev)));
    };

    let mut per_path_sent: Vec<u64> = vec![0; net_paths.len()];
    let mut delivered_chunks: BTreeMap<u32, BTreeMap<u32, Bytes>> = BTreeMap::new();
    let mut sender_events = Vec::new();

    push(&mut heap, 0, HarnessEvent::SenderPoll);
    push(&mut heap, 25_000, HarnessEvent::RxFeedbackTick);

    while let Some(Reverse(Scheduled(now, _, ev))) = heap.pop() {
        if now > max_time_us {
            break;
        }
        if receiver.is_complete() && sender.is_complete() {
            break;
        }

        match ev {
            HarnessEvent::SenderPoll => {
                while let Some(cmd) = sender.poll_transmit(now) {
                    let pid = match &cmd {
                        TransmitCmd::SendChunk { path_id, .. }
                        | TransmitCmd::SendParity { path_id, .. }
                        | TransmitCmd::SendGenDescriptor { path_id, .. }
                        | TransmitCmd::SendProbe { path_id, .. } => *path_id,
                    };
                    if let Some((idx, np)) =
                        net_paths.iter().enumerate().find(|(_, p)| p.path_id == pid)
                    {
                        per_path_sent[idx] += 1;
                        let in_bo = np.blackout_window.is_some_and(|(s, e)| now >= s && now < e);
                        if !in_bo && rng.next_f64() >= np.iid_loss {
                            let jitter = rng.next_u64() % 4_000;
                            push(
                                &mut heap,
                                now + np.one_way_us + jitter,
                                HarnessEvent::DeliverToRx { path_id: pid, cmd },
                            );
                        }
                    }
                }
                while let Some(ev) = sender.poll_event() {
                    sender_events.push(ev);
                }
                if let Some(next_t) = sender.poll_timeout()
                    && !sender.is_complete()
                {
                    push(&mut heap, next_t.max(now + 100), HarnessEvent::SenderPoll);
                }
            }
            HarnessEvent::DeliverToRx { path_id, cmd } => {
                match cmd {
                    TransmitCmd::SendChunk {
                        header, payload, ..
                    } => {
                        let _ =
                            receiver.handle_datagram(now, path_id, &header, None, payload, false);
                    }
                    TransmitCmd::SendParity {
                        header,
                        sub,
                        payload,
                        ..
                    } => {
                        let _ = receiver.handle_datagram(
                            now,
                            path_id,
                            &header,
                            Some(sub),
                            payload,
                            false,
                        );
                    }
                    TransmitCmd::SendGenDescriptor { descriptor, .. } => {
                        let _ = receiver.handle_gen_descriptor(now, descriptor);
                    }
                    TransmitCmd::SendProbe { header, .. } => {
                        if let Ok(RxHandleOutcome::ProbeAckNeeded) = receiver.handle_datagram(
                            now,
                            path_id,
                            &header,
                            None,
                            Bytes::new(),
                            false,
                        ) && let Ok(fb) = receiver.build_feedback(now, path_id)
                            && let Some(np) = net_paths.iter().find(|p| p.path_id == path_id)
                        {
                            let in_bo =
                                np.blackout_window.is_some_and(|(s, e)| now >= s && now < e);
                            if !in_bo {
                                push(
                                    &mut heap,
                                    now + np.one_way_us,
                                    HarnessEvent::DeliverFeedback { fb },
                                );
                            }
                        }
                    }
                }
                while let Some(dc) = receiver.poll_delivered() {
                    delivered_chunks
                        .entry(dc.object_id)
                        .or_default()
                        .insert(dc.chunk_id, dc.payload);
                }
            }
            HarnessEvent::RxFeedbackTick => {
                for np in net_paths {
                    if let Ok(fb) = receiver.build_feedback(now, np.path_id) {
                        let in_bo = np.blackout_window.is_some_and(|(s, e)| now >= s && now < e);
                        if !in_bo && rng.next_f64() >= np.iid_loss * 0.5 {
                            push(
                                &mut heap,
                                now + np.one_way_us,
                                HarnessEvent::DeliverFeedback { fb },
                            );
                        }
                    }
                }
                if !sender.is_complete() {
                    push(&mut heap, now + 25_000, HarnessEvent::RxFeedbackTick);
                }
            }
            HarnessEvent::DeliverFeedback { fb } => {
                sender.handle_feedback(now, &fb);
                while let Some(ev) = sender.poll_event() {
                    sender_events.push(ev);
                }
                if !sender.is_complete() {
                    push(&mut heap, now, HarnessEvent::SenderPoll);
                }
            }
        }
    }

    (delivered_chunks, sender_events, per_path_sent)
}

#[test]
fn tight_4mib_ram_cap_zero_ram_drops_and_exact_blake3() {
    let budget = MemoryBudget::new(4 * 1024 * 1024, 4 * 1024 * 1024);
    let paths = vec![PathConfig {
        path_id: 0,
        kind: PathKind::DirectUdp,
        base_rtt_us: 200_000,
        initial_bw_bps: Some(12_500_000.0), // 100 Mbps -> BDP 2.5 MiB
        has_tcp_mux_leg: false,
    }];

    // 5 MiB payload (> 4 MiB RAM cap!) over 5% IID loss.
    let mut rng = SplitMix64(0x9988_7766_5544_3322);
    let mut raw = vec![0u8; 5 * 1024 * 1024 + 137];
    rng.fill_bytes(&mut raw);
    let expected_hash = blake3::hash(&raw);

    let spec = BulkObjectSpec::raw(
        0,
        raw.len() as u64,
        1200,
        ObjectDeliveryMode::IndependentFrames,
        *expected_hash.as_bytes(),
    );

    let mut sender = BulkSender::new(1, budget, paths.clone(), 1200).unwrap();
    let manifest = sender
        .add_object_bytes(spec, Bytes::from(raw.clone()))
        .unwrap();
    let mut receiver = BulkReceiver::new(1, budget, paths).unwrap();
    receiver.register_object(manifest).unwrap();

    let net = [NetPathSpec {
        path_id: 0,
        one_way_us: 100_000,
        iid_loss: 0.05,
        blackout_window: None,
    }];
    let (delivered, _, _) = run_sans_io_transfer(&mut sender, &mut receiver, &net, 42, 30_000_000);

    assert!(receiver.is_complete(), "transfer did not complete");
    let rx_stats = receiver.stats();
    assert_eq!(
        rx_stats.ram_full_drops, 0,
        "expected ZERO RamFull drops under 4 MiB cap"
    );
    assert!(
        rx_stats.peak_ram_bytes <= budget.max_rx_bytes,
        "peak RX RAM {} exceeded 4 MiB cap",
        rx_stats.peak_ram_bytes
    );

    let mut reassembled = Vec::with_capacity(raw.len());
    for bytes in delivered.get(&0).unwrap().values() {
        reassembled.extend_from_slice(bytes);
    }
    assert_eq!(reassembled.len(), raw.len());
    assert_eq!(blake3::hash(&reassembled), expected_hash);
}

#[test]
fn blackout_2s_recovery_end_to_end() {
    let budget = MemoryBudget::new(8 * 1024 * 1024, 8 * 1024 * 1024);
    let paths = vec![PathConfig {
        path_id: 0,
        kind: PathKind::DirectUdp,
        base_rtt_us: 160_000,
        initial_bw_bps: Some(6_000_000.0),
        has_tcp_mux_leg: false,
    }];

    let mut rng = SplitMix64(0x1122_aabb_ccdd_eeff);
    let mut raw = vec![0u8; 2 * 1024 * 1024 + 55];
    rng.fill_bytes(&mut raw);
    let expected_hash = blake3::hash(&raw);

    let spec = BulkObjectSpec::raw(
        0,
        raw.len() as u64,
        1200,
        ObjectDeliveryMode::IndependentFrames,
        *expected_hash.as_bytes(),
    );

    let mut sender = BulkSender::new(2, budget, paths.clone(), 1200).unwrap();
    let manifest = sender
        .add_object_bytes(spec, Bytes::from(raw.clone()))
        .unwrap();
    let mut receiver = BulkReceiver::new(2, budget, paths).unwrap();
    receiver.register_object(manifest).unwrap();

    // Full 2-second drop blackout from t = 0.25s to t = 2.25s!
    let net = [NetPathSpec {
        path_id: 0,
        one_way_us: 80_000,
        iid_loss: 0.02,
        blackout_window: Some((250_000, 2_250_000)),
    }];
    let (delivered, events, _) =
        run_sans_io_transfer(&mut sender, &mut receiver, &net, 777, 25_000_000);

    assert!(
        receiver.is_complete(),
        "transfer did not recover from 2s blackout"
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, BulkEvent::BlackoutEntered { path_id: 0 })),
        "expected BlackoutEntered event"
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, BulkEvent::BlackoutRecovered { path_id: 0 })),
        "expected BlackoutRecovered event"
    );
    assert!(sender.stats().probes_sent > 0);

    let mut reassembled = Vec::with_capacity(raw.len());
    for bytes in delivered.get(&0).unwrap().values() {
        reassembled.extend_from_slice(bytes);
    }
    assert_eq!(blake3::hash(&reassembled), expected_hash);
}

#[test]
fn asymmetric_multipath_blest_tail_guard_and_identity() {
    let rc = RegimeController::new();
    // Fast path: 50 ms RTT, 2.5 MB/s (20 Mbps). Slow path: 350 ms RTT.
    // Threshold = 2_500_000 * 0.300 * 1.15 = 862_500 bytes.
    assert!(rc.blest_should_skip_slow_path(500_000, 2_500_000.0, 50_000, 350_000));
    assert!(!rc.blest_should_skip_slow_path(1_500_000, 2_500_000.0, 50_000, 350_000));

    let budget = MemoryBudget::new(16 * 1024 * 1024, 16 * 1024 * 1024);
    let paths = vec![
        PathConfig {
            path_id: 0,
            kind: PathKind::DirectUdp,
            base_rtt_us: 50_000,
            initial_bw_bps: Some(2_500_000.0), // 20 Mbps fast path
            has_tcp_mux_leg: false,
        },
        PathConfig {
            path_id: 1,
            kind: PathKind::DirectUdp,
            base_rtt_us: 350_000,
            initial_bw_bps: Some(10_000_000.0), // 80 Mbps slow path
            has_tcp_mux_leg: false,
        },
    ];

    let mut rng = SplitMix64(0x3141_5926_5358_9793);
    let mut raw = vec![0u8; 3 * 1024 * 1024];
    rng.fill_bytes(&mut raw);
    let expected_hash = blake3::hash(&raw);

    let spec = BulkObjectSpec::raw(
        0,
        raw.len() as u64,
        1200,
        ObjectDeliveryMode::IndependentFrames,
        *expected_hash.as_bytes(),
    );

    let mut sender = BulkSender::new(3, budget, paths.clone(), 1200).unwrap();
    let manifest = sender
        .add_object_bytes(spec, Bytes::from(raw.clone()))
        .unwrap();
    let mut receiver = BulkReceiver::new(3, budget, paths).unwrap();
    receiver.register_object(manifest).unwrap();

    let net = [
        NetPathSpec {
            path_id: 0,
            one_way_us: 25_000,
            iid_loss: 0.01,
            blackout_window: None,
        },
        NetPathSpec {
            path_id: 1,
            one_way_us: 175_000,
            iid_loss: 0.03,
            blackout_window: None,
        },
    ];
    let (delivered, _, per_path_sent) =
        run_sans_io_transfer(&mut sender, &mut receiver, &net, 99, 25_000_000);

    assert!(
        receiver.is_complete(),
        "multipath transfer did not complete"
    );
    assert!(
        per_path_sent[0] > 0 && per_path_sent[1] > 0,
        "both paths must carry traffic"
    );
    assert_eq!(receiver.stats().ram_full_drops, 0);

    let mut reassembled = Vec::with_capacity(raw.len());
    for bytes in delivered.get(&0).unwrap().values() {
        reassembled.extend_from_slice(bytes);
    }
    assert_eq!(blake3::hash(&reassembled), expected_hash);
}

#[test]
fn receiver_80_20_ram_split_no_nack_poisoning() {
    // 10-chunk RAM budget (12 KiB) -> 80% soft cap = 9600 B (8 chunks), 20% reserve = 2400 B (2 chunks).
    let budget = MemoryBudget::new(12_000, 12_000);
    let paths = vec![PathConfig::direct_udp(0, 100_000)];
    let mut rx = BulkReceiver::new(10, budget, paths).unwrap();
    let mut spec = BulkObjectSpec::raw(
        0,
        24_000, // 20 chunks of 1200 B; frame_chunks = 5 (4 frames of 5 chunks)
        1200,
        ObjectDeliveryMode::IndependentFrames,
        [0u8; 32],
    );
    spec.frame_chunks = 5;
    let manifest = ObjectManifest {
        transfer_id: 10,
        object_id: 0,
        base_linear_cid: 0,
        total_raw_bytes: 24_000,
        total_wire_bytes: 24_000,
        chunk_size: 1200,
        total_chunks: 20,
        frame_chunks: 5,
        compression: ObjectCompression::Raw,
        delivery_mode: ObjectDeliveryMode::IndependentFrames,
        e2e_encrypted: false,
        priority: 0,
        deps: Vec::new(),
        blake3_hash: [0u8; 32],
        frames: Vec::new(),
    };
    rx.register_object(manifest).unwrap();

    let make_hdr = |cid: u32, seq: u32, t: u32| BulkDatagramHeader {
        transfer_id: 10,
        object_id: 0,
        chunk_id: cid,
        path_tx_seq: seq,
        send_time_us: t,
        flags: 0,
        gen_id: 0,
        reserved: 0,
    };
    let payload = Bytes::from(vec![0x42u8; 1200]);

    let mut inconsistent = make_hdr(0, 0, 0);
    inconsistent.flags = oxbulk_core::FLAG_IS_E2E_ENCRYPTED;
    assert!(
        rx.handle_datagram(0, 0, &inconsistent, None, payload.clone(), false)
            .is_err()
    );
    assert!(!rx.has_chunk_linear(0));

    // Open Frame 0 (chunks 1,2,3 -> missing 0,4 -> 3 chunks buffered = 3600 B)
    // Open Frame 1 (chunks 5,6,7,8 -> missing 9 -> 4 chunks buffered = 4800 B)
    // Open Frame 2 (chunk 10 -> 1 chunk buffered = 1200 B). Total = 9600 B = exactly 80%!
    for (seq, cid) in [1u32, 2, 3, 5, 6, 7, 8, 10].into_iter().enumerate() {
        let out = rx
            .handle_datagram(
                100_000,
                0,
                &make_hdr(cid, (seq + 1) as u32, 50_000),
                None,
                payload.clone(),
                false,
            )
            .unwrap();
        assert_eq!(out, RxHandleOutcome::Accepted);
    }

    // Now a brand-new unopened Frame 3 chunk (cid = 15) arrives past 80% soft cap -> MUST be RamFull!
    let rejected = rx
        .handle_datagram(
            110_000,
            0,
            &make_hdr(15, 9, 60_000),
            None,
            payload.clone(),
            false,
        )
        .unwrap();
    assert_eq!(rejected, RxHandleOutcome::RamFull);

    // Build feedback well past reorder window: chunk 15 MUST NOT be poisoned into NACKs!
    let fb = rx.build_feedback(500_000, 0).unwrap();
    assert!(
        !fb.nacks.contains(&15),
        "RamFull chunk must never poison NACKs"
    );

    // Meanwhile, gap repair for ALREADY-OPEN Frame 0 (chunk 0) uses the reserved 20% headroom -> ACCEPTED!
    let repair = rx
        .handle_datagram(
            120_000,
            0,
            &make_hdr(0, 10, 70_000),
            None,
            payload.clone(),
            false,
        )
        .unwrap();
    assert_eq!(repair, RxHandleOutcome::Accepted);

    // And closing Frame 0 (chunk 4) flushes the entire 5-chunk frame immediately, freeing 4800 B RAM!
    let closer = rx
        .handle_datagram(130_000, 0, &make_hdr(4, 11, 80_000), None, payload, false)
        .unwrap();
    assert_eq!(closer, RxHandleOutcome::Accepted);
    assert!(rx.stats().current_ram_bytes <= 6000);
}

#[test]
fn dag_blocker_priority_ranks_above_dependents() {
    let budget = MemoryBudget::new(4 * 1024 * 1024, 4 * 1024 * 1024);
    let paths = vec![PathConfig::direct_udp(0, 50_000)];
    let mut sender = BulkSender::new(20, budget, paths, 1200).unwrap();

    // Object 0 is depended on by Objects 1 and 2 (DAG leaf blocker).
    let d = Bytes::from(vec![7u8; 2400]); // 2 chunks per object
    let s0 = BulkObjectSpec::raw(
        0,
        2400,
        1200,
        ObjectDeliveryMode::IndependentFrames,
        [0; 32],
    );
    let mut s1 = BulkObjectSpec::raw(
        1,
        2400,
        1200,
        ObjectDeliveryMode::IndependentFrames,
        [0; 32],
    );
    s1.deps = vec![0];
    let mut s2 = BulkObjectSpec::raw(
        2,
        2400,
        1200,
        ObjectDeliveryMode::IndependentFrames,
        [0; 32],
    );
    s2.deps = vec![0];

    sender.add_object_bytes(s0, d.clone()).unwrap();
    sender.add_object_bytes(s1, d.clone()).unwrap();
    sender.add_object_bytes(s2, d).unwrap();

    // Drain Pass 0 of all 6 chunks.
    let mut t = 0u64;
    while sender.stats().fresh_sent < 6 {
        let _ = sender.poll_transmit(t);
        t += 5_000;
    }

    // NACK chunk 5 (obj 2) and chunk 0 (obj 0, blocking 2 dependents!).
    sender.handle_feedback(
        t + 100_000,
        &BulkFeedback {
            transfer_id: 20,
            path_id: 0,
            min_owd_send_us: t as u32,
            min_owd_rx_us: (t + 25_000) as u32,
            cum_prefix: 0,
            sack_ranges: vec![(1, 5)],
            nacks: vec![5, 0],
            rx_free_bytes: 4 * 1024 * 1024,
            delivered_bytes_total: 4800,
            ..Default::default()
        },
    );

    // Next repair emitted MUST be object 0 chunk 0 (DAG blocker)!
    let next_t = t + 200_000;
    let mut first_retx_obj = None;
    for step in 0..5 {
        if let Some(TransmitCmd::SendChunk { header, .. }) =
            sender.poll_transmit(next_t + step * 5000)
            && header.is_retx()
        {
            first_retx_obj = Some(header.object_id);
            break;
        }
    }
    assert_eq!(
        first_retx_obj,
        Some(0),
        "DAG blocker object 0 must be repaired first"
    );
}

// ============================================================================
// 6. RelayCustodyEngine deadlock freedom & opaque ciphertext MDS re-encoding
// ============================================================================

#[test]
fn relay_custody_deadlock_freedom_and_opaque_ciphertext_mds() {
    // 10-chunk custody RAM cap (12 KiB) -> 80% soft cap = 9600 B (8 chunks), 20% reserved = 2400 B (2 chunks).
    let mut relay = RelayCustodyEngine::new(RelayCustodyConfig {
        transfer_id: 55,
        max_relay_ram_bytes: 12_000,
        downstream_max_rx_ram_bytes: 64_000,
        downstream_path: PathConfig::direct_udp(1, 100_000),
        ab_nack_maturity_us: 10_000,
        bc_repair_cooldown_us: 120_000,
    })
    .unwrap();

    let mut rng = SplitMix64(0xdead_beef_1234_5678);
    let ciphertexts: Vec<Bytes> = (0..12)
        .map(|_| {
            let mut b = vec![0u8; 1200];
            rng.fill_bytes(&mut b);
            Bytes::from(b)
        })
        .collect();

    let hdr = |cid: u32| BulkDatagramHeader {
        transfer_id: 55,
        object_id: 0,
        chunk_id: cid,
        path_tx_seq: cid + 1,
        send_time_us: 10_000,
        flags: FLAG_IS_E2E_ENCRYPTED,
        gen_id: 0,
        reserved: 0,
    };

    // Chunks 1..=8 arrive from A (chunk 0 was lost on leg A->B!), filling relay to 80% = 9600 B.
    for cid in 1..=8u32 {
        let out = relay
            .handle_upstream_datagram(
                20_000,
                cid,
                &hdr(cid),
                None,
                ciphertexts[cid as usize].clone(),
            )
            .unwrap();
        assert_eq!(out, RelayIngressOutcome::Accepted);
    }

    // Fresh chunk 9 from A exceeds 80% soft cap -> REJECTED (CustodyFull), leaving top 20% free!
    let fresh_over = relay
        .handle_upstream_datagram(25_000, 9, &hdr(9), None, ciphertexts[9].clone())
        .unwrap();
    assert_eq!(fresh_over, RelayIngressOutcome::CustodyFull);

    // RelayFeedback reports 0 fresh credit below 80% and NACKs missing chunk 0!
    let fb_to_a = relay.build_upstream_feedback(50_000);
    assert_eq!(fb_to_a.relay_free_below_80pct, 0);
    assert!(fb_to_a.nacks_ab.contains(&0));
    assert_eq!(fb_to_a.b_cum_custody, 0);

    // Late gap-closing repair chunk 0 arrives from A -> ACCEPTED into reserved top 20% (NO DEADLOCK)!
    let gap_repair = relay
        .handle_upstream_datagram(60_000, 0, &hdr(0), None, ciphertexts[0].clone())
        .unwrap();
    assert_eq!(gap_repair, RelayIngressOutcome::Accepted);
    let fb_after = relay.build_upstream_feedback(65_000);
    assert_eq!(fb_after.b_cum_custody, 9);

    // Test B -> C fresh Reactive MDS encoding directly over opaque ciphertexts 0..4!
    let members = [0u32, 1, 2, 3];
    let gid = relay.schedule_bc_reactive_mds(&members, 2).unwrap();
    let mut got_desc = None;
    let mut got_parities = Vec::new();
    let mut t = 100_000u64;
    for _ in 0..10 {
        if let Some(cmd) = relay.poll_downstream_transmit(t) {
            match cmd {
                RelayTransmitCmd::SendGenDescriptor { descriptor } => got_desc = Some(descriptor),
                RelayTransmitCmd::SendParity { sub, payload, .. } => {
                    got_parities.push((sub.parity_idx, payload));
                }
                RelayTransmitCmd::SendChunk { .. } => {}
            }
        }
        t += 20_000;
    }
    let desc = got_desc.expect("relay must emit GenDescriptor for B->C Reactive MDS");
    assert_eq!(desc.gen_id, gid);
    assert_eq!(got_parities.len(), 2);

    // Verify receiver C can decode dropped opaque ciphertexts 1 and 3 using relay B's fresh parities!
    let codec = Gf256Codec::new();
    let present: Vec<(usize, &[u8])> = vec![
        (0, ciphertexts[0].as_ref()),
        (2, ciphertexts[2].as_ref()),
        (
            4 + usize::from(got_parities[0].0),
            got_parities[0].1.as_ref(),
        ),
        (
            4 + usize::from(got_parities[1].0),
            got_parities[1].1.as_ref(),
        ),
    ];
    let recovered = codec.decode_missing(&present, &[1, 3], 4, 1200).unwrap();
    assert_eq!(recovered[0].as_slice(), ciphertexts[1].as_ref());
    assert_eq!(recovered[1].as_slice(), ciphertexts[3].as_ref());

    // Downstream ACK from C frees custody RAM cleanly.
    relay.handle_downstream_feedback(
        300_000,
        &BulkFeedback {
            transfer_id: 55,
            path_id: 1,
            cum_prefix: 9,
            rx_free_bytes: 64_000,
            delivered_bytes_total: 9 * 1200,
            ..Default::default()
        },
    );
    assert_eq!(relay.stats().current_custody_bytes, 0);
    assert_eq!(relay.stats().chunks_acked_by_c, 9);

    // Also verify A -> B Reactive MDS decode over opaque ciphertexts directly inside RelayCustodyEngine!
    let ab_members = vec![10u32, 11];
    let ab_parities = codec
        .encode_parity(
            &[ciphertexts[10].as_ref(), ciphertexts[11].as_ref()],
            1,
            1200,
        )
        .unwrap();
    relay
        .handle_upstream_gen_descriptor(GenDescriptor {
            transfer_id: 55,
            object_id: 0,
            gen_id: 42,
            shard_len: 1200,
            members: ab_members,
        })
        .unwrap();
    // Chunk 10 arrives, chunk 11 is dropped, parity 0 arrives -> relay decodes ciphertext 11!
    relay
        .handle_upstream_datagram(310_000, 10, &hdr(10), None, ciphertexts[10].clone())
        .unwrap();
    let p_hdr = BulkDatagramHeader {
        transfer_id: 55,
        object_id: 0,
        chunk_id: 0,
        path_tx_seq: 99,
        send_time_us: 315_000,
        flags: FLAG_IS_PARITY | FLAG_IS_E2E_ENCRYPTED,
        gen_id: 42,
        reserved: 0,
    };
    let dec_out = relay
        .handle_upstream_datagram(
            320_000,
            0,
            &p_hdr,
            Some(ParitySubHeader::new(0, 2, 1200, false)),
            Bytes::from(ab_parities[0].clone()),
        )
        .unwrap();
    assert_eq!(
        dec_out,
        RelayIngressOutcome::GenerationDecoded {
            gen_id: 42,
            recovered_chunks: 1
        }
    );
    assert_eq!(relay.stats().ab_mds_decoded, 1);
}

#[test]
fn proactive_mds_tiny_object_recovers_drops_without_retx() {
    let budget = MemoryBudget::new(4 * 1024 * 1024, 4 * 1024 * 1024);
    let paths = vec![PathConfig {
        path_id: 0,
        kind: PathKind::DirectUdp,
        base_rtt_us: 350_000,
        initial_bw_bps: Some(12_500_000.0), // 100 Mbps -> BDP ~4.375 MiB (~3645 pkts)
        has_tcp_mux_leg: false,
    }];

    // Isolated 48 KiB tiny object (40 chunks <= 0.5 RTT, default p_clean = 1% -> R1TinyProactive!).
    let mut rng = SplitMix64(0x55aa_33cc_11ee_7799);
    let mut raw = vec![0u8; 48 * 1024 + 13];
    rng.fill_bytes(&mut raw);
    let expected_hash = blake3::hash(&raw);

    let spec = BulkObjectSpec::raw(
        0,
        raw.len() as u64,
        1200,
        ObjectDeliveryMode::IndependentFrames,
        *expected_hash.as_bytes(),
    );

    let mut sender = BulkSender::new(88, budget, paths.clone(), 1200).unwrap();
    let manifest = sender
        .add_object_bytes(spec, Bytes::from(raw.clone()))
        .unwrap();
    let mut receiver = BulkReceiver::new(88, budget, paths).unwrap();
    receiver.register_object(manifest).unwrap();

    // Drain Pass 0 data + proactive MDS parities, dropping chunks 5 and 27 in transit!
    let mut now = 0u64;
    let mut parities_sent = 0u32;
    let mut delivered = BTreeMap::new();
    for _ in 0..200 {
        if let Some(cmd) = sender.poll_transmit(now) {
            match cmd {
                TransmitCmd::SendChunk {
                    header, payload, ..
                } => {
                    if header.chunk_id != 5 && header.chunk_id != 27 {
                        receiver
                            .handle_datagram(now + 175_000, 0, &header, None, payload, false)
                            .unwrap();
                    }
                }
                TransmitCmd::SendParity {
                    header,
                    sub,
                    payload,
                    ..
                } => {
                    parities_sent += 1;
                    receiver
                        .handle_datagram(now + 175_000, 0, &header, Some(sub), payload, false)
                        .unwrap();
                }
                _ => {}
            }
            while let Some(dc) = receiver.poll_delivered() {
                delivered.insert(dc.chunk_id, dc.payload);
            }
        }
        now += 1_000;
        if receiver.is_complete() {
            break;
        }
    }

    assert!(
        parities_sent >= 2,
        "R1TinyProactive must emit proactive parities, got {parities_sent}"
    );
    assert!(
        receiver.is_complete(),
        "tiny object must finish in 0 extra RTTs via proactive MDS"
    );
    assert_eq!(receiver.stats().mds_generations_decoded, 1);
    assert_eq!(receiver.stats().mds_chunks_recovered, 2);

    let mut reassembled = Vec::with_capacity(raw.len());
    for (_, b) in delivered {
        reassembled.extend_from_slice(&b);
    }
    assert_eq!(blake3::hash(&reassembled), expected_hash);
}

#[test]
fn generation_member_varint_rejects_high_bits_outside_u32() {
    let descriptor = GenDescriptor {
        transfer_id: 1,
        object_id: 2,
        gen_id: 3,
        shard_len: 4,
        members: vec![u32::MAX],
    };
    let mut wire = descriptor.encode().to_vec();
    assert_eq!(GenDescriptor::decode(&wire).unwrap(), descriptor);
    *wire.last_mut().unwrap() |= 0x10;
    assert!(GenDescriptor::decode(&wire).is_err());
}

#[test]
fn control_frame_rejects_internal_trailing_bytes_but_allows_next_frame() {
    let msg = ControlMessage::TransferComplete { transfer_id: 7 };
    let frame = msg.encode_frame();
    let mut stream = frame.to_vec();
    stream.extend_from_slice(&frame);
    assert_eq!(
        ControlMessage::decode_frame(&stream).unwrap(),
        (msg, frame.len())
    );
    stream[..4].copy_from_slice(&6u32.to_be_bytes());
    assert!(ControlMessage::decode_frame(&stream).is_err());
}

#[test]
fn commit_must_match_registered_object_before_release() {
    let mut sender = BulkSender::new(
        1,
        MemoryBudget::new(1 << 20, 1 << 20),
        vec![PathConfig::direct_udp(0, 10_000)],
        1024,
    )
    .unwrap();
    let data = Bytes::from_static(b"abc");
    let digest = *blake3::hash(&data).as_bytes();
    sender
        .add_object_bytes(
            BulkObjectSpec::raw(2, 3, 1024, ObjectDeliveryMode::IndependentFrames, digest),
            data,
        )
        .unwrap();
    let ack = CommitAck {
        transfer_id: 1,
        object_id: 2,
        ok: true,
        bytes_committed: 3,
        verified_blake3: digest,
        e2e_mac: None,
        error_code: 0,
    };
    for bad in [
        CommitAck {
            bytes_committed: 2,
            ..ack.clone()
        },
        CommitAck {
            verified_blake3: [0; 32],
            ..ack.clone()
        },
        CommitAck {
            error_code: 1,
            ..ack.clone()
        },
        CommitAck {
            e2e_mac: Some([0; 32]),
            ..ack.clone()
        },
    ] {
        sender.handle_commit_ack(&bad);
        assert!(!sender.is_complete());
    }
    sender.handle_commit_ack(&ack);
    assert!(sender.is_complete());
}
