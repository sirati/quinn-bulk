#![forbid(unsafe_code)]

use std::cmp::{Ordering as CmpOrdering, Reverse};
use std::collections::BinaryHeap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use oxbulk_core::{BulkDatagramHeader, ControlMessage, ObjectCompression, WireDatagram};
use quinn::congestion::{Controller, ControllerFactory};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Endpoint, ServerConfig};
use quinn_bulk::{
    BULK_DATAGRAM_BUFFER_BYTES, BatchBulkSender, BulkConfig, BulkSidecarDriver, BulkSink,
    BulkTransportConfig, CcTelemetryBridge, DelayTargetMode, E2eChunkCipher, FileBulkReceiver,
    FileBulkSender, LossTolerantBbrFactory, MemoryBudget, MemoryBulkSink, MemoryBulkSource,
    PathKind, QuinnBulkError, StreamBulkSender,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::time::Instant;

// ============================================================================
// In-process lock-free async LossyUdpBridge (zero Mutex/RwLock, zero unsafe)
// ============================================================================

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

#[derive(Clone, Copy)]
struct BridgeConfig {
    seed: u64,
    c2s_loss: f64,
    s2c_loss: f64,
    one_way_delay_ms: u64,
    jitter_ms: u64,
}

struct DelayedPkt {
    due: Instant,
    seq: u64,
    from_client: bool,
    dst: SocketAddr,
    data: Vec<u8>,
}

impl PartialEq for DelayedPkt {
    fn eq(&self, other: &Self) -> bool {
        self.due == other.due && self.seq == other.seq
    }
}
impl Eq for DelayedPkt {}
impl PartialOrd for DelayedPkt {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}
impl Ord for DelayedPkt {
    fn cmp(&self, other: &Self) -> CmpOrdering {
        self.due
            .cmp(&other.due)
            .then_with(|| self.seq.cmp(&other.seq))
    }
}

struct LossyUdpBridge {
    client_facing_addr: SocketAddr,
    c2s_dropped: Arc<AtomicU64>,
    s2c_dropped: Arc<AtomicU64>,
    shutdown_tx: watch::Sender<bool>,
    blackout: Arc<std::sync::atomic::AtomicBool>,
}

impl LossyUdpBridge {
    async fn start(server_addr: SocketAddr, cfg: BridgeConfig, rate_mbps: Option<u64>) -> Self {
        let client_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let server_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let client_facing_addr = client_sock.local_addr().unwrap();

        let c2s_dropped = Arc::new(AtomicU64::new(0));
        let s2c_dropped = Arc::new(AtomicU64::new(0));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let blackout = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let blocked = Arc::clone(&blackout);
        let c2s_d = Arc::clone(&c2s_dropped);
        let s2c_d = Arc::clone(&s2c_dropped);

        tokio::spawn(async move {
            let mut rng = SplitMix64(cfg.seed);
            let mut client_peer: Option<SocketAddr> = None;
            let mut c_buf = vec![0u8; 65_536];
            let mut s_buf = vec![0u8; 65_536];
            let mut heap: BinaryHeap<Reverse<DelayedPkt>> = BinaryHeap::new();
            let mut seq = 0u64;
            let mut free = [Instant::now(); 2];
            let mut schedule = |idx: usize, bytes: usize| {
                let now = Instant::now();
                match rate_mbps {
                    None => now,
                    Some(rate) => {
                        let time = Duration::from_nanos(bytes as u64 * 8_000 / rate);
                        free[idx] = free[idx].max(now) + time;
                        free[idx]
                    }
                }
            };

            loop {
                // Flush any packets whose delivery instant has passed.
                let now = Instant::now();
                while let Some(Reverse(top)) = heap.peek() {
                    if top.due <= now {
                        let Reverse(pkt) = heap.pop().unwrap();
                        if pkt.from_client {
                            let _ = server_sock.send_to(&pkt.data, pkt.dst).await;
                        } else {
                            let _ = client_sock.send_to(&pkt.data, pkt.dst).await;
                        }
                    } else {
                        break;
                    }
                }

                let next_due = heap.peek().map(|Reverse(p)| p.due);
                let sleep_fut = async {
                    match next_due {
                        Some(d) => tokio::time::sleep_until(d).await,
                        None => std::future::pending::<()>().await,
                    }
                };

                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = sleep_fut => {}
                    res = client_sock.recv_from(&mut c_buf) => {
                        if let Ok((n, src)) = res {
                            client_peer = Some(src);
                            let departure = schedule(0, n);
                            if blocked.load(Ordering::Relaxed) || cfg.c2s_loss > 0.0 && rng.next_f64() < cfg.c2s_loss {
                                c2s_d.fetch_add(1, Ordering::Relaxed);
                            } else {
                                let jitter = if cfg.jitter_ms > 0 { rng.next_u64() % (cfg.jitter_ms + 1) } else { 0 };
                                let delay = Duration::from_millis(cfg.one_way_delay_ms + jitter);
                                if delay.is_zero() && rate_mbps.is_none() {
                                    let _ = server_sock.send_to(&c_buf[..n], server_addr).await;
                                } else {
                                    seq += 1;
                                    heap.push(Reverse(DelayedPkt {
                                        due: departure + delay,
                                        seq,
                                        from_client: true,
                                        dst: server_addr,
                                        data: c_buf[..n].to_vec(),
                                    }));
                                }
                            }
                        }
                    }
                    res = server_sock.recv_from(&mut s_buf) => {
                        if let Ok((n, _)) = res
                            && let Some(peer) = client_peer {
                                let departure = schedule(1, n);
                                if blocked.load(Ordering::Relaxed) || cfg.s2c_loss > 0.0 && rng.next_f64() < cfg.s2c_loss {
                                    s2c_d.fetch_add(1, Ordering::Relaxed);
                                } else {
                                    let jitter = if cfg.jitter_ms > 0 { rng.next_u64() % (cfg.jitter_ms + 1) } else { 0 };
                                    let delay = Duration::from_millis(cfg.one_way_delay_ms + jitter);
                                    if delay.is_zero() && rate_mbps.is_none() {
                                        let _ = client_sock.send_to(&s_buf[..n], peer).await;
                                    } else {
                                        seq += 1;
                                        heap.push(Reverse(DelayedPkt {
                                            due: departure + delay,
                                            seq,
                                            from_client: false,
                                            dst: peer,
                                            data: s_buf[..n].to_vec(),
                                        }));
                                    }
                                }
                            }
                    }
                }
            }
        });

        Self {
            client_facing_addr,
            c2s_dropped,
            s2c_dropped,
            shutdown_tx,
            blackout,
        }
    }

    fn total_dropped(&self) -> u64 {
        self.c2s_dropped.load(Ordering::Relaxed) + self.s2c_dropped.load(Ordering::Relaxed)
    }
}

impl Drop for LossyUdpBridge {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

// ============================================================================
// Self-signed TLS 1.3 + Quinn Endpoint test helper
// ============================================================================

fn build_quic_configs(
    client_transport: Arc<quinn::TransportConfig>,
    server_transport: Arc<quinn::TransportConfig>,
) -> (ClientConfig, ServerConfig) {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der.clone()).unwrap();

    let mut client_tls = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"oxssh-bulk/1".to_vec()];

    let mut server_tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    server_tls.alpn_protocols = vec![b"oxssh-bulk/1".to_vec()];

    let mut client_cfg =
        ClientConfig::new(Arc::new(QuicClientConfig::try_from(client_tls).unwrap()));
    client_cfg.transport_config(client_transport);

    let mut server_cfg =
        ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server_tls).unwrap()));
    server_cfg.transport_config(server_transport);

    (client_cfg, server_cfg)
}

async fn establish_pair(
    client_tc: BulkTransportConfig,
    server_tc: BulkTransportConfig,
    bridge_cfg: BridgeConfig,
) -> (
    Endpoint,
    Endpoint,
    quinn::Connection,
    quinn::Connection,
    Arc<CcTelemetryBridge>,
    LossyUdpBridge,
) {
    establish_shaped_pair(client_tc, server_tc, bridge_cfg, None).await
}

async fn establish_shaped_pair(
    client_tc: BulkTransportConfig,
    server_tc: BulkTransportConfig,
    bridge_cfg: BridgeConfig,
    rate_mbps: Option<u64>,
) -> (
    Endpoint,
    Endpoint,
    quinn::Connection,
    quinn::Connection,
    Arc<CcTelemetryBridge>,
    LossyUdpBridge,
) {
    let (c_tcfg, c_bridge) = client_tc.build();
    let (s_tcfg, _s_bridge) = server_tc.build();
    let (client_cfg, server_cfg) = build_quic_configs(Arc::new(c_tcfg), Arc::new(s_tcfg));

    let server_ep = Endpoint::server(server_cfg, (Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    let server_addr = server_ep.local_addr().unwrap();

    let bridge = LossyUdpBridge::start(server_addr, bridge_cfg, rate_mbps).await;

    let mut client_ep = Endpoint::client((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    client_ep.set_default_client_config(client_cfg);

    let accept_task = tokio::spawn({
        let ep = server_ep.clone();
        async move { ep.accept().await.unwrap().await.unwrap() }
    });

    let client_conn = client_ep
        .connect(bridge.client_facing_addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let server_conn = accept_task.await.unwrap();

    (
        client_ep,
        server_ep,
        client_conn,
        server_conn,
        c_bridge,
        bridge,
    )
}

// ============================================================================
// Tests
// ============================================================================

#[test]
fn transport_config_and_loss_tolerant_bbr_unit_invariants() {
    let budget = MemoryBudget::new(8 * 1024 * 1024, 8 * 1024 * 1024);
    let (tcfg, bridge) = BulkTransportConfig::new(Duration::from_millis(120), budget)
        .with_delay_target(DelayTargetMode::InteractiveCoexistence)
        .build();
    let dbg = format!("{tcfg:?}");
    assert!(dbg.contains("initial_mtu: 1200"));
    assert!(dbg.contains(&format!(
        "datagram_send_buffer_size: {BULK_DATAGRAM_BUFFER_BYTES}"
    )));
    assert!(bridge.is_delay_target_mode());

    // Direct controller test: random packet loss must NOT collapse cwnd; ECN-CE DOES mark congestion;
    // persistent congestion (blackout) freezes bw_est instead of collapsing it.
    let factory = Arc::new(LossTolerantBbrFactory::new(
        Duration::from_millis(100),
        256 * 1024,
        false,
        false,
    ));
    let tele = factory.telemetry();
    let now = std::time::Instant::now();
    let mut ctrl: Box<dyn Controller> = factory.build(now, 1200);
    let init_w = ctrl.window();
    let init_bw = tele.bw_est_bps();

    // Random non-congestive UDP drop (lost_bytes > 0, no queuing, not persistent): cwnd unchanged!
    ctrl.on_congestion_event(now + Duration::from_millis(50), now, false, 1200);
    assert_eq!(ctrl.window(), init_w);
    assert!(!tele.is_congested());

    // ECN-CE trigger (lost_bytes == 0): marks congested and trims pacing!
    ctrl.on_congestion_event(now + Duration::from_millis(60), now, false, 0);
    assert!(tele.is_congested());

    // Blackout freeze (is_persistent_congestion = true): sets blackout_frozen and preserves bw_est!
    let bw_before_bo = tele.bw_est_bps();
    ctrl.on_congestion_event(now + Duration::from_secs(2), now, true, 12_000);
    assert!(tele.is_blackout_frozen());
    assert_eq!(tele.bw_est_bps(), bw_before_bo);
    assert!(init_bw > 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quinn_zero_loss_file_stream_and_batch_identity() {
    let budget = MemoryBudget::new(8 * 1024 * 1024, 8 * 1024 * 1024);
    let (_cep, _sep, c_conn, s_conn, c_bridge, _udp) = establish_pair(
        BulkTransportConfig::new(Duration::from_millis(20), budget),
        BulkTransportConfig::new(Duration::from_millis(20), budget),
        BridgeConfig {
            seed: 1,
            c2s_loss: 0.0,
            s2c_loss: 0.0,
            one_way_delay_ms: 0,
            jitter_ms: 0,
        },
    )
    .await;

    let cfg = BulkConfig {
        budget,
        rtt_hint: Duration::from_millis(20),
        ..Default::default()
    };

    let sender_drv =
        BulkSidecarDriver::from_single(c_conn, cfg.clone()).with_cc_bridges(vec![Some(c_bridge)]);
    let recv_drv = BulkSidecarDriver::from_single(s_conn, cfg);

    // 1. Mixed compressible + random 1 MiB file transfer via FileBulkSender / FileBulkReceiver!
    let mut rng = SplitMix64(0x1020_3040_5060_7080);
    let mut file_data = vec![0u8; 1024 * 1024 + 333];
    for (i, b) in file_data[..512 * 1024].iter_mut().enumerate() {
        *b = ((i / 13) ^ (i % 19)) as u8; // compressible half
    }
    rng.fill_bytes(&mut file_data[512 * 1024..]); // incompressible half (exercises raw bypass!)
    let expected_hash = blake3::hash(&file_data);

    let tmp_dir = std::env::temp_dir();
    let pid = std::process::id();
    let src_path = tmp_dir.join(format!("quinn_bulk_src_{pid}.bin"));
    let dst_path = tmp_dir.join(format!("quinn_bulk_dst_{pid}.bin"));
    std::fs::write(&src_path, &file_data).unwrap();

    let rx_task = tokio::spawn({
        let dst = dst_path.clone();
        async move {
            let mut file_rx = FileBulkReceiver::create(&dst).unwrap();
            let stats = file_rx.receive(&recv_drv).await.unwrap();
            (stats, file_rx.verified_blake3(), recv_drv)
        }
    });

    let file_tx = FileBulkSender::open(0, &src_path).unwrap();
    let tx_stats = file_tx.send(&sender_drv, 100).await.unwrap();
    let (rx_stats, rx_hash, recv_drv) = rx_task.await.unwrap();

    assert!(!tx_stats.used_uni_fallback);
    assert_eq!(tx_stats.bytes_transferred, file_data.len() as u64);
    assert_eq!(rx_stats.ram_drops, 0);
    assert_eq!(rx_hash, Some(*expected_hash.as_bytes()));
    let got_disk = std::fs::read(&dst_path).unwrap();
    assert_eq!(blake3::hash(&got_disk), expected_hash);

    let _ = std::fs::remove_file(&src_path);
    let _ = std::fs::remove_file(&dst_path);

    // 2. Multi-object DAG BatchBulkSender + StreamBulkSender on the same sidecar connection!
    let mut d0 = vec![0u8; 120 * 1024];
    let mut d1 = vec![0u8; 180 * 1024];
    rng.fill_bytes(&mut d0);
    rng.fill_bytes(&mut d1);
    let h0 = blake3::hash(&d0);
    let h1 = blake3::hash(&d1);

    let rx_batch = tokio::spawn(async move {
        let mut sink = MemoryBulkSink::new();
        let st = recv_drv.receive_into_sink(&mut sink).await.unwrap();
        (st, sink, recv_drv)
    });

    let mut batch = BatchBulkSender::new();
    batch.push(MemoryBulkSource::new(0, Bytes::from(d0.clone())));
    batch.push(MemoryBulkSource::new(1, Bytes::from(d1.clone())).with_deps(vec![0]));
    let b_stats = batch.send(&sender_drv, 101).await.unwrap();
    let (_, sink, recv_drv) = rx_batch.await.unwrap();

    assert_eq!(b_stats.bytes_transferred, (d0.len() + d1.len()) as u64);
    assert_eq!(blake3::hash(sink.get(0).unwrap()), h0);
    assert_eq!(blake3::hash(sink.get(1).unwrap()), h1);

    // 3. StreamBulkSender over an async cursor.
    let stream_payload = vec![0x5Au8; 200 * 1024];
    let stream_hash = blake3::hash(&stream_payload);
    let rx_stream = tokio::spawn(async move {
        let mut sink = MemoryBulkSink::new();
        recv_drv.receive_into_sink(&mut sink).await.unwrap();
        sink
    });
    let stream_tx = StreamBulkSender::new(7, std::io::Cursor::new(stream_payload));
    stream_tx.send(&sender_drv, 102).await.unwrap();
    let stream_sink = rx_stream.await.unwrap();
    assert_eq!(blake3::hash(stream_sink.get(7).unwrap()), stream_hash);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quinn_5pct_loss_100ms_rtt_exact_blake3() {
    let budget = MemoryBudget::new(8 * 1024 * 1024, 8 * 1024 * 1024);
    let (_cep, _sep, c_conn, s_conn, c_bridge, udp) = establish_pair(
        BulkTransportConfig::new(Duration::from_millis(100), budget),
        BulkTransportConfig::new(Duration::from_millis(100), budget),
        BridgeConfig {
            seed: 0x5555_aaaa,
            c2s_loss: 0.05,
            s2c_loss: 0.05,
            one_way_delay_ms: 50, // 100 ms RTT
            jitter_ms: 5,
        },
    )
    .await;

    let cfg = BulkConfig {
        budget,
        rtt_hint: Duration::from_millis(100),
        // Use raw mode so random payload is exercised across ~400+ datagrams under 5% loss!
        compression: ObjectCompression::Raw,
        ..Default::default()
    };

    let sender_drv =
        BulkSidecarDriver::from_single(c_conn, cfg.clone()).with_cc_bridges(vec![Some(c_bridge)]);
    let recv_drv = BulkSidecarDriver::from_single(s_conn, cfg);

    let mut rng = SplitMix64(0x7777_8888_9999_aaaa);
    let mut payload = vec![0u8; 512 * 1024 + 91];
    rng.fill_bytes(&mut payload);
    let expected = blake3::hash(&payload);

    let rx_task = tokio::spawn(async move {
        let mut sink = MemoryBulkSink::new();
        let st = recv_drv.receive_into_sink(&mut sink).await.unwrap();
        (st, sink)
    });

    let tx_stats = sender_drv
        .send_object(200, MemoryBulkSource::new(0, Bytes::from(payload.clone())))
        .await
        .unwrap();
    let (rx_stats, sink) = rx_task.await.unwrap();

    assert!(
        udp.total_dropped() > 0,
        "expected real UDP packet drops on 5% loss link"
    );
    assert_eq!(rx_stats.ram_drops, 0, "must have ZERO RamFull drops");
    assert!(!tx_stats.used_uni_fallback);
    assert_eq!(tx_stats.bytes_transferred, payload.len() as u64);
    assert_eq!(blake3::hash(sink.get(0).unwrap()), expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quinn_tight_ram_cap_zero_ram_drops() {
    // 512 KiB strict RAM cap transferring a 1.5 MiB payload (3x RAM cap) under 3% loss + 40 ms RTT.
    let budget = MemoryBudget::new(512 * 1024, 512 * 1024);
    let (_cep, _sep, c_conn, s_conn, c_bridge, _udp) = establish_pair(
        BulkTransportConfig::new(Duration::from_millis(40), budget),
        BulkTransportConfig::new(Duration::from_millis(40), budget),
        BridgeConfig {
            seed: 0x4444_3333,
            c2s_loss: 0.03,
            s2c_loss: 0.03,
            one_way_delay_ms: 20,
            jitter_ms: 2,
        },
    )
    .await;

    let cfg = BulkConfig {
        budget,
        rtt_hint: Duration::from_millis(40),
        compression: ObjectCompression::Raw,
        ..Default::default()
    };

    let sender_drv =
        BulkSidecarDriver::from_single(c_conn, cfg.clone()).with_cc_bridges(vec![Some(c_bridge)]);
    let recv_drv = BulkSidecarDriver::from_single(s_conn, cfg);

    let mut rng = SplitMix64(0x1357_2468_ace0_bdf1);
    let mut payload = vec![0u8; 1536 * 1024 + 17];
    rng.fill_bytes(&mut payload);
    let expected = blake3::hash(&payload);

    let rx_task = tokio::spawn(async move {
        let mut sink = MemoryBulkSink::new();
        let st = recv_drv.receive_into_sink(&mut sink).await.unwrap();
        (st, sink)
    });

    let tx_stats = sender_drv
        .send_object(300, MemoryBulkSource::new(0, Bytes::from(payload)))
        .await
        .unwrap();
    let (rx_stats, sink) = rx_task.await.unwrap();

    assert_eq!(
        rx_stats.ram_drops, 0,
        "tight RAM transfer must incur ZERO RamFull drops"
    );
    assert_eq!(tx_stats.bytes_transferred, 1536 * 1024 + 17);
    assert_eq!(blake3::hash(sink.get(0).unwrap()), expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quinn_e2e_encrypt_then_code_and_tamper_detection() {
    let budget = MemoryBudget::new(4 * 1024 * 1024, 4 * 1024 * 1024);
    let exporter_secret = b"tls-exporter-secret-ac-session-0123456789abcdef";

    // Part 1: Authentic E2E Encrypt-then-Code over real QUIC with 3% loss succeeds!
    let (_cep, _sep, c_conn, s_conn, _c_bridge, _udp) = establish_pair(
        BulkTransportConfig::new(Duration::from_millis(30), budget),
        BulkTransportConfig::new(Duration::from_millis(30), budget),
        BridgeConfig {
            seed: 0xabcd_ef01,
            c2s_loss: 0.03,
            s2c_loss: 0.03,
            one_way_delay_ms: 15,
            jitter_ms: 2,
        },
    )
    .await;

    let cipher_a = Arc::new(E2eChunkCipher::from_exporter_secret(exporter_secret, 400));
    let cipher_c = Arc::new(E2eChunkCipher::from_exporter_secret(exporter_secret, 400));

    let cfg = BulkConfig {
        budget,
        rtt_hint: Duration::from_millis(30),
        ..Default::default()
    };

    let sender_drv = BulkSidecarDriver::from_single(c_conn, cfg.clone()).with_e2e_cipher(cipher_a);
    let recv_drv = BulkSidecarDriver::from_single(s_conn, cfg.clone()).with_e2e_cipher(cipher_c);

    let mut rng = SplitMix64(0x9876_5432_10fe_dcba);
    let mut payload = vec![0u8; 320 * 1024];
    rng.fill_bytes(&mut payload);
    let expected = blake3::hash(&payload);

    let rx_task = tokio::spawn(async move {
        let mut sink = MemoryBulkSink::new();
        let st = recv_drv.receive_into_sink(&mut sink).await.unwrap();
        (st, sink)
    });

    sender_drv
        .send_object(400, MemoryBulkSource::new(0, Bytes::from(payload.clone())))
        .await
        .unwrap();
    let (_, sink) = rx_task.await.unwrap();
    assert_eq!(blake3::hash(sink.get(0).unwrap()), expected);

    let retry = sender_drv
        .clone()
        .send_object(
            400,
            MemoryBulkSource::new(0, Bytes::from_static(b"changed")),
        )
        .await;
    assert!(matches!(retry, Err(QuinnBulkError::Crypto(_))));

    // Part 2: Compromised relay flips 1 bit in an encrypted chunk on real QUIC -> receiver catches AEAD tamper!
    let (_cep2, _sep2, c_conn2, s_conn2, _, _udp2) = establish_pair(
        BulkTransportConfig::new(Duration::from_millis(10), budget),
        BulkTransportConfig::new(Duration::from_millis(10), budget),
        BridgeConfig {
            seed: 2,
            c2s_loss: 0.0,
            s2c_loss: 0.0,
            one_way_delay_ms: 0,
            jitter_ms: 0,
        },
    )
    .await;

    let cipher_tx = Arc::new(E2eChunkCipher::from_exporter_secret(exporter_secret, 402));
    let cipher_rx = Arc::new(E2eChunkCipher::from_exporter_secret(exporter_secret, 402));

    // Direct unit check on AAD/nonce/tag tamper & CommitAck MAC forgery.
    let ct = cipher_tx
        .encrypt_chunk(1, 0, 16, 0x10, b"0123456789abcdef")
        .unwrap();
    assert!(cipher_rx.decrypt_chunk(1, 0, 15, 0x10, &ct).is_err());
    assert!(cipher_rx.decrypt_chunk(1, 0, 16, 0x11, &ct).is_err());
    assert!(cipher_rx.decrypt_chunk(1, 1, 16, 0x10, &ct).is_err());
    let mut tampered = ct.to_vec();
    tampered[0] ^= 0x01;
    assert!(matches!(
        cipher_rx.decrypt_chunk(1, 0, 16, 0x10, &tampered),
        Err(QuinnBulkError::Crypto(_))
    ));
    let mut bad_mac = cipher_rx.compute_commit_mac(0, expected.as_bytes(), 320 * 1024);
    bad_mac[0] ^= 0x80;
    assert!(!cipher_tx.verify_commit_mac(0, expected.as_bytes(), 320 * 1024, &bad_mac));

    // Keep the live transfer independent from the direct cipher checks above.
    let cipher_tx = E2eChunkCipher::from_exporter_secret(exporter_secret, 401);
    let cipher_rx = Arc::new(E2eChunkCipher::from_exporter_secret(exporter_secret, 401));
    // Live QUIC connection test: compromised sender/relay sends valid manifest + 1-bit flipped ciphertext datagram!
    let rx_tamper = tokio::spawn({
        let recv_drv2 = BulkSidecarDriver::from_single(s_conn2, cfg).with_e2e_cipher(cipher_rx);
        async move {
            let mut sink = MemoryBulkSink::new();
            recv_drv2.receive_into_sink(&mut sink).await
        }
    });

    let (mut ctrl_tx, _ctrl_rx) = c_conn2.open_bi().await.unwrap();
    let plain = b"secret-plaintext-for-tamper-test";
    let frame_hash = *blake3::hash(plain).as_bytes();
    let manifest = oxbulk_core::ObjectManifest {
        transfer_id: 401,
        object_id: 0,
        base_linear_cid: 0,
        total_raw_bytes: plain.len() as u64,
        total_wire_bytes: plain.len() as u64,
        chunk_size: 1024,
        total_chunks: 1,
        frame_chunks: 1,
        compression: ObjectCompression::Raw,
        delivery_mode: oxbulk_core::ObjectDeliveryMode::IndependentFrames,
        e2e_encrypted: true,
        priority: 0,
        deps: Vec::new(),
        blake3_hash: frame_hash,
        frames: vec![oxbulk_core::FrameMeta {
            raw_offset: 0,
            raw_len: plain.len() as u32,
            wire_len: plain.len() as u32,
            start_chunk: 0,
            chunk_count: 1,
            is_compressed: false,
            frame_blake3: frame_hash,
        }],
    };
    let init_frame = ControlMessage::TransferInit {
        transfer_id: 401,
        object_count: 1,
        max_rx_ram_bytes: 4 * 1024 * 1024,
        chunk_size: 1024,
        e2e_encrypted: true,
        use_uni_fallback: false,
    }
    .encode_frame();
    ctrl_tx.write_all(&init_frame).await.unwrap();
    ctrl_tx
        .write_all(&ControlMessage::ObjectManifest(manifest).encode_frame())
        .await
        .unwrap();

    let mut evil_ct = BytesMut::from(
        cipher_tx
            .encrypt_chunk(
                0,
                0,
                plain.len() as u32,
                oxbulk_core::FLAG_IS_E2E_ENCRYPTED,
                plain,
            )
            .unwrap()
            .as_ref(),
    );
    evil_ct[5] ^= 0x04; // Compromised relay flips 1 bit!
    let evil_pkt = WireDatagram::Data {
        header: BulkDatagramHeader {
            transfer_id: 401,
            object_id: 0,
            chunk_id: 0,
            path_tx_seq: 1,
            send_time_us: 1000,
            flags: oxbulk_core::FLAG_IS_E2E_ENCRYPTED,
            gen_id: 0,
            reserved: 0,
        },
        payload: evil_ct.freeze(),
    }
    .encode();
    c_conn2.send_datagram_wait(evil_pkt).await.unwrap();

    let rx_res = rx_tamper.await.unwrap();
    assert!(
        matches!(rx_res, Err(QuinnBulkError::Crypto(_))),
        "expected Crypto AEAD rejection on 1-bit relay tamper, got {rx_res:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quinn_datagrams_disabled_uni_stream_fallback() {
    let budget = MemoryBudget::new(4 * 1024 * 1024, 4 * 1024 * 1024);
    // Peer disables QUIC DATAGRAMs -> driver must automatically fall back to K = 4 uni streams!
    let (_cep, _sep, c_conn, s_conn, _, _udp) = establish_pair(
        BulkTransportConfig::new(Duration::from_millis(30), budget),
        BulkTransportConfig::new(Duration::from_millis(30), budget).with_datagrams_disabled(),
        BridgeConfig {
            seed: 0x2468_1357,
            c2s_loss: 0.02,
            s2c_loss: 0.02,
            one_way_delay_ms: 15,
            jitter_ms: 2,
        },
    )
    .await;

    assert!(c_conn.max_datagram_size().is_none());

    let cfg = BulkConfig {
        budget,
        fallback_uni_streams: 4,
        ..Default::default()
    };

    let sender_drv = BulkSidecarDriver::from_single(c_conn, cfg.clone());
    let recv_drv = BulkSidecarDriver::from_single(s_conn, cfg);
    assert!(sender_drv.will_use_uni_fallback());
    assert!(!sender_drv.supports_pipeline());
    assert_eq!(sender_drv.pipeline(4).pipeline_depth(), 1);

    let mut rng = SplitMix64(0xdead_c0de_cafe_1234);
    let mut payload = vec![0u8; 512 * 1024 + 511];
    rng.fill_bytes(&mut payload);
    let expected = blake3::hash(&payload);

    let rx_task = tokio::spawn(async move {
        let mut sink = MemoryBulkSink::new();
        let st = recv_drv.receive_into_sink(&mut sink).await.unwrap();
        (st, sink)
    });

    let tx_stats = sender_drv
        .send_object(500, MemoryBulkSource::new(0, Bytes::from(payload)))
        .await
        .unwrap();
    let (rx_stats, sink) = rx_task.await.unwrap();

    assert!(tx_stats.used_uni_fallback);
    assert!(rx_stats.used_uni_fallback);
    assert_eq!(blake3::hash(sink.get(0).unwrap()), expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quinn_multipath_two_sibling_connections() {
    let budget = MemoryBudget::new(8 * 1024 * 1024, 8 * 1024 * 1024);

    // Path 0: 20 ms RTT, 1% loss. Path 1: 80 ms RTT, 3% loss.
    let (_c0, _s0, cc0, sc0, b0, _u0) = establish_pair(
        BulkTransportConfig::new(Duration::from_millis(20), budget),
        BulkTransportConfig::new(Duration::from_millis(20), budget),
        BridgeConfig {
            seed: 101,
            c2s_loss: 0.01,
            s2c_loss: 0.01,
            one_way_delay_ms: 10,
            jitter_ms: 2,
        },
    )
    .await;

    let (_c1, _s1, cc1, sc1, b1, _u1) = establish_pair(
        BulkTransportConfig::new(Duration::from_millis(80), budget)
            .with_path_kind(PathKind::DirectUdp),
        BulkTransportConfig::new(Duration::from_millis(80), budget)
            .with_path_kind(PathKind::DirectUdp),
        BridgeConfig {
            seed: 202,
            c2s_loss: 0.03,
            s2c_loss: 0.03,
            one_way_delay_ms: 40,
            jitter_ms: 4,
        },
    )
    .await;

    let cfg = BulkConfig {
        budget,
        compression: ObjectCompression::Raw,
        rtt_hint: Duration::from_millis(20),
        ..Default::default()
    };

    let sender_drv = BulkSidecarDriver::new(vec![cc0, cc1], cfg.clone())
        .unwrap()
        .with_cc_bridges(vec![Some(b0), Some(b1)]);
    let recv_drv = BulkSidecarDriver::new(vec![sc0, sc1], cfg).unwrap();

    let mut rng = SplitMix64(0xface_b00c_dead_beef);
    let mut payload = vec![0u8; 768 * 1024 + 77];
    rng.fill_bytes(&mut payload);
    let expected = blake3::hash(&payload);

    let rx_task = tokio::spawn(async move {
        let mut sink = MemoryBulkSink::new();
        let st = recv_drv.receive_into_sink(&mut sink).await.unwrap();
        (st, sink)
    });

    let tx_stats = sender_drv
        .send_object(600, MemoryBulkSource::new(0, Bytes::from(payload)))
        .await
        .unwrap();
    let (rx_stats, sink) = rx_task.await.unwrap();

    assert!(!tx_stats.used_uni_fallback);
    assert_eq!(rx_stats.ram_drops, 0);
    assert_eq!(blake3::hash(sink.get(0).unwrap()), expected);
}

/// Reproduce the long-haul path and bidirectional outage with real Quinn
/// endpoints. Run explicitly so CI does not depend on host scheduling.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "WAN benchmark with two-second outage"]
async fn quinn_350ms_wan_blackout_benchmark() {
    let budget = MemoryBudget::new(4 << 20, 4 << 20);
    let rtt = Duration::from_millis(350);
    let (_cep, _sep, c, s, bridge, udp) = establish_pair(
        BulkTransportConfig::new(rtt, budget),
        BulkTransportConfig::new(rtt, budget),
        BridgeConfig {
            seed: 163170,
            c2s_loss: 0.05,
            s2c_loss: 0.05,
            one_way_delay_ms: 175,
            jitter_ms: 5,
        },
    )
    .await;
    let cfg = BulkConfig {
        budget,
        rtt_hint: rtt,
        compression: ObjectCompression::Raw,
        ..Default::default()
    };
    let tx = BulkSidecarDriver::from_single(c, cfg.clone()).with_cc_bridges(vec![Some(bridge)]);
    let rx = BulkSidecarDriver::from_single(s, cfg);
    let mut payload = vec![0; 8 * 1024 * 1024 + 39];
    SplitMix64(123).fill_bytes(&mut payload);
    let hash = blake3::hash(&payload);
    let mut sink = MemoryBulkSink::new();
    let outage = async {
        tokio::time::sleep(Duration::from_millis(600)).await;
        let before = udp.total_dropped();
        udp.blackout.store(true, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_secs(2)).await;
        udp.blackout.store(false, Ordering::Relaxed);
        assert!(udp.total_dropped() > before);
    };
    let (sent, received, ()) = tokio::time::timeout(Duration::from_secs(120), async {
        tokio::join!(
            tx.send_object(7, MemoryBulkSource::new(0, payload)),
            rx.receive_into_sink(&mut sink),
            outage
        )
    })
    .await
    .expect("transfer failed to converge");
    let (sent, received) = (sent.unwrap(), received.unwrap());
    eprintln!(
        "WAN benchmark: sender {sent:?}, receiver {received:?}, UDP drops {}",
        udp.total_dropped()
    );
    assert_eq!(received.ram_drops, 0);
    assert_eq!(blake3::hash(sink.get(0).unwrap()), hash);
}

/// Approximate repeated SFTP read-ahead windows on one long-haul sidecar.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "WAN throughput benchmark"]
async fn quinn_350ms_repeated_windows() {
    run_windows(0.0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "WAN throughput benchmark with 5% loss"]
async fn quinn_350ms_lossy_windows() {
    run_windows(0.05).await;
}

async fn run_windows(loss: f64) {
    let budget = MemoryBudget::default();
    let rtt = Duration::from_millis(350);
    let (_cep, _sep, c, s, bridge, udp) = establish_pair(
        BulkTransportConfig::new(rtt, budget),
        BulkTransportConfig::new(rtt, budget),
        BridgeConfig {
            seed: 163170,
            c2s_loss: loss,
            s2c_loss: loss,
            one_way_delay_ms: 175,
            jitter_ms: 5,
        },
    )
    .await;
    let cfg = BulkConfig {
        budget,
        rtt_hint: rtt,
        compression: ObjectCompression::Raw,
        ..Default::default()
    };
    let tx = BulkSidecarDriver::from_single(c, cfg.clone()).with_cc_bridges(vec![Some(bridge)]);
    let rx = BulkSidecarDriver::from_single(s, cfg);
    let mut payload = vec![0; 4 * 1024 * 1024];
    SplitMix64(123).fill_bytes(&mut payload);
    let hash = blake3::hash(&payload);
    let payload = Bytes::from(payload);
    let start = Instant::now();
    for id in 1..=4 {
        let mut sink = MemoryBulkSink::new();
        let (sent, received) = tokio::time::timeout(Duration::from_secs(60), async {
            tokio::join!(
                tx.send_object(id, MemoryBulkSource::new(0, payload.clone())),
                rx.receive_into_sink(&mut sink)
            )
        })
        .await
        .expect("transfer failed to converge");
        let (sent, received) = (sent.unwrap(), received.unwrap());
        eprintln!(
            "4 MiB window {id}: sender {sent:?}, receiver {received:?}, UDP drops {}",
            udp.total_dropped()
        );
        assert_eq!(received.ram_drops, 0);
        assert_eq!(blake3::hash(sink.get(0).unwrap()), hash);
    }
    eprintln!(
        "16 MiB {loss:.2} loss goodput {:.2} Mbps",
        (16 << 20) as f64 * 8e-6 / start.elapsed().as_secs_f64()
    );
}

#[tokio::test]
async fn trusted_relay_tag_failure_falls_back_to_original_connection() {
    let pair = || {
        let config =
            || BulkTransportConfig::new(Duration::from_millis(12), MemoryBudget::default());
        establish_pair(
            config(),
            config(),
            BridgeConfig {
                seed: 35,
                c2s_loss: 0.0,
                s2c_loss: 0.0,
                one_way_delay_ms: 2,
                jitter_ms: 0,
            },
        )
    };
    let (_ac1, _ac2, a, c, _cc, _ac) = pair().await;
    let (_ab1, _ab2, ab, ba, _abcc, _ab) = pair().await;
    let (_bc1, _bc2, bc, cb, _bccc, _bc) = pair().await;
    let config = BulkConfig {
        rtt_hint: Duration::from_millis(15),
        compression: ObjectCompression::Raw,
        ..BulkConfig::default()
    };
    let sender = BulkSidecarDriver::from_single(a, config.clone()).with_custody_leg(ab);
    let receiver = BulkSidecarDriver::from_single(c, config).with_custody_leg(cb);
    let mut sink = MemoryBulkSink::new();
    let data = vec![42; 96 * 1024];
    let corrupt = async {
        let raw = ba.read_datagram().await.unwrap();
        assert_eq!(raw[0], 0xc1);
        let mut pkt = raw[5..].to_vec();
        let last = pkt.last_mut().unwrap();
        *last ^= 1;
        bc.send_datagram(pkt.into()).unwrap();
        let _ = bc.closed().await;
        ba.close(1u32.into(), b"faulty relay");
    };
    let (sent, received, ()) = tokio::time::timeout(Duration::from_secs(8), async {
        tokio::join!(
            sender.send_object(32, MemoryBulkSource::new(77, data.clone())),
            receiver.receive_into_sink(&mut sink),
            corrupt
        )
    })
    .await
    .expect("relay failure cannot stall end-to-end repairs");
    sent.unwrap();
    received.unwrap();
    assert_eq!(sink.get(77), Some(data.as_slice()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn pipelined_transfers_do_not_wait_for_prior_commits() {
    let budget = MemoryBudget::new(4 << 20, 4 << 20);
    let tc = BulkTransportConfig::new(Duration::from_millis(32), budget);
    let (_cep, _sep, c, s, _bridge, udp) = establish_pair(
        tc.clone(),
        tc,
        BridgeConfig {
            seed: 3199,
            c2s_loss: 0.03,
            s2c_loss: 0.03,
            one_way_delay_ms: 15,
            jitter_ms: 2,
        },
    )
    .await;
    let config = BulkConfig {
        budget,
        compression: ObjectCompression::Raw,
        ..Default::default()
    };
    // A cancelled, partial control stream must not terminate the router.
    let (mut partial, _) = c.open_bi().await.unwrap();
    partial.write_all(&[0, 0]).await.unwrap();
    partial.finish().unwrap();
    let a = BulkSidecarDriver::from_single(c, config.clone()).pipeline(4);
    let b = BulkSidecarDriver::from_single(s, config).pipeline(4);
    assert_eq!(a.pipeline_depth(), 4);
    assert_eq!(b.memory_budget().max_rx_bytes, 1 << 20);
    let source = |id| MemoryBulkSource::new(id, vec![id as u8; 170_000 + id as usize]);
    tokio::time::timeout(Duration::from_secs(12), async {
        // Leave the first reliable stream and its early datagrams unclaimed.
        // Another transfer must commit before we even begin receiving the first.
        let first = a.send_object(7, source(7));
        tokio::pin!(first);
        tokio::select! {
            result = &mut first => panic!("unexpected early commit: {result:?}"),
            _ = tokio::time::sleep(Duration::from_millis(90)) => {}
        }
        let mut second = MemoryBulkSink::new();
        let mut reverse = MemoryBulkSink::new();
        let others = async {
            tokio::try_join!(
                b.receive_transfer_into_sink(8, &mut second),
                a.send_object(8, source(8)),
                b.send_object(9, source(9)),
                a.receive_transfer_into_sink(9, &mut reverse),
            )
            .unwrap();
        };
        tokio::select! {
            result = &mut first => panic!("first overtook receiver: {result:?}"),
            () = others => {}
        }
        assert_eq!(second.get(8).unwrap(), vec![8; 170_008]);
        assert_eq!(reverse.get(9).unwrap(), vec![9; 170_009]);
        let mut delayed = MemoryBulkSink::new();
        tokio::try_join!(first, b.receive_transfer_into_sink(7, &mut delayed)).unwrap();
        assert_eq!(delayed.get(7).unwrap(), vec![7; 170_007]);
        assert!(udp.total_dropped() > 0);

        // Cancel an unfulfilled request and immediately reuse all four credits.
        let mut cancelled = MemoryBulkSink::new();
        assert!(
            tokio::time::timeout(
                Duration::from_millis(10),
                b.receive_transfer_into_sink(10, &mut cancelled),
            )
            .await
            .is_err()
        );
        let mut tasks = tokio::task::JoinSet::new();
        for id in 11..15 {
            let tx = a.clone();
            let rx = b.clone();
            tasks.spawn(async move {
                let mut sink = MemoryBulkSink::new();
                tokio::try_join!(
                    tx.send_object(id, source(id)),
                    rx.receive_transfer_into_sink(id, &mut sink),
                )
                .unwrap();
                assert_eq!(sink.get(id).unwrap(), vec![id as u8; 170_000 + id as usize]);
            });
        }
        while let Some(done) = tasks.join_next().await {
            done.unwrap();
        }
    })
    .await
    .expect("pipelined transfer deadlocked");
}

/// SFTP-like bounded pipelined transfers over one sidecar. Measures the sender
/// and receiver together, including all hash verification and commit ACKs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "WAN benchmark with overlapping half-MiB transfers"]
async fn quinn_350ms_four_lane_upload() {
    run_pipeline(4, 512 * 1024).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "WAN benchmark with overlapping 1 MiB transfers"]
async fn quinn_350ms_eight_lane_upload() {
    run_pipeline(8, 1024 * 1024).await;
}

async fn run_pipeline(lanes: u32, chunk: usize) {
    let budget = MemoryBudget::default();
    let rtt = Duration::from_millis(350);
    let tc = BulkTransportConfig::new(rtt, budget);
    let (_cep, _sep, c, s, bridge, udp) = establish_shaped_pair(
        tc.clone(),
        tc,
        BridgeConfig {
            seed: 163170,
            c2s_loss: 0.05,
            s2c_loss: 0.05,
            one_way_delay_ms: 175,
            jitter_ms: 5,
        },
        Some(100),
    )
    .await;
    let cfg = BulkConfig {
        budget,
        rtt_hint: rtt,
        compression: ObjectCompression::Raw,
        ..Default::default()
    };
    let tx = BulkSidecarDriver::from_single(c, cfg.clone())
        .with_cc_bridges(vec![Some(bridge.clone())])
        .pipeline(lanes as usize);
    let rx = BulkSidecarDriver::from_single(s, cfg).pipeline(lanes as usize);
    let mut tasks = tokio::task::JoinSet::new();
    let start = Instant::now();
    for lane in 0..lanes {
        let tx = tx.clone();
        let rx = rx.clone();
        tasks.spawn(async move {
            for id in (1 + lane..=32).step_by(lanes as usize) {
                let mut payload = vec![0; chunk];
                SplitMix64(id as u64).fill_bytes(&mut payload);
                let hash = blake3::hash(&payload);
                let mut sink = MemoryBulkSink::new();
                let (sent, received) = tokio::time::timeout(Duration::from_secs(30), async {
                    tokio::try_join!(
                        tx.send_object(id, MemoryBulkSource::new(id, payload)),
                        rx.receive_transfer_into_sink(id, &mut sink)
                    )
                })
                .await
                .unwrap()
                .unwrap();
                eprintln!(
                    "window {id} {:?}, {} retx {} parities",
                    sent.elapsed, sent.retransmits, sent.mds_parities_sent
                );
                assert_eq!(received.ram_drops, 0);
                assert_eq!(blake3::hash(sink.get(id).unwrap()), hash);
            }
        });
    }
    while let Some(done) = tasks.join_next().await {
        done.unwrap();
    }
    eprintln!(
        "{lanes} lanes pipelined goodput {:.2} Mbps, UDP drops {}, CC {:?}",
        (chunk * 32) as f64 * 8e-6 / start.elapsed().as_secs_f64(),
        udp.total_dropped(),
        bridge.snapshot(),
    );
}

#[test]
fn memory_sink_limits_sparse_growth_across_objects() {
    let mut sink = MemoryBulkSink::with_byte_limit(5);
    assert!(sink.write_at(1, 1 << 40, b"x").is_err());
    assert!(sink.get(1).is_none());
    sink.write_at(1, 3, b"d").unwrap();
    sink.write_at(1, 0, b"abc").unwrap();
    sink.write_at(2, 0, b"x").unwrap();
    assert!(sink.write_at(2, 1, b"y").is_err());
    let hash = sink.verify_blake3(1).unwrap().unwrap();
    assert!(sink.finish_object(1, [0; 32], 4).is_err());
    sink.finish_object(1, hash, 4).unwrap();
    assert!(sink.finish_object(1, hash, 4).is_err());
    assert!(sink.write_at(1, 0, b"z").is_err());
    assert_eq!(sink.get(1).unwrap(), b"abcd");
}

#[test]
fn file_sink_rejects_mixed_objects_and_post_commit_writes() {
    let dir = tempfile::tempdir().unwrap();
    let mut sink = FileBulkReceiver::create(dir.path().join("received")).unwrap();
    sink.write_at(1, 0, b"abc").unwrap();
    assert!(sink.write_at(2, 0, b"xyz").is_err());
    let hash = sink.verify_blake3(1).unwrap().unwrap();
    assert!(sink.finish_object(1, hash, 2).is_err());
    assert!(sink.finish_object(1, [0; 32], 3).is_err());
    assert_eq!(sink.verified_blake3(), None);
    sink.finish_object(1, hash, 3).unwrap();
    assert!(sink.write_at(1, 0, b"xyz").is_err());
    assert_eq!(std::fs::read(sink.path()).unwrap(), b"abc");
}

#[tokio::test]
async fn unverifiable_sink_never_commits_or_acknowledges() {
    struct Unverified;
    impl BulkSink for Unverified {
        fn write_at(&mut self, _: u32, _: u64, _: &[u8]) -> std::io::Result<()> {
            Ok(())
        }
        fn finish_object(&mut self, _: u32, _: [u8; 32], _: u64) -> std::io::Result<()> {
            panic!("unverified object committed")
        }
    }

    let budget = MemoryBudget::new(4 << 20, 4 << 20);
    let tc = BulkTransportConfig::new(Duration::from_millis(10), budget);
    let (_cep, _sep, c, s, _bridge, _udp) = establish_pair(
        tc.clone(),
        tc,
        BridgeConfig {
            seed: 33,
            c2s_loss: 0.0,
            s2c_loss: 0.0,
            one_way_delay_ms: 0,
            jitter_ms: 0,
        },
    )
    .await;
    let sender = BulkSidecarDriver::from_single(c, BulkConfig::default());
    let receiver = BulkSidecarDriver::from_single(s, BulkConfig::default());
    for id in 0..=1 {
        let mut sink = Unverified;
        let (sent, received) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(
                sender.send_object(id, MemoryBulkSource::new(1, vec![1; id as usize])),
                receiver.receive_into_sink(&mut sink),
            )
        })
        .await
        .unwrap();
        assert!(sent.is_err());
        assert!(
            matches!(received, Err(QuinnBulkError::Protocol(reason)) if reason.contains("sink did not verify"))
        );
    }
}
