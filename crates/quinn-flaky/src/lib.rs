#![cfg_attr(feature = "runtime", doc = include_str!("../README.md"))]
#![cfg_attr(
    not(feature = "runtime"),
    doc = "UDP redundancy framing, loss estimates and duplicate filtering. Enable the runtime feature for Quinn sockets."
)]
#![forbid(unsafe_code)]
pub mod redundancy;
pub const MAX_REDUNDANCY_FACTOR: u8 = 3;

/// Live network flakiness & adaptive redundancy telemetry snapshot.
#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct FlakyMetrics {
    pub raw_loss_rate: f64,
    pub quic_loss_rate: f64,
    pub srtt_ms: f64,
    pub redundancy_factor: u8,
    pub packets_sent: u64,
    pub duplicates_sent: u64,
    pub duplicates_dropped_rx: u64,
}

impl Default for FlakyMetrics {
    fn default() -> Self {
        Self {
            raw_loss_rate: 0.0,
            quic_loss_rate: 0.0,
            srtt_ms: 0.0,
            redundancy_factor: 1,
            packets_sent: 0,
            duplicates_sent: 0,
            duplicates_dropped_rx: 0,
        }
    }
}

#[cfg(feature = "runtime")]
pub mod loss_sim;
#[cfg(feature = "runtime")]
pub mod monitor;
#[cfg(feature = "runtime")]
pub mod socket;
#[cfg(feature = "runtime")]
pub mod transport_config;

#[cfg(feature = "runtime")]
pub use loss_sim::{LossSimConfig, LossSimStats, LossyUdpBridge};
#[cfg(feature = "runtime")]
pub use monitor::{
    DEFAULT_LOSS_FEEDER_INTERVAL, bind_migration_udp_socket, migrate_adaptive_endpoint,
    rebind_endpoint_for_migration, rebind_endpoint_with_redundancy, spawn_quinn_loss_feeder,
    spawn_quinn_loss_feeder_with_interval,
};
#[cfg(feature = "runtime")]
pub use socket::{
    AdaptiveRedundancySocket, AtomicBulkDcidTable, AtomicDedupWindow, BULK_DCID_TABLE_CAPACITY,
    BULK_PKT_2X_LOSS_PPM, BULK_PKT_3X_LOSS_PPM, DEFAULT_DEDUP_WINDOW_SIZE,
    DEFAULT_PEER_TABLE_CAPACITY, DEFAULT_RTT_SIZE_THRESHOLD, DEFAULT_TELEMETRY_CAPACITY,
    LOSS_SCALE_MAX_BYTES, LOSS_SCALE_MIN_BYTES, RedundancyConfig, TINY_PKT_2X_LOSS_PPM,
    TINY_PKT_3X_LOSS_PPM, is_rtt_sensitive_datagram, redundancy_copies_for_packet,
    size_scaled_loss_thresholds_ppm,
};
#[cfg(feature = "runtime")]
pub use transport_config::{
    FLAKY_CONN_RECEIVE_WINDOW, FLAKY_DATAGRAM_BUFFER_SIZE, FLAKY_MTU_UPPER_BOUND,
    FLAKY_SEND_WINDOW, FLAKY_STREAM_RECEIVE_WINDOW, build_client_config, build_server_config,
    flaky_endpoint_config, flaky_transport_config,
};

#[cfg(all(test, feature = "runtime"))]
mod integration_tests {
    use std::collections::HashSet;
    use std::future::poll_fn;
    use std::io::IoSliceMut;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::time::Duration;

    use quinn::udp::{RecvMeta, Transmit};
    use quinn::{AsyncUdpSocket, Endpoint, TokioRuntime};
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    use super::*;

    fn generate_test_tls_configs() -> (rustls::ClientConfig, rustls::ServerConfig) {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der.clone()).unwrap();

        let mut client_tls = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_tls.alpn_protocols = vec![b"quinn-flaky-test".to_vec()];

        let mut server_tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        server_tls.alpn_protocols = vec![b"quinn-flaky-test".to_vec()];

        (client_tls, server_tls)
    }

    async fn send_async(sock: &Arc<AdaptiveRedundancySocket>, transmit: &Transmit<'_>) {
        let mut poller = Arc::clone(sock).create_io_poller();
        loop {
            match sock.try_send(transmit) {
                Ok(()) => return,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    poll_fn(|cx| poller.as_mut().poll_writable(cx))
                        .await
                        .expect("poll_writable");
                }
                Err(e) => panic!("unexpected try_send error: {e}"),
            }
        }
    }

    async fn recv_with_timeout(
        sock: &AdaptiveRedundancySocket,
        timeout: Duration,
    ) -> Option<(Vec<u8>, RecvMeta)> {
        let mut storage = vec![0u8; 4096];
        let mut metas = [RecvMeta::default(); 1];
        let fut = poll_fn(|cx| {
            let mut iovs = [IoSliceMut::new(&mut storage)];
            sock.poll_recv(cx, &mut iovs, &mut metas)
        });
        match tokio::time::timeout(timeout, fut).await {
            Ok(Ok(n)) if n >= 1 => Some((storage[..metas[0].len].to_vec(), metas[0])),
            _ => None,
        }
    }

    #[tokio::test]
    async fn adaptive_socket_scales_under_15_percent_loss_and_slashes_effective_loss() {
        // Server and client raw-datagram test over LossyUdpBridge at 15% loss.
        let server_sock = AdaptiveRedundancySocket::bind(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            RedundancyConfig::server(),
        )
        .unwrap();
        let server_addr = server_sock.local_addr().unwrap();

        let bridge = LossyUdpBridge::start(server_addr, LossSimConfig::symmetric(0.15, 2026))
            .await
            .unwrap();

        let client_sock = AdaptiveRedundancySocket::bind(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            RedundancyConfig::client(),
        )
        .unwrap();

        // Phase 1: Exchange 120 small packets in both directions so both sides' wire-loss
        // estimators observe ~15% loss and scale redundancy_factor up to 2x / 3x!
        let server_clone = Arc::clone(&server_sock);
        let bridge_server_peer_task = tokio::spawn(async move {
            let mut seen_ids = HashSet::new();
            let mut duplicates_reached_app = 0usize;
            while let Some((payload, meta)) =
                recv_with_timeout(&server_clone, Duration::from_millis(250)).await
            {
                assert_eq!(payload.len(), 32);
                let id = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
                if !seen_ids.insert(id) {
                    duplicates_reached_app += 1;
                }
                // Echo back so the client also receives wrapped headers over the 15% lossy link.
                send_async(
                    &server_clone,
                    &Transmit {
                        destination: meta.addr,
                        ecn: None,
                        contents: &payload,
                        segment_size: None,
                        src_ip: None,
                    },
                )
                .await;
            }
            (seen_ids, duplicates_reached_app)
        });

        // Drain client RX concurrently so client Telemetry Actor observes server->client loss.
        let client_rx_clone = Arc::clone(&client_sock);
        let client_rx_task = tokio::spawn(async move {
            let mut seen = HashSet::new();
            let mut dups = 0usize;
            while let Some((payload, _meta)) =
                recv_with_timeout(&client_rx_clone, Duration::from_millis(250)).await
            {
                let id = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
                if !seen.insert(id) {
                    dups += 1;
                }
            }
            (seen, dups)
        });

        // Warm-up phase (first 160 packets at 1ms pacing so Telemetry Actor escalates cleanly).
        for id in 0..160u32 {
            let mut payload = [0x40u8; 32];
            payload[1..5].copy_from_slice(&id.to_be_bytes());
            send_async(
                &client_sock,
                &Transmit {
                    destination: bridge.client_facing_addr(),
                    ecn: None,
                    contents: &payload,
                    segment_size: None,
                    src_ip: None,
                },
            )
            .await;
            if id % 8 == 7 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }

        // Wait briefly for Telemetry Actor to process the inbound headers.
        tokio::time::sleep(Duration::from_millis(40)).await;
        let scaled_factor = client_sock.redundancy_factor();
        assert!(
            scaled_factor >= 2,
            "expected client redundancy factor to scale >= 2 under 15% loss, got {scaled_factor}"
        );

        // Measurement phase: send 200 packets while redundancy is scaled up and measure
        // effective packet delivery rate (at 15% per-copy loss, 2x gives 97.75%, 3x gives 99.66%!).
        for id in 1000..1200u32 {
            let mut payload = [0x40u8; 32];
            payload[1..5].copy_from_slice(&id.to_be_bytes());
            send_async(
                &client_sock,
                &Transmit {
                    destination: bridge.client_facing_addr(),
                    ecn: None,
                    contents: &payload,
                    segment_size: None,
                    src_ip: None,
                },
            )
            .await;
            if id % 10 == 9 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }

        let (server_seen, server_app_dups) = bridge_server_peer_task.await.unwrap();
        let (_client_seen, client_app_dups) = client_rx_task.await.unwrap();

        // Zero duplicates must leak through to the application layer!
        assert_eq!(server_app_dups, 0);
        assert_eq!(client_app_dups, 0);

        // Count how many of the 200 measurement packets (1000..1200) survived the 15% lossy link!
        let delivered_in_phase2 = (1000..1200u32)
            .filter(|id| server_seen.contains(id))
            .count();
        assert!(
            delivered_in_phase2 >= 190,
            "expected >= 95% effective delivery with adaptive redundancy under 15% loss, got {delivered_in_phase2}/200 (factor={})",
            client_sock.redundancy_factor()
        );

        let cm = client_sock.metrics();
        let sm = server_sock.metrics();
        assert!(
            cm.duplicates_sent > 0,
            "expected client duplicates_sent > 0"
        );
        assert!(
            sm.duplicates_dropped_rx > 0,
            "expected server duplicates_dropped_rx > 0"
        );
        assert!(
            cm.raw_loss_rate > 0.01,
            "expected measured wire loss > 1%, got {}",
            cm.raw_loss_rate
        );
    }

    #[tokio::test]
    async fn empirical_20_percent_loss_redundancy_beats_1x_delivery() {
        // Empirical head-to-head proof under 20% packet loss with identical PRNG seed:
        // Compare 1x (baseline) vs 3x redundancy on 300 packets.
        let run_trial = |factor: u8| async move {
            let rx = AdaptiveRedundancySocket::bind(
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                RedundancyConfig::server(),
            )
            .unwrap();
            let bridge = LossyUdpBridge::start(
                rx.local_addr().unwrap(),
                LossSimConfig::asymmetric(0.20, 0.0, 0xdead_beef_cafe),
            )
            .await
            .unwrap();

            let mut tx_cfg = RedundancyConfig::client();
            tx_cfg.initial_factor = factor;
            let tx =
                AdaptiveRedundancySocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), tx_cfg)
                    .unwrap();

            let rx_task = tokio::spawn(async move {
                let mut unique = HashSet::new();
                while let Some((pkt, _)) = recv_with_timeout(&rx, Duration::from_millis(150)).await
                {
                    let seq = u32::from_be_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]);
                    assert!(unique.insert(seq), "duplicate leaked through dedup!");
                }
                (unique.len(), rx.metrics().duplicates_dropped_rx)
            });

            for id in 0..300u32 {
                let mut pkt = [0x40u8; 40];
                pkt[1..5].copy_from_slice(&id.to_be_bytes());
                send_async(
                    &tx,
                    &Transmit {
                        destination: bridge.client_facing_addr(),
                        ecn: None,
                        contents: &pkt,
                        segment_size: None,
                        src_ip: None,
                    },
                )
                .await;
                if id % 16 == 15 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }

            rx_task.await.unwrap()
        };

        let (delivered_1x, dups_1x) = run_trial(1).await;
        let (delivered_3x, dups_3x) = run_trial(3).await;

        assert_eq!(dups_1x, 0);
        assert!(dups_3x > 100);
        assert!(
            delivered_1x < 270,
            "expected 1x under 20% loss to lose ~60 packets, got {delivered_1x}/300"
        );
        assert!(
            delivered_3x >= 292,
            "expected 3x under 20% loss to deliver >= 97.3% (theoretical 99.2%), got {delivered_3x}/300"
        );
        assert!(delivered_3x > delivered_1x + 30);
    }

    #[tokio::test]
    async fn full_quinn_quic_over_adaptive_socket_with_loss_feeder_and_vanilla_interop() {
        let (client_tls, server_tls) = generate_test_tls_configs();
        let transport = Arc::new(flaky_transport_config(true, 30, 5));
        let client_cfg = build_client_config(client_tls, Arc::clone(&transport)).unwrap();
        let server_cfg = build_server_config(server_tls, transport).unwrap();

        // Start OxSSH QUIC server with AdaptiveRedundancySocket in server auto-demux mode.
        let server_sock = AdaptiveRedundancySocket::bind(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            RedundancyConfig::server(),
        )
        .unwrap();
        let server_addr = server_sock.local_addr().unwrap();
        let server_ep = Endpoint::new_with_abstract_socket(
            flaky_endpoint_config(),
            Some(server_cfg),
            Arc::clone(&server_sock) as Arc<dyn AsyncUdpSocket>,
            Arc::new(TokioRuntime),
        )
        .unwrap();

        // Echo server task serving BOTH OxSSH adaptive clients AND vanilla QUIC clients.
        let server_ep_clone = server_ep.clone();
        let server_task = tokio::spawn(async move {
            for _ in 0..2 {
                let Some(incoming) = server_ep_clone.accept().await else {
                    break;
                };
                let conn = incoming.await.unwrap();
                tokio::spawn(async move {
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        let data = recv.read_to_end(64 * 1024).await.unwrap();
                        send.write_all(&data).await.unwrap();
                        send.finish().unwrap();
                    }
                });
            }
        });

        // 1) Connect an OxSSH adaptive client through a 15% loss + jitter bridge!
        let bridge =
            LossyUdpBridge::start(server_addr, LossSimConfig::with_jitter(0.15, 3, 4, 777))
                .await
                .unwrap();
        let client_sock = AdaptiveRedundancySocket::bind(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            RedundancyConfig::client(),
        )
        .unwrap();
        let mut client_ep = Endpoint::new_with_abstract_socket(
            flaky_endpoint_config(),
            None,
            Arc::clone(&client_sock) as Arc<dyn AsyncUdpSocket>,
            Arc::new(TokioRuntime),
        )
        .unwrap();
        client_ep.set_default_client_config(client_cfg.clone());

        let conn = client_ep
            .connect(bridge.client_facing_addr(), "localhost")
            .unwrap()
            .await
            .expect("QUIC handshake succeeds under 15% loss");

        // Attach the QUIC path loss feeder (fast 50ms interval for deterministic test timing).
        let feeder = spawn_quinn_loss_feeder_with_interval(
            conn.clone(),
            Arc::clone(&client_sock),
            Duration::from_millis(50),
        );

        // Exchange 45 interactive-sized bidi streams (simulating SSH keystroke/RPC traffic).
        for i in 0..45u32 {
            let msg = format!("oxssh-interactive-msg-{i:04}");
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            send.write_all(msg.as_bytes()).await.unwrap();
            send.finish().unwrap();
            let echoed = recv.read_to_end(1024).await.unwrap();
            assert_eq!(echoed, msg.as_bytes());
        }

        tokio::time::sleep(Duration::from_millis(80)).await;
        let cm = client_sock.metrics();
        assert!(
            cm.redundancy_factor >= 2,
            "expected QUIC+wire adaptive factor >= 2 under 15% loss, got {}",
            cm.redundancy_factor
        );
        assert!(cm.duplicates_sent > 0);
        assert!(cm.srtt_ms > 0.0);
        assert!(server_sock.wrapped_packets_received() > 0);
        assert!(server_sock.metrics().duplicates_dropped_rx > 0);

        conn.close(0u32.into(), b"done");
        // Verify loss feeder exits cleanly on connection close.
        tokio::time::timeout(Duration::from_secs(2), feeder)
            .await
            .expect("loss feeder must exit when connection closes")
            .unwrap();

        // 2) Connect a VANILLA QUIC client directly to the SAME OxSSH server port!
        let mut vanilla_ep = Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        vanilla_ep.set_default_client_config(client_cfg);
        let vanilla_conn = vanilla_ep
            .connect(server_addr, "localhost")
            .unwrap()
            .await
            .expect("vanilla QUIC client connects cleanly to OxSSH adaptive server");

        let (mut vs, mut vr) = vanilla_conn.open_bi().await.unwrap();
        vs.write_all(b"vanilla-ssh3-hello").await.unwrap();
        vs.finish().unwrap();
        let echoed = vr.read_to_end(1024).await.unwrap();
        assert_eq!(echoed, b"vanilla-ssh3-hello");
        assert!(server_sock.raw_packets_received() > 0);

        vanilla_conn.close(0u32.into(), b"bye");
        server_ep.close(0u32.into(), b"shutdown");
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
    }

    #[tokio::test]
    async fn quinn_loss_feeder_scales_redundancy_on_asymmetric_outbound_only_loss() {
        let (client_tls, server_tls) = generate_test_tls_configs();
        let transport = Arc::new(flaky_transport_config(true, 30, 5));
        let client_cfg = build_client_config(client_tls, Arc::clone(&transport)).unwrap();
        let server_cfg = build_server_config(server_tls, transport).unwrap();

        let server_sock = AdaptiveRedundancySocket::bind(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            RedundancyConfig::server(),
        )
        .unwrap();
        let server_ep = Endpoint::new_with_abstract_socket(
            flaky_endpoint_config(),
            Some(server_cfg),
            Arc::clone(&server_sock) as Arc<dyn AsyncUdpSocket>,
            Arc::new(TokioRuntime),
        )
        .unwrap();

        let server_ep_c = server_ep.clone();
        let _server = tokio::spawn(async move {
            if let Some(inc) = server_ep_c.accept().await {
                let conn = inc.await.unwrap();
                while let Ok((mut s, mut r)) = conn.accept_bi().await {
                    let data = r.read_to_end(64 * 1024).await.unwrap();
                    s.write_all(&data).await.unwrap();
                    s.finish().unwrap();
                }
            }
        });

        // 20% loss ONLY on client -> server, 0% on server -> client!
        // Client's inbound RedundancyHeader sees 0% loss, so ONLY spawn_quinn_loss_feeder
        // detects the outbound QUIC loss and scales client redundancy up!
        let bridge = LossyUdpBridge::start(
            server_sock.local_addr().unwrap(),
            LossSimConfig::asymmetric(0.20, 0.0, 9001),
        )
        .await
        .unwrap();

        let client_sock = AdaptiveRedundancySocket::bind(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            RedundancyConfig::client(),
        )
        .unwrap();
        let mut client_ep = Endpoint::new_with_abstract_socket(
            flaky_endpoint_config(),
            None,
            Arc::clone(&client_sock) as Arc<dyn AsyncUdpSocket>,
            Arc::new(TokioRuntime),
        )
        .unwrap();
        client_ep.set_default_client_config(client_cfg);

        let conn = client_ep
            .connect(bridge.client_facing_addr(), "localhost")
            .unwrap()
            .await
            .unwrap();

        let feeder = spawn_quinn_loss_feeder_with_interval(
            conn.clone(),
            Arc::clone(&client_sock),
            Duration::from_millis(50),
        );

        // Send enough packets (mix of bulk-ish + interactive) for QUIC to detect outbound losses.
        for i in 0..40u32 {
            let (mut s, mut r) = conn.open_bi().await.unwrap();
            let payload = vec![(i & 0xff) as u8; 900];
            s.write_all(&payload).await.unwrap();
            s.finish().unwrap();
            let echoed = r.read_to_end(2048).await.unwrap();
            assert_eq!(echoed, payload);
        }

        tokio::time::sleep(Duration::from_millis(80)).await;
        let cm = client_sock.metrics();
        assert!(
            cm.quic_loss_rate > 0.01,
            "expected quinn loss feeder to report > 1% QUIC loss, got {}",
            cm.quic_loss_rate
        );
        assert!(
            cm.redundancy_factor >= 2,
            "expected quinn loss feeder to scale factor >= 2 on asymmetric outbound loss, got {}",
            cm.redundancy_factor
        );

        conn.close(0u32.into(), b"done");
        let _ = tokio::time::timeout(Duration::from_secs(2), feeder).await;
        server_ep.close(0u32.into(), b"shutdown");
    }

    #[tokio::test]
    async fn proactive_connection_migration_preserves_live_quic_session() {
        let (client_tls, server_tls) = generate_test_tls_configs();
        let transport = Arc::new(flaky_transport_config(true, 30, 5));
        let client_cfg = build_client_config(client_tls, Arc::clone(&transport)).unwrap();
        let server_cfg = build_server_config(server_tls, transport).unwrap();

        let server_sock = AdaptiveRedundancySocket::bind(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            RedundancyConfig::server(),
        )
        .unwrap();
        let server_addr = server_sock.local_addr().unwrap();
        let server_ep = Endpoint::new_with_abstract_socket(
            flaky_endpoint_config(),
            Some(server_cfg),
            Arc::clone(&server_sock) as Arc<dyn AsyncUdpSocket>,
            Arc::new(TokioRuntime),
        )
        .unwrap();

        let server_ep_c = server_ep.clone();
        let _server = tokio::spawn(async move {
            if let Some(inc) = server_ep_c.accept().await {
                let conn = inc.await.unwrap();
                while let Ok((mut s, mut r)) = conn.accept_bi().await {
                    let data = r.read_to_end(1024).await.unwrap();
                    s.write_all(&data).await.unwrap();
                    s.finish().unwrap();
                }
            }
        });

        let client_sock = AdaptiveRedundancySocket::bind(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            RedundancyConfig::client(),
        )
        .unwrap();
        client_sock.set_redundancy_factor(2);
        let old_local_addr = client_sock.local_addr().unwrap();

        let mut client_ep = Endpoint::new_with_abstract_socket(
            flaky_endpoint_config(),
            None,
            Arc::clone(&client_sock) as Arc<dyn AsyncUdpSocket>,
            Arc::new(TokioRuntime),
        )
        .unwrap();
        client_ep.set_default_client_config(client_cfg);

        let conn = client_ep
            .connect(server_addr, "localhost")
            .unwrap()
            .await
            .unwrap();

        // Pre-migration traffic.
        let (mut s, mut r) = conn.open_bi().await.unwrap();
        s.write_all(b"before-migration").await.unwrap();
        s.finish().unwrap();
        assert_eq!(r.read_to_end(1024).await.unwrap(), b"before-migration");

        // Migrate adaptive endpoint to a brand-new ephemeral UDP port!
        let migrated_sock = migrate_adaptive_endpoint(
            &client_ep,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            &client_sock,
        )
        .unwrap();
        let new_local_addr = client_ep.local_addr().unwrap();
        assert_ne!(old_local_addr, new_local_addr);
        assert_eq!(migrated_sock.redundancy_factor(), 2);

        // Post-migration traffic MUST continue seamlessly on the SAME QUIC connection!
        let (mut s2, mut r2) = conn.open_bi().await.unwrap();
        s2.write_all(b"after-adaptive-migration").await.unwrap();
        s2.finish().unwrap();
        assert_eq!(
            r2.read_to_end(1024).await.unwrap(),
            b"after-adaptive-migration"
        );

        // Also verify plain `rebind_endpoint_for_migration` succeeds on a standard client endpoint.
        let std_ep = Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        let before = std_ep.local_addr().unwrap();
        rebind_endpoint_for_migration(&std_ep, SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        assert_ne!(before, std_ep.local_addr().unwrap());

        conn.close(0u32.into(), b"done");
        server_ep.close(0u32.into(), b"shutdown");
    }
}
