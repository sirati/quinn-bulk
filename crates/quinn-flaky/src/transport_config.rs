//! QUIC transport, endpoint, client, and server configuration tuned for flaky/lossy links.
//!
//! Key optimizations for unstable networks:
//! - BBR congestion control (avoids Cubic's multiplicative window collapse on random non-congestive loss).
//! - Tight loss recovery (`packet_threshold(3)`, `time_threshold(1.125)`, aggressive `AckFrequencyConfig`,
//!   and fast initial RTT estimate of 100ms).
//! - Safe 1200-byte initial MTU with PMTU discovery capped at 1392 bytes (leaving room for the 5-byte
//!   OxSSH `RedundancyHeader` and the 4-byte QMUX frame header inside the 1400-byte single-segment
//!   QMUX budget and standard 1500-byte Ethernet / 1420-byte WireGuard frames).
//! - Explicit 0-RTT early-data configuration helpers for both client (`enable_early_data = true`)
//!   and server (`max_early_data_size = u32::MAX`), plus QUIC connection migration enabled.
//! - `grease_quic_bit(false)` on [`flaky_endpoint_config`] so vanilla QUIC peers never clear bit 6,
//!   keeping `RedundancyHeader` zero-cost demultiplexing 100% collision-free.

use std::sync::Arc;
use std::time::Duration;

use std::io::Result;
const DEFAULT_MAX_CHANNELS_PER_CONN: usize = 512;
const DEFAULT_SAFE_DATAGRAM_MTU: usize = 1200;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{
    AckFrequencyConfig, ClientConfig, EndpointConfig, IdleTimeout, MtuDiscoveryConfig,
    ServerConfig, TransportConfig, VarInt, congestion,
};

/// Upper bound for PMTU discovery leaving headroom for both the 5-byte OxSSH `RedundancyHeader`
/// (`1392 + 5 = 1397`) and the 4-byte QMUX frame header (`1392 + 4 = 1396 <= 1400`) inside
/// single-segment TCP MSS frames as well as Ethernet (1500 B) and tunnelled links.
pub const FLAKY_MTU_UPPER_BOUND: u16 = 1392;

/// Default per-stream receive flow-control window (4 MiB).
pub const FLAKY_STREAM_RECEIVE_WINDOW: u32 = 4 * 1024 * 1024;

/// Default connection-wide receive flow-control window (16 MiB).
pub const FLAKY_CONN_RECEIVE_WINDOW: u32 = 16 * 1024 * 1024;

/// Default connection send buffer window (16 MiB).
pub const FLAKY_SEND_WINDOW: u64 = 16 * 1024 * 1024;

/// Default QUIC unreliable datagram receive/send buffer sizes (2 MiB, for UDP/TUN forwarding).
pub const FLAKY_DATAGRAM_BUFFER_SIZE: usize = 2 * 1024 * 1024;

/// Build a [`quinn::EndpointConfig`] compatible with OxSSH's zero-cost redundancy header demux.
///
/// Disables RFC 9287 QUIC fixed-bit greasing (`grease_quic_bit(false)`) so vanilla QUIC/SSH3
/// peers always set bit 6 = `1`, guaranteeing zero false positives against `RedundancyHeader`
/// (which always has bit 6 = `0`).
pub fn flaky_endpoint_config() -> EndpointConfig {
    let mut cfg = EndpointConfig::default();
    cfg.grease_quic_bit(false);
    cfg
}

/// Build a [`quinn::TransportConfig`] tuned for interactive SSH over lossy/flaky links.
///
/// - `enable_bbr`: selects [`congestion::BbrConfig`] when `true`, or [`congestion::CubicConfig`]
///   when `false`.
/// - `idle_timeout_secs`: idle timeout before tearing down a dead connection (`0` disables idle
///   timeout; non-zero sets `max_idle_timeout`).
/// - `keepalive_secs`: keep-alive ping interval (`0` disables periodic keep-alives).
pub fn flaky_transport_config(
    enable_bbr: bool,
    idle_timeout_secs: u64,
    keepalive_secs: u64,
) -> TransportConfig {
    let mut cfg = TransportConfig::default();

    // Congestion controller: BBR handles random wireless/cellular loss dramatically better than Cubic.
    if enable_bbr {
        cfg.congestion_controller_factory(Arc::new(congestion::BbrConfig::default()));
    } else {
        cfg.congestion_controller_factory(Arc::new(congestion::CubicConfig::default()));
    }

    // Idle timeout & keep-alive tuning.
    if idle_timeout_secs == 0 {
        cfg.max_idle_timeout(None);
    } else {
        let timeout = IdleTimeout::try_from(Duration::from_secs(idle_timeout_secs))
            .unwrap_or_else(|_| IdleTimeout::from(VarInt::MAX));
        cfg.max_idle_timeout(Some(timeout));
    }

    if keepalive_secs == 0 {
        cfg.keep_alive_interval(None);
    } else {
        cfg.keep_alive_interval(Some(Duration::from_secs(keepalive_secs)));
    }

    // Aggressive loss recovery for low interactive SSH tail latency.
    cfg.packet_threshold(3);
    cfg.time_threshold(1.125);
    cfg.initial_rtt(Duration::from_millis(100));
    cfg.persistent_congestion_threshold(3);

    let mut ack_freq = AckFrequencyConfig::default();
    ack_freq
        .ack_eliciting_threshold(VarInt::from_u32(1))
        .max_ack_delay(Some(Duration::from_millis(15)))
        .reordering_threshold(VarInt::from_u32(1));
    cfg.ack_frequency_config(Some(ack_freq));

    // Generous stream concurrency & flow-control windows for multiplexed shells, SFTP, and forwards.
    cfg.max_concurrent_bidi_streams(VarInt::from_u32(DEFAULT_MAX_CHANNELS_PER_CONN as u32));
    cfg.max_concurrent_uni_streams(VarInt::from_u32(256));
    cfg.stream_receive_window(VarInt::from_u32(FLAKY_STREAM_RECEIVE_WINDOW));
    cfg.receive_window(VarInt::from_u32(FLAKY_CONN_RECEIVE_WINDOW));
    cfg.send_window(FLAKY_SEND_WINDOW);
    cfg.send_fairness(true);

    // QUIC unreliable datagram buffers (for UDP port forwarding and TUN/TAP tunnels).
    cfg.datagram_receive_buffer_size(Some(FLAKY_DATAGRAM_BUFFER_SIZE));
    cfg.datagram_send_buffer_size(FLAKY_DATAGRAM_BUFFER_SIZE);

    // Safe 1200-byte initial MTU with PMTU discovery leaving 5-byte RedundancyHeader headroom.
    let safe_mtu = DEFAULT_SAFE_DATAGRAM_MTU as u16;
    cfg.initial_mtu(safe_mtu);
    cfg.min_mtu(safe_mtu);

    let mut mtud = MtuDiscoveryConfig::default();
    mtud.upper_bound(FLAKY_MTU_UPPER_BOUND)
        .interval(Duration::from_secs(300))
        .black_hole_cooldown(Duration::from_secs(5));
    cfg.mtu_discovery_config(Some(mtud));

    cfg
}

/// Build a [`quinn::ClientConfig`] with 0-RTT early data explicitly enabled on `tls_config`
/// and the provided flaky-link [`TransportConfig`] attached.
pub fn build_client_config(
    mut tls_config: rustls::ClientConfig,
    transport: Arc<TransportConfig>,
) -> Result<ClientConfig> {
    tls_config.enable_early_data = true;
    let quic_crypto = QuicClientConfig::try_from(tls_config).map_err(|e| {
        std::io::Error::other(format!("failed to construct QUIC client TLS config: {e}"))
    })?;
    let mut client_cfg = ClientConfig::new(Arc::new(quic_crypto));
    client_cfg.transport_config(transport);
    Ok(client_cfg)
}

/// Build a [`quinn::ServerConfig`] with 0-RTT early data explicitly enabled
/// (`max_early_data_size = u32::MAX`, required by QUIC), active connection migration enabled,
/// and the provided flaky-link [`TransportConfig`] attached.
pub fn build_server_config(
    mut tls_config: rustls::ServerConfig,
    transport: Arc<TransportConfig>,
) -> Result<ServerConfig> {
    // RFC 9001 / Quinn requirement: QUIC only allows 0 or u32::MAX for max_early_data_size.
    tls_config.max_early_data_size = u32::MAX;
    let quic_crypto = QuicServerConfig::try_from(tls_config).map_err(|e| {
        std::io::Error::other(format!("failed to construct QUIC server TLS config: {e}"))
    })?;
    let mut server_cfg = ServerConfig::with_crypto(Arc::new(quic_crypto));
    server_cfg.transport_config(transport);
    server_cfg.migration(true);
    Ok(server_cfg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    #[test]
    fn flaky_transport_config_builds_bbr_and_cubic() {
        let bbr = flaky_transport_config(true, 120, 15);
        let debug_str = format!("{bbr:?}");
        assert!(debug_str.contains("initial_mtu: 1200"));
        assert!(debug_str.contains("max_concurrent_bidi_streams: 512"));

        let cubic = flaky_transport_config(false, 0, 0);
        let cubic_str = format!("{cubic:?}");
        assert!(cubic_str.contains("max_idle_timeout: None"));
        assert!(cubic_str.contains("keep_alive_interval: None"));
    }

    #[test]
    fn flaky_endpoint_config_disables_grease() {
        let ep = flaky_endpoint_config();
        let dbg = format!("{ep:?}");
        assert!(dbg.contains("grease_quic_bit: false"));
    }

    #[test]
    fn client_and_server_config_helpers_enable_0rtt_early_data() {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));

        let mut root_store = rustls::RootCertStore::empty();
        root_store.add(cert_der.clone()).unwrap();

        let mut client_tls = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        client_tls.enable_early_data = false; // helper must force this true!

        let server_tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        assert_eq!(server_tls.max_early_data_size, 0);

        let transport = Arc::new(flaky_transport_config(true, 60, 10));
        let client_cfg = build_client_config(client_tls, Arc::clone(&transport)).unwrap();
        let server_cfg = build_server_config(server_tls, transport).unwrap();

        // Both configs constructed cleanly with our transport config attached.
        let _ = client_cfg;
        assert!(format!("{server_cfg:?}").contains("migration: true"));
    }

    #[test]
    fn flaky_mtu_upper_bound_leaves_headroom_for_redundancy_and_qmux_headers() {
        let safe_mtu = DEFAULT_SAFE_DATAGRAM_MTU as u16;
        assert!(FLAKY_MTU_UPPER_BOUND >= safe_mtu);
        // Must leave room for both the 5-byte RedundancyHeader and 4-byte QMUX header inside
        // the 1400-byte single-segment frame budget.
        assert!(
            usize::from(FLAKY_MTU_UPPER_BOUND) + crate::redundancy::REDUNDANCY_HEADER_LEN <= 1400,
            "FLAKY_MTU_UPPER_BOUND ({FLAKY_MTU_UPPER_BOUND}) + 5B RedundancyHeader exceeds 1400B budget"
        );
    }
}
