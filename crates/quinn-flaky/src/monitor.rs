//! QUIC path-loss telemetry feeder and proactive connection-migration helpers.
//!
//! All components are 100% lock-free and safe (`#![forbid(unsafe_code)]`).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use std::io::Result;

use crate::socket::{AdaptiveRedundancySocket, RedundancyConfig};

/// Default sampling interval for [`spawn_quinn_loss_feeder`] (250 ms).
pub const DEFAULT_LOSS_FEEDER_INTERVAL: Duration = Duration::from_millis(250);

/// Spawn a background Tokio task that samples `conn.stats().path` every 250 ms and feeds
/// QUIC-level loss deltas and smoothed RTT into `socket`'s lock-free Telemetry Actor.
///
/// This ensures adaptive redundancy scales 1x -> 2x -> 3x automatically even on asymmetric paths
/// where only outbound QUIC loss (detected via ACKs/PTOs) is visible. The task exits cleanly
/// as soon as `conn` closes.
pub fn spawn_quinn_loss_feeder(
    conn: quinn::Connection,
    socket: Arc<AdaptiveRedundancySocket>,
) -> tokio::task::JoinHandle<()> {
    spawn_quinn_loss_feeder_with_interval(conn, socket, DEFAULT_LOSS_FEEDER_INTERVAL)
}

/// Same as [`spawn_quinn_loss_feeder`] with a custom sampling interval.
pub fn spawn_quinn_loss_feeder_with_interval(
    conn: quinn::Connection,
    socket: Arc<AdaptiveRedundancySocket>,
    interval: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval.max(Duration::from_millis(10)));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        let initial = conn.stats().path;
        let mut prev_sent = initial.sent_packets;
        let mut prev_lost = initial.lost_packets;

        loop {
            tokio::select! {
                _ = conn.closed() => {
                    break;
                }
                _ = ticker.tick() => {
                    if conn.close_reason().is_some() {
                        break;
                    }
                    let path = conn.stats().path;
                    let delta_sent = path.sent_packets.saturating_sub(prev_sent);
                    let delta_lost = path.lost_packets.saturating_sub(prev_lost);
                    prev_sent = path.sent_packets;
                    prev_lost = path.lost_packets;

                    let srtt_ms = path.rtt.as_secs_f64() * 1000.0;
                    if delta_sent > 0 || delta_lost > 0 {
                        // Use max(delta_sent, delta_lost) so delayed PTO losses from a prior tick
                        // still produce a valid [0.0, 1.0] loss sample without dividing by zero.
                        let denom = delta_sent.max(delta_lost).max(1);
                        let loss_rate = (delta_lost as f64 / denom as f64).clamp(0.0, 1.0);
                        let remote = conn.remote_address();
                        socket.feed_quic_path_sample(Some(remote), loss_rate, srtt_ms);
                    } else if srtt_ms > 0.0 {
                        socket.feed_quic_srtt(srtt_ms);
                    }
                }
            }
        }
    })
}

/// Bind a non-blocking UDP socket (dual-stack when IPv6 is requested) suitable for Quinn rebinding.
pub fn bind_migration_udp_socket(new_local_addr: SocketAddr) -> Result<std::net::UdpSocket> {
    let sock = Socket::new(
        Domain::for_address(new_local_addr),
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    if new_local_addr.is_ipv6()
        && let Err(e) = sock.set_only_v6(false)
    {
        tracing::debug!(
            %e,
            %new_local_addr,
            "unable to enable dual-stack on migration IPv6 UDP socket"
        );
    }
    sock.bind(&new_local_addr.into())?;
    let _ = sock.set_recv_buffer_size(2 * 1024 * 1024);
    let _ = sock.set_send_buffer_size(2 * 1024 * 1024);
    sock.set_nonblocking(true)?;
    Ok(sock.into())
}

/// Proactively rebind a [`quinn::Endpoint`] to a fresh UDP socket bound at `new_local_addr`,
/// triggering QUIC active connection migration when the client IP or network interface changes.
pub fn rebind_endpoint_for_migration(
    endpoint: &quinn::Endpoint,
    new_local_addr: SocketAddr,
) -> Result<()> {
    let std_sock = bind_migration_udp_socket(new_local_addr)?;
    endpoint.rebind(std_sock)?;
    tracing::info!(
        new_addr = ?endpoint.local_addr().ok(),
        "rebound QUIC endpoint for proactive connection migration"
    );
    Ok(())
}

/// Proactively rebind a [`quinn::Endpoint`] to a new [`AdaptiveRedundancySocket`] bound at
/// `new_local_addr`, keeping adaptive redundancy active across network interface migrations.
pub fn rebind_endpoint_with_redundancy(
    endpoint: &quinn::Endpoint,
    new_local_addr: SocketAddr,
    config: RedundancyConfig,
) -> Result<Arc<AdaptiveRedundancySocket>> {
    let std_sock = bind_migration_udp_socket(new_local_addr)?;
    let new_socket = AdaptiveRedundancySocket::new(std_sock, config)?;
    endpoint.rebind_abstract(Arc::clone(&new_socket) as Arc<dyn quinn::AsyncUdpSocket>)?;
    tracing::info!(
        new_addr = ?new_socket.local_addr().ok(),
        redundancy_factor = new_socket.redundancy_factor(),
        "rebound QUIC endpoint with AdaptiveRedundancySocket for connection migration"
    );
    Ok(new_socket)
}

/// Migrate a [`quinn::Endpoint`] onto `new_local_addr`, carrying over the `enabled` state,
/// current `redundancy_factor`, and `RedundancyConfig` from `previous`.
pub fn migrate_adaptive_endpoint(
    endpoint: &quinn::Endpoint,
    new_local_addr: SocketAddr,
    previous: &AdaptiveRedundancySocket,
) -> Result<Arc<AdaptiveRedundancySocket>> {
    let mut cfg = previous.config();
    cfg.enabled = previous.is_enabled();
    cfg.initial_factor = previous.redundancy_factor();
    let socket = AdaptiveRedundancySocket::new_with_dcids(
        bind_migration_udp_socket(new_local_addr)?,
        cfg,
        previous.bulk_dcid_table(),
    )?;
    endpoint.rebind_abstract(socket.clone())?;
    Ok(socket)
}
