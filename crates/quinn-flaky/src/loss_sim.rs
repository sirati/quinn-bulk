//! Deterministic, lock-free simulated lossy UDP proxy ([`LossyUdpBridge`]) for empirical
//! flaky-link testing of adaptive redundancy and QUIC loss recovery.
//!
//! Runs as a single-owner Tokio actor task with zero locks (`Mutex`/`RwLock`) and zero `unsafe`.

use std::cmp::{Ordering as CmpOrdering, Reverse};
use std::collections::BinaryHeap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use std::io::Result;
const MAX_UDP_DATAGRAM_BYTES: usize = 65_507;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;

/// Configuration for [`LossyUdpBridge`].
#[derive(Debug, Clone, Copy)]
pub struct LossSimConfig {
    /// Deterministic PRNG seed for reproducible packet drop and jitter patterns.
    pub seed: u64,
    /// Client -> Server packet drop probability in `0.0..=1.0`.
    pub c2s_loss_rate: f64,
    /// Server -> Client packet drop probability in `0.0..=1.0`.
    pub s2c_loss_rate: f64,
    /// Constant one-way propagation delay in milliseconds (`0` for immediate forwarding).
    pub base_delay_ms: u64,
    /// Uniform random one-way jitter in `0..=jitter_ms` milliseconds (`0` for none).
    pub jitter_ms: u64,
}

impl Default for LossSimConfig {
    fn default() -> Self {
        Self::symmetric(0.0, 0x51a7_cafe_beef_1337)
    }
}

impl LossSimConfig {
    /// Symmetric loss rate in both directions with zero artificial delay/jitter.
    pub fn symmetric(loss_rate: f64, seed: u64) -> Self {
        let clamped = loss_rate.clamp(0.0, 1.0);
        Self {
            seed,
            c2s_loss_rate: clamped,
            s2c_loss_rate: clamped,
            base_delay_ms: 0,
            jitter_ms: 0,
        }
    }

    /// Symmetric loss rate plus constant propagation delay and random jitter.
    pub fn with_jitter(loss_rate: f64, base_delay_ms: u64, jitter_ms: u64, seed: u64) -> Self {
        let clamped = loss_rate.clamp(0.0, 1.0);
        Self {
            seed,
            c2s_loss_rate: clamped,
            s2c_loss_rate: clamped,
            base_delay_ms,
            jitter_ms,
        }
    }

    /// Asymmetric loss configuration (distinct client->server and server->client drop rates).
    pub fn asymmetric(c2s_loss_rate: f64, s2c_loss_rate: f64, seed: u64) -> Self {
        Self {
            seed,
            c2s_loss_rate: c2s_loss_rate.clamp(0.0, 1.0),
            s2c_loss_rate: s2c_loss_rate.clamp(0.0, 1.0),
            base_delay_ms: 0,
            jitter_ms: 0,
        }
    }
}

/// Live atomic packet counters for [`LossyUdpBridge`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LossSimStats {
    pub c2s_forwarded: u64,
    pub c2s_dropped: u64,
    pub s2c_forwarded: u64,
    pub s2c_dropped: u64,
}

impl LossSimStats {
    pub fn total_forwarded(&self) -> u64 {
        self.c2s_forwarded + self.s2c_forwarded
    }

    pub fn total_dropped(&self) -> u64 {
        self.c2s_dropped + self.s2c_dropped
    }

    pub fn empirical_c2s_loss_rate(&self) -> f64 {
        let total = self.c2s_forwarded + self.c2s_dropped;
        if total == 0 {
            0.0
        } else {
            self.c2s_dropped as f64 / total as f64
        }
    }

    pub fn empirical_s2c_loss_rate(&self) -> f64 {
        let total = self.s2c_forwarded + self.s2c_dropped;
        if total == 0 {
            0.0
        } else {
            self.s2c_dropped as f64 / total as f64
        }
    }
}

struct AtomicLossStats {
    c2s_forwarded: AtomicU64,
    c2s_dropped: AtomicU64,
    s2c_forwarded: AtomicU64,
    s2c_dropped: AtomicU64,
}

impl AtomicLossStats {
    fn new() -> Self {
        Self {
            c2s_forwarded: AtomicU64::new(0),
            c2s_dropped: AtomicU64::new(0),
            s2c_forwarded: AtomicU64::new(0),
            s2c_dropped: AtomicU64::new(0),
        }
    }

    fn snapshot(&self) -> LossSimStats {
        LossSimStats {
            c2s_forwarded: self.c2s_forwarded.load(Ordering::Relaxed),
            c2s_dropped: self.c2s_dropped.load(Ordering::Relaxed),
            s2c_forwarded: self.s2c_forwarded.load(Ordering::Relaxed),
            s2c_dropped: self.s2c_dropped.load(Ordering::Relaxed),
        }
    }
}

/// Deterministic fast SplitMix64 PRNG (zero external state, reproducible across platforms).
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Uniform `f64` in `[0.0, 1.0)`.
    #[inline]
    fn next_f64(&mut self) -> f64 {
        // Top 53 bits provide exact uniform IEEE-754 f64 mantissa resolution.
        ((self.next_u64() >> 11) as f64) * (1.0 / ((1u64 << 53) as f64))
    }

    #[inline]
    fn should_drop(&mut self, loss_rate: f64) -> bool {
        if loss_rate <= 0.0 {
            false
        } else if loss_rate >= 1.0 {
            true
        } else {
            self.next_f64() < loss_rate
        }
    }

    #[inline]
    fn delay_duration(&mut self, base_delay_ms: u64, jitter_ms: u64) -> Duration {
        let jitter = if jitter_ms == 0 {
            0
        } else {
            self.next_u64() % (jitter_ms + 1)
        };
        Duration::from_millis(base_delay_ms.saturating_add(jitter))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    ClientToServer,
    ServerToClient,
}

struct DelayedPacket {
    due: Instant,
    tie_breaker: u64,
    direction: Direction,
    destination: SocketAddr,
    payload: Vec<u8>,
}

impl PartialEq for DelayedPacket {
    fn eq(&self, other: &Self) -> bool {
        self.due == other.due && self.tie_breaker == other.tie_breaker
    }
}

impl Eq for DelayedPacket {}

impl PartialOrd for DelayedPacket {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

impl Ord for DelayedPacket {
    fn cmp(&self, other: &Self) -> CmpOrdering {
        self.due
            .cmp(&other.due)
            .then_with(|| self.tie_breaker.cmp(&other.tie_breaker))
    }
}

enum ControlCmd {
    SetLossRates {
        c2s: f64,
        s2c: f64,
        reply: oneshot::Sender<()>,
    },
    SetDelayJitter {
        base_delay_ms: u64,
        jitter_ms: u64,
        reply: oneshot::Sender<()>,
    },
}

/// Lock-free simulated lossy UDP bridge sitting transparently between a client and a server.
///
/// The client sends UDP datagrams to [`LossyUdpBridge::client_facing_addr`]; the bridge forwards
/// surviving packets to `server_addr` and routes replies from `server_addr` back to the latest
/// observed client source address (seamlessly tracking client port changes during QUIC migration!).
pub struct LossyUdpBridge {
    client_facing_addr: SocketAddr,
    server_facing_addr: SocketAddr,
    stats: Arc<AtomicLossStats>,
    control_tx: mpsc::Sender<ControlCmd>,
    shutdown_tx: watch::Sender<bool>,
}

impl std::fmt::Debug for LossyUdpBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LossyUdpBridge")
            .field("client_facing_addr", &self.client_facing_addr)
            .field("server_facing_addr", &self.server_facing_addr)
            .field("stats", &self.stats())
            .finish()
    }
}

impl Drop for LossyUdpBridge {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

fn bind_bridge_udp(addr: SocketAddr) -> Result<UdpSocket> {
    let sock = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    sock.bind(&addr.into())?;
    let _ = sock.set_recv_buffer_size(2 * 1024 * 1024);
    let _ = sock.set_send_buffer_size(2 * 1024 * 1024);
    sock.set_nonblocking(true)?;
    let std_sock: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_sock)
}

impl LossyUdpBridge {
    /// Bind and spawn a new simulated lossy UDP proxy forwarding to `server_addr`.
    pub async fn start(server_addr: SocketAddr, config: LossSimConfig) -> Result<Self> {
        let bind_ip: IpAddr = match server_addr {
            SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
            SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
        };
        let client_sock = bind_bridge_udp(SocketAddr::new(bind_ip, 0))?;
        let server_sock = bind_bridge_udp(SocketAddr::new(bind_ip, 0))?;
        let client_facing_addr = client_sock.local_addr()?;
        let server_facing_addr = server_sock.local_addr()?;

        let stats = Arc::new(AtomicLossStats::new());
        let (control_tx, control_rx) = mpsc::channel(32);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        tokio::spawn(run_bridge_actor(
            client_sock,
            server_sock,
            server_addr,
            config,
            Arc::clone(&stats),
            control_rx,
            shutdown_rx,
        ));

        Ok(Self {
            client_facing_addr,
            server_facing_addr,
            stats,
            control_tx,
            shutdown_tx,
        })
    }

    /// Address the client should connect/send to.
    pub fn client_facing_addr(&self) -> SocketAddr {
        self.client_facing_addr
    }

    /// Ephemeral local address used by the bridge when forwarding to the server.
    pub fn server_facing_addr(&self) -> SocketAddr {
        self.server_facing_addr
    }

    /// Instantaneous lock-free snapshot of forwarded/dropped datagram counts.
    pub fn stats(&self) -> LossSimStats {
        self.stats.snapshot()
    }

    /// Dynamically adjust packet loss probabilities while the bridge is running.
    pub async fn set_loss_rates(&self, c2s_loss_rate: f64, s2c_loss_rate: f64) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.control_tx
            .send(ControlCmd::SetLossRates {
                c2s: c2s_loss_rate.clamp(0.0, 1.0),
                s2c: s2c_loss_rate.clamp(0.0, 1.0),
                reply,
            })
            .await
            .map_err(|_| std::io::Error::other("loss simulator actor closed"))?;
        rx.await
            .map_err(|_| std::io::Error::other("loss simulator actor dropped reply"))
    }

    /// Dynamically adjust artificial propagation delay and jitter while running.
    pub async fn set_delay_jitter(&self, base_delay_ms: u64, jitter_ms: u64) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.control_tx
            .send(ControlCmd::SetDelayJitter {
                base_delay_ms,
                jitter_ms,
                reply,
            })
            .await
            .map_err(|_| std::io::Error::other("loss simulator actor closed"))?;
        rx.await
            .map_err(|_| std::io::Error::other("loss simulator actor dropped reply"))
    }

    /// Signal the background proxy task to stop immediately.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

async fn run_bridge_actor(
    client_sock: UdpSocket,
    server_sock: UdpSocket,
    server_addr: SocketAddr,
    mut cfg: LossSimConfig,
    stats: Arc<AtomicLossStats>,
    mut control_rx: mpsc::Receiver<ControlCmd>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut rng = SplitMix64::new(cfg.seed);
    let mut client_addr: Option<SocketAddr> = None;
    let mut c2s_buf = vec![0u8; MAX_UDP_DATAGRAM_BYTES];
    let mut s2c_buf = vec![0u8; MAX_UDP_DATAGRAM_BYTES];
    let mut delayed: BinaryHeap<Reverse<DelayedPacket>> = BinaryHeap::new();
    let mut tie_counter: u64 = 0;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        // Flush any delayed packets whose delivery timestamp has arrived.
        let now = Instant::now();
        while let Some(Reverse(head)) = delayed.peek() {
            if head.due > now {
                break;
            }
            let Reverse(pkt) = delayed.pop().expect("peeked element exists");
            match pkt.direction {
                Direction::ClientToServer => {
                    let _ = server_sock.send_to(&pkt.payload, pkt.destination).await;
                }
                Direction::ServerToClient => {
                    let _ = client_sock.send_to(&pkt.payload, pkt.destination).await;
                }
            }
        }

        let next_due = delayed.peek().map(|Reverse(p)| p.due);

        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            Some(cmd) = control_rx.recv() => {
                match cmd {
                    ControlCmd::SetLossRates { c2s, s2c, reply } => {
                        cfg.c2s_loss_rate = c2s;
                        cfg.s2c_loss_rate = s2c;
                        let _ = reply.send(());
                    }
                    ControlCmd::SetDelayJitter { base_delay_ms, jitter_ms, reply } => {
                        cfg.base_delay_ms = base_delay_ms;
                        cfg.jitter_ms = jitter_ms;
                        let _ = reply.send(());
                    }
                }
            }
            res = client_sock.recv_from(&mut c2s_buf) => {
                let Ok((n, src)) = res else {
                    break;
                };
                client_addr = Some(src);
                if rng.should_drop(cfg.c2s_loss_rate) {
                    stats.c2s_dropped.fetch_add(1, Ordering::Relaxed);
                } else {
                    stats.c2s_forwarded.fetch_add(1, Ordering::Relaxed);
                    let delay = rng.delay_duration(cfg.base_delay_ms, cfg.jitter_ms);
                    if delay.is_zero() {
                        let _ = server_sock.send_to(&c2s_buf[..n], server_addr).await;
                    } else {
                        tie_counter = tie_counter.wrapping_add(1);
                        delayed.push(Reverse(DelayedPacket {
                            due: Instant::now() + delay,
                            tie_breaker: tie_counter,
                            direction: Direction::ClientToServer,
                            destination: server_addr,
                            payload: c2s_buf[..n].to_vec(),
                        }));
                    }
                }
            }
            res = server_sock.recv_from(&mut s2c_buf) => {
                let Ok((n, _src)) = res else {
                    break;
                };
                let Some(dst) = client_addr else {
                    continue;
                };
                if rng.should_drop(cfg.s2c_loss_rate) {
                    stats.s2c_dropped.fetch_add(1, Ordering::Relaxed);
                } else {
                    stats.s2c_forwarded.fetch_add(1, Ordering::Relaxed);
                    let delay = rng.delay_duration(cfg.base_delay_ms, cfg.jitter_ms);
                    if delay.is_zero() {
                        let _ = client_sock.send_to(&s2c_buf[..n], dst).await;
                    } else {
                        tie_counter = tie_counter.wrapping_add(1);
                        delayed.push(Reverse(DelayedPacket {
                            due: Instant::now() + delay,
                            tie_breaker: tie_counter,
                            direction: Direction::ServerToClient,
                            destination: dst,
                            payload: s2c_buf[..n].to_vec(),
                        }));
                    }
                }
            }
            _ = async {
                if let Some(due) = next_due {
                    tokio::time::sleep_until(due).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lossy_bridge_drops_deterministic_fraction_and_supports_live_updates() {
        let server = bind_bridge_udp(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        let server_addr = server.local_addr().unwrap();

        let bridge = LossyUdpBridge::start(server_addr, LossSimConfig::symmetric(0.25, 42))
            .await
            .unwrap();
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();

        // Drain server side concurrently while sending 400 packets.
        let recv_task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let mut received = 0u64;
            while let Ok(Ok(_)) =
                tokio::time::timeout(Duration::from_millis(150), server.recv_from(&mut buf)).await
            {
                received += 1;
            }
            received
        });

        for i in 0..400u32 {
            client
                .send_to(&i.to_be_bytes(), bridge.client_facing_addr())
                .await
                .unwrap();
            if i % 8 == 7 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }

        let received = recv_task.await.unwrap();
        let st = bridge.stats();
        assert_eq!(st.c2s_forwarded + st.c2s_dropped, 400);
        assert_eq!(received, st.c2s_forwarded);
        let rate = st.empirical_c2s_loss_rate();
        assert!(
            (0.18..=0.33).contains(&rate),
            "expected ~25% drop rate, got {:.3}",
            rate
        );

        // Live reconfiguration to 0% loss with jitter.
        bridge.set_loss_rates(0.0, 0.0).await.unwrap();
        bridge.set_delay_jitter(5, 5).await.unwrap();
        bridge.shutdown();
    }

    #[tokio::test]
    async fn lossy_bridge_delivers_jittered_packets_bidirectionally() {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let bridge = LossyUdpBridge::start(server_addr, LossSimConfig::with_jitter(0.0, 5, 10, 99))
            .await
            .unwrap();
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();

        client
            .send_to(b"ping", bridge.client_facing_addr())
            .await
            .unwrap();

        let mut buf = [0u8; 32];
        let (n, peer) = tokio::time::timeout(Duration::from_secs(1), server.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"ping");

        server.send_to(b"pong", peer).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(1), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"pong");

        let st = bridge.stats();
        assert_eq!(st.c2s_forwarded, 1);
        assert_eq!(st.s2c_forwarded, 1);
        assert_eq!(st.total_dropped(), 0);
    }
}
