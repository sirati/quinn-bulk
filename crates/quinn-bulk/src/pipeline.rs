//! One connection reader per path, independent of how many transfers are active.
//! Reliable stream headers and datagrams can arrive in either order, and neither
//! need arrive in the order the application created its requests.
use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use bytes::Bytes;
use oxbulk_core::{ControlMessage, WireDatagram};
use quinn::{Connection, RecvStream, SendStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

use crate::{QuinnBulkError, Result};

pub(crate) const DATAGRAM_LIMIT: usize = 2048;
type Control = (SendStream, RecvStream, ControlMessage);
type Packet = (u16, Bytes);
struct Route {
    data: mpsc::Sender<Packet>,
    init: Option<oneshot::Sender<Control>>,
}

struct Register {
    id: u32,
    route: Route,
    ready: oneshot::Sender<Result<()>>,
}

pub(crate) struct Pipeline {
    pub depth: usize,
    registrations: mpsc::Sender<Register>,
}

impl Pipeline {
    pub fn spawn(conns: Vec<Connection>, depth: usize, rx_bytes: usize) -> Self {
        let (registrations, requests) = mpsc::channel(depth);
        tokio::spawn(dispatch(conns, depth, rx_bytes, requests));
        Self {
            depth,
            registrations,
        }
    }

    async fn register(&self, id: u32, route: Route) -> Result<()> {
        let (ready, result) = oneshot::channel();
        self.registrations
            .send(Register { id, route, ready })
            .await
            .map_err(|_| QuinnBulkError::Closed)?;
        result.await.map_err(|_| QuinnBulkError::Closed)?
    }

    pub async fn sending(&self, id: u32, data: mpsc::Sender<Packet>) -> Result<()> {
        self.register(id, Route { data, init: None }).await
    }

    pub async fn receiving(&self, id: u32, data: mpsc::Sender<Packet>) -> Result<Control> {
        let (tx, rx) = oneshot::channel();
        self.register(
            id,
            Route {
                data,
                init: Some(tx),
            },
        )
        .await?;
        rx.await.map_err(|_| QuinnBulkError::Closed)
    }
}

// Read only the fixed-size transfer preamble here. Keep allocations for
// manifests, decompression and file writes behind the transfer's own credit.
async fn preamble((send, mut recv): (SendStream, RecvStream)) -> Result<(u32, Control)> {
    let mut len = [0; 4];
    recv.read_exact(&mut len).await?;
    let mut bytes = [0; 21];
    if u32::from_be_bytes(len) as usize != bytes.len() {
        return Err(QuinnBulkError::Protocol(
            "invalid transfer preamble size".into(),
        ));
    }
    recv.read_exact(&mut bytes).await?;
    let msg = ControlMessage::decode_body(&bytes)?;
    let ControlMessage::TransferInit {
        transfer_id,
        use_uni_fallback: false,
        ..
    } = msg
    else {
        return Err(QuinnBulkError::Protocol(
            "expected datagram TransferInit".into(),
        ));
    };
    Ok((transfer_id, (send, recv, msg)))
}

fn packet_id(raw: &Bytes) -> Option<u32> {
    Some(match WireDatagram::decode(raw.clone()).ok()? {
        WireDatagram::Data { header, .. }
        | WireDatagram::Parity { header, .. }
        | WireDatagram::Probe { header } => header.transfer_id,
        WireDatagram::GenDescriptor(d) => d.transfer_id,
        WireDatagram::Feedback(f) => f.transfer_id,
        WireDatagram::RelayFeedback(_) => return None,
    })
}

async fn dispatch(
    conns: Vec<Connection>,
    depth: usize,
    rx_bytes: usize,
    mut requests: mpsc::Receiver<Register>,
) {
    // At most a quarter of the aggregate reassembly budget in early traffic.
    // Never block unrelated transfers on a congested or cancelled consumer.
    let early_cap = (rx_bytes / 8192).clamp(1, 4096);
    let mut early = VecDeque::<(u32, Packet)>::new();
    let mut pending = HashMap::<u32, Control>::new();
    let mut routes = HashMap::<u32, Route>::new();
    let mut streams = JoinSet::new();
    let mut readers = JoinSet::new();
    let (tx, mut packets) = mpsc::channel(128);
    for (pid, c) in conns.iter().enumerate() {
        if c.max_datagram_size().is_none() {
            continue;
        }
        let c = c.clone();
        let tx = tx.clone();
        readers.spawn(async move {
            while let Ok(raw) = c.read_datagram().await {
                if raw.len() <= DATAGRAM_LIMIT && tx.send((pid as u16, raw)).await.is_err() {
                    break;
                }
            }
        });
    }
    drop(tx);
    loop {
        tokio::select! {
            request = requests.recv() => {
                let Some(Register{id, mut route, ready}) = request else {break};
                routes.retain(|_,r| !r.data.is_closed());
                if ready.is_closed() {continue;}
                if routes.len() >= depth || routes.contains_key(&id) {
                    let _ = ready.send(Err(QuinnBulkError::Protocol(
                        "duplicate transfer ID or pipeline depth exceeded".into(),
                    )));
                    continue;
                }
                if let Some(ctrl) = pending.remove(&id) {
                    let Some(init) = route.init.take() else {
                        let _ = ready.send(Err(QuinnBulkError::Protocol("conflicting transfer ID".into())));
                        pending.insert(id, ctrl);
                        continue;
                    };
                    let _ = init.send(ctrl);
                }
                early.retain(|(tid,pkt)| {
                    if *tid == id {
                        let _ = route.data.try_send(pkt.clone());
                        false
                    } else {true}
                });
                routes.insert(id,route);
                let _ = ready.send(Ok(()));
            }
            stream = conns[0].accept_bi(), if streams.len() < depth => {
                let Ok(stream) = stream else {break};
                // A reordered or incomplete header must not stall other streams.
                streams.spawn(tokio::time::timeout(Duration::from_secs(30), preamble(stream)));
            }
            result = streams.join_next(), if !streams.is_empty() => {
                // A peer may cancel before finishing its preamble. Only
                // the stream involved is lost, the other routes stay live.
                let Some(Ok(Ok(Ok((id,ctrl))))) = result else {continue};
                if let Some(route) = routes.get_mut(&id) {
                    if route.data.is_closed() {continue;}
                    let Some(init) = route.init.take() else {continue};
                    let _ = init.send(ctrl);
                } else if pending.len() < depth {
                    pending.entry(id).or_insert(ctrl);
                }
            }
            packet = packets.recv() => {
                let Some(packet) = packet else {break};
                let Some(id) = packet_id(&packet.1) else {continue};
                if let Some(route) = routes.get(&id) {
                    let _ = route.data.try_send(packet);
                } else {
                    if early.len() >= early_cap {early.pop_front();}
                    early.push_back((id,packet));
                }
            }
        }
    }
}
