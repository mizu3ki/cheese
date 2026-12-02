mod nat;

use cheese_router::{RouteDecision, RouteError, Selection};
use std::{collections::HashMap, io, net::SocketAddr, sync::Arc, time::Duration};

use cheese_rules::{MatchContext, Network};
use cheese_transport::{
    inbound::{Datagram, DatagramSession},
    tcp::Destination,
    udp,
};
use tokio::{
    sync::mpsc::{self, Sender, error::TrySendError},
    task::{AbortHandle, JoinSet},
    time::{Instant, sleep},
};

use super::{
    State,
    connections::{Cancellation, Registration},
    outbound::{Outbounds, RouteTrace},
    sniff::DatagramSniffer,
};

const FLOW_IDLE: Duration = Duration::from_secs(300);
const MAX_FLOWS: usize = 128;
const QUEUED_PACKETS: usize = 8;
const DNS_CONCURRENCY: usize = 16;

#[derive(Clone, Hash, PartialEq, Eq)]
struct FlowKey {
    source: SocketAddr,
    destination: Destination,
}

struct Flows {
    active: HashMap<FlowKey, ActiveFlow>,
    nat: Arc<nat::Pool>,
    dropped: DroppedDatagrams,
}

#[derive(Default)]
struct DroppedDatagrams {
    queue_full: usize,
    flow_limit: usize,
}

struct ActiveFlow {
    sender: Sender<Vec<u8>>,
    worker: AbortHandle,
    last_packet: Instant,
}

struct Flow<S> {
    key: FlowKey,
    inbound: Arc<str>,
    association: Arc<S>,
    nat: Arc<nat::Pool>,
}

pub(super) async fn serve<S: DatagramSession>(
    state: &Arc<State>,
    inbound: &str,
    association: S,
) -> io::Result<()> {
    let association = Arc::new(association);
    let inbound: Arc<str> = inbound.into();
    let mut flows = Flows {
        active: HashMap::new(),
        nat: Arc::new(nat::Pool::new(association.flow_limit())),
        dropped: DroppedDatagrams::default(),
    };
    let mut workers = JoinSet::new();
    loop {
        tokio::select! {
            packet = association.recv() => {
                enqueue(packet?, &mut flows, &mut workers, state, &inbound, &association);
            }
            Some(result) = workers.join_next_with_id(), if !workers.is_empty() => {
                match result {
                    Ok((id, key)) => {
                        if flows.active.get(&key).is_some_and(|flow| flow.worker.id() == id) {
                            flows.active.remove(&key);
                        }
                    }
                    Err(error) if !error.is_cancelled() => {
                        flows.active.retain(|_, flow| flow.worker.id() != error.id());
                        tracing::warn!(tag = &*inbound, %error, "UDP flow task failed");
                    }
                    Err(_) => {}
                }
            }
        }
    }
}

fn enqueue<S: DatagramSession>(
    packet: Datagram,
    flows: &mut Flows,
    workers: &mut JoinSet<FlowKey>,
    state: &Arc<State>,
    inbound: &Arc<str>,
    association: &Arc<S>,
) {
    let Flows {
        active: flows,
        nat,
        dropped,
    } = flows;
    let key = FlowKey {
        source: packet.source,
        destination: packet.destination,
    };
    let first = match flows.get_mut(&key) {
        Some(flow) => {
            flow.last_packet = Instant::now();
            match flow.sender.try_send(packet.payload) {
                Ok(()) => return,
                Err(TrySendError::Full(_)) => {
                    log_drop(&mut dropped.queue_full, "queue_full", inbound, &key);
                    return;
                }
                Err(TrySendError::Closed(packet)) => {
                    flows.remove(&key);
                    packet
                }
            }
        }
        None => packet.payload,
    };
    let limit = association.flow_limit().map(std::num::NonZeroUsize::get);
    // A mapping can serve many routed destinations. Bound routing tasks separately.
    let routing_limit = if association.udp_nat().is_some() {
        limit.unwrap_or(MAX_FLOWS).saturating_add(MAX_FLOWS)
    } else {
        limit.unwrap_or(MAX_FLOWS)
    };
    if flows.len() >= routing_limit {
        if limit.is_none() {
            log_drop(&mut dropped.flow_limit, "flow_limit", inbound, &key);
            return;
        }
        if let Some(oldest) = flows
            .iter()
            .min_by_key(|(_, flow)| flow.last_packet)
            .map(|(key, _)| key.clone())
            && let Some(evicted) = flows.remove(&oldest)
        {
            evicted.worker.abort();
        }
    }
    let (sender, queue) = mpsc::channel(QUEUED_PACKETS);
    let flow = Arc::new(Flow {
        key: key.clone(),
        inbound: inbound.clone(),
        association: association.clone(),
        nat: nat.clone(),
    });
    let state = state.clone();
    let worker = workers.spawn(async move {
        if let Err(error) = flow.run(&state, first, queue).await {
            tracing::debug!(tag = &*flow.inbound, source = %flow.key.source, destination = ?flow.key.destination, %error, "UDP flow ended");
        }
        flow.key.clone()
    });
    flows.insert(
        key,
        ActiveFlow {
            sender,
            worker,
            last_packet: Instant::now(),
        },
    );
}

fn log_drop(count: &mut usize, reason: &str, inbound: &str, key: &FlowKey) {
    *count = count.saturating_add(1);
    // Report the first drop per reason, then sample sustained overload.
    if count.is_power_of_two() {
        tracing::debug!(
            inbound, source = %key.source, destination = ?key.destination, reason,
            dropped = *count, "UDP datagram dropped"
        );
    }
}

impl<S: DatagramSession> Flow<S> {
    async fn run(
        self: &Arc<Self>,
        state: &State,
        first: Vec<u8>,
        queue: mpsc::Receiver<Vec<u8>>,
    ) -> io::Result<()> {
        let mut sniffer = DatagramSniffer {
            pending: vec![first],
            queue,
        };
        if state.intercepts_dns(&self.inbound, &self.key.destination) {
            return self
                .serve_dns(&state.outbounds, sniffer.pending, sniffer.queue)
                .await;
        }
        let decision = state
            .select(
                &self.inbound,
                self.key.source,
                &self.key.destination,
                MatchContext {
                    auth_user: self.association.auth_user(),
                    network: Some(Network::Udp),
                    ..Default::default()
                },
                &mut sniffer,
            )
            .await;
        let DatagramSniffer { pending, queue } = sniffer;
        match decision {
            Ok(RouteDecision::Dial(selection)) => {
                self.forward(state, selection, pending, queue).await
            }
            Ok(RouteDecision::HijackDns) => self.serve_dns(&state.outbounds, pending, queue).await,
            Err(RouteError::Resolve(error)) => Err(error),
            Err(RouteError::Rejected) => Ok(()),
            Err(RouteError::Unavailable) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "UDP route action or outbound unavailable",
            )),
        }
    }

    async fn forward(
        &self,
        state: &State,
        selection: Selection,
        pending: Vec<Vec<u8>>,
        queue: mpsc::Receiver<Vec<u8>>,
    ) -> io::Result<()> {
        let outbound = state
            .outbounds
            .index(Some(&selection.outbound))
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "route outbound disappeared"))?;
        let trace = state.outbounds.trace(outbound, Network::Udp);
        let (upstream, target) = self
            .open(&state.outbounds, outbound, &selection, &pending[0], &trace)
            .await?;
        let flow = super::connections::Flow {
            inbound: &self.inbound,
            inbound_kind: state.inbound_kind(&self.inbound),
            network: Network::Udp,
            peer: self.key.source,
            requested: &self.key.destination,
            target,
            selection: &selection,
        };
        let entry = state.register(flow, trace.chains);
        let mut cancellation = Cancellation::new(trace.tokens, entry.as_ref());
        if let Some(connection) = &entry {
            connection.upload(pending[0].len());
        }
        let forward = async {
            for packet in &pending[1..] {
                upstream.send(packet).await?;
                if let Some(connection) = &entry {
                    connection.upload(packet.len());
                }
            }
            self.relay(upstream, queue, entry.as_ref()).await
        };
        tokio::select! {
            biased;
            () = cancellation.wait() => Ok(()),
            result = forward => result,
        }
    }

    async fn open<'a>(
        &self,
        outbounds: &Outbounds,
        outbound: usize,
        selection: &'a Selection,
        first: &[u8],
        trace: &RouteTrace,
    ) -> io::Result<(Upstream, &'a Destination)> {
        let mut error = io::Error::new(io::ErrorKind::NotFound, "no UDP route target");
        for target in &selection.targets {
            let result = trace
                .dial(async {
                    let path = outbounds.open_udp(outbound, target).await?;
                    match self.association.udp_nat() {
                        Some(policy) => self
                            .nat
                            .open(&self.key, policy, outbound, trace.revision, path, first)
                            .await
                            .map(Upstream::Nat),
                        None => {
                            let session = path.connect().await?;
                            session.send(first).await?;
                            Ok(Upstream::Session(session))
                        }
                    }
                })
                .await;
            match result {
                Ok(upstream) => return Ok((upstream, target)),
                Err(failed) => error = failed,
            }
        }
        Err(error)
    }

    async fn reply(&self, packet: &[u8]) -> io::Result<()> {
        // Preserve the client's logical destination across DNS and route overrides.
        self.association
            .send(self.key.source, &self.key.destination, packet)
            .await
    }

    async fn relay(
        &self,
        mut upstream: Upstream,
        mut queue: mpsc::Receiver<Vec<u8>>,
        entry: Option<&Registration>,
    ) -> io::Result<()> {
        let duration = self.association.idle_timeout().unwrap_or(FLOW_IDLE);
        let idle = sleep(duration);
        tokio::pin!(idle);
        let mut buffer = vec![0; usize::from(u16::MAX)];
        loop {
            tokio::select! {
                packet = queue.recv() => {
                    let Some(packet) = packet else { return Ok(()) };
                    upstream.send(&packet).await?;
                    if let Some(connection) = entry { connection.upload(packet.len()); }
                }
                received = upstream.recv(&mut buffer) => {
                    let (source, payload) = received?;
                    self.association.send(self.key.source, source.as_ref().unwrap_or(&self.key.destination), payload).await?;
                    if let Some(connection) = entry { connection.download(payload.len()); }
                }
                () = &mut idle => return Ok(()),
            }
            idle.as_mut().reset(Instant::now() + duration);
        }
    }

    async fn serve_dns(
        self: &Arc<Self>,
        outbounds: &Arc<Outbounds>,
        pending: Vec<Vec<u8>>,
        mut queue: mpsc::Receiver<Vec<u8>>,
    ) -> io::Result<()> {
        let mut exchanges = JoinSet::new();
        for packet in pending {
            self.start_exchange(outbounds, packet, &mut exchanges);
        }
        let duration = self.association.idle_timeout().unwrap_or(FLOW_IDLE);
        let idle = sleep(duration);
        tokio::pin!(idle);
        loop {
            tokio::select! {
                packet = queue.recv(), if exchanges.len() < DNS_CONCURRENCY => {
                    let Some(packet) = packet else { return Ok(()) };
                    self.start_exchange(outbounds, packet, &mut exchanges);
                    idle.as_mut().reset(Instant::now() + duration);
                }
                _ = exchanges.join_next(), if !exchanges.is_empty() => {}
                () = &mut idle => return Ok(()),
            }
        }
    }

    fn start_exchange(
        self: &Arc<Self>,
        outbounds: &Arc<Outbounds>,
        packet: Vec<u8>,
        exchanges: &mut JoinSet<()>,
    ) {
        let flow = self.clone();
        let outbounds = outbounds.clone();
        exchanges.spawn(async move {
            let context = MatchContext {
                inbound: Some(&flow.inbound),
                source_ip: Some(flow.key.source.ip()),
                source_port: flow.key.source.port(),
                auth_user: flow.association.auth_user(),
                network: Some(Network::Udp),
                protocol: Some("dns"),
                ..Default::default()
            };
            if let cheese_transport::dns::Reply::Message(response) =
                outbounds.answer_dns(&packet, &context, true).await
                && let Err(error) = flow.reply(&response).await
            {
                tracing::debug!(%error, "intercepted UDP DNS exchange failed");
            }
        });
    }
}

enum Upstream {
    Session(udp::Session),
    Nat(nat::Lease),
}

impl Upstream {
    async fn send(&self, bytes: &[u8]) -> io::Result<()> {
        match self {
            Self::Session(session) => session.send(bytes).await,
            Self::Nat(lease) => lease.send(bytes).await,
        }
    }

    async fn recv<'a>(
        &'a mut self,
        buffer: &'a mut [u8],
    ) -> io::Result<(Option<Destination>, &'a [u8])> {
        Ok(match self {
            Self::Session(session) => {
                let size = session.recv(buffer).await?;
                (None, &buffer[..size])
            }
            Self::Nat(lease) => {
                let reply = lease
                    .replies
                    .recv()
                    .await
                    .ok_or(io::ErrorKind::ConnectionAborted)?;
                let data = buffer.get_mut(..reply.payload.len()).ok_or(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "UDP NAT response exceeds receive buffer",
                ))?;
                data.copy_from_slice(&reply.payload);
                (Some(reply.source), data)
            }
        })
    }
}
