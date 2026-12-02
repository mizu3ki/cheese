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
    task::{Id, JoinSet},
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

#[derive(Default)]
struct DroppedDatagrams {
    queue_full: usize,
    flow_limit: usize,
}

struct ActiveFlow {
    sender: Sender<Vec<u8>>,
    worker: Id,
}

struct Flow<S> {
    key: FlowKey,
    inbound: Arc<str>,
    association: Arc<S>,
}

pub(super) async fn serve<S: DatagramSession>(
    state: &Arc<State>,
    inbound: &str,
    association: S,
) -> io::Result<()> {
    let association = Arc::new(association);
    let inbound: Arc<str> = inbound.into();
    let mut flows = HashMap::new();
    let mut workers = JoinSet::new();
    let mut dropped = DroppedDatagrams::default();
    loop {
        tokio::select! {
            packet = association.recv() => {
                enqueue(packet?, &mut flows, &mut workers, state, &inbound, &association, &mut dropped);
            }
            Some(result) = workers.join_next_with_id(), if !workers.is_empty() => {
                match result {
                    Ok((id, key)) => {
                        if flows.get(&key).is_some_and(|flow| flow.worker == id) {
                            flows.remove(&key);
                        }
                    }
                    Err(error) => {
                        flows.retain(|_, flow| flow.worker != error.id());
                        tracing::warn!(tag = &*inbound, %error, "UDP flow task failed");
                    }
                }
            }
        }
    }
}

fn enqueue<S: DatagramSession>(
    packet: Datagram,
    flows: &mut HashMap<FlowKey, ActiveFlow>,
    workers: &mut JoinSet<FlowKey>,
    state: &Arc<State>,
    inbound: &Arc<str>,
    association: &Arc<S>,
    dropped: &mut DroppedDatagrams,
) {
    let key = FlowKey {
        source: packet.source,
        destination: packet.destination,
    };
    let first = match flows.get(&key) {
        Some(flow) => match flow.sender.try_send(packet.payload) {
            Ok(()) => return,
            Err(TrySendError::Full(_)) => {
                log_drop(&mut dropped.queue_full, "queue_full", inbound, &key);
                return;
            }
            Err(TrySendError::Closed(packet)) => {
                flows.remove(&key);
                packet
            }
        },
        None => packet.payload,
    };
    if flows.len() >= MAX_FLOWS {
        log_drop(&mut dropped.flow_limit, "flow_limit", inbound, &key);
        return;
    }
    let (sender, queue) = mpsc::channel(QUEUED_PACKETS);
    let flow = Arc::new(Flow {
        key: key.clone(),
        inbound: inbound.clone(),
        association: association.clone(),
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
            worker: worker.id(),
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
        let decision = state
            .router
            .select(
                state.outbounds.as_ref(),
                Some((&self.inbound, self.key.source)),
                &self.key.destination,
                self.association.auth_user(),
                Network::Udp,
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
        let (upstream, target) =
            open(&state.outbounds, outbound, &selection, &pending[0], &trace).await?;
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

    async fn reply(&self, packet: &[u8]) -> io::Result<()> {
        // Preserve the client's logical destination across DNS and route overrides.
        self.association
            .send(self.key.source, &self.key.destination, packet)
            .await
    }

    async fn relay(
        &self,
        upstream: udp::Session,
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
                    let size = received?;
                    self.reply(&buffer[..size]).await?;
                    if let Some(connection) = entry { connection.download(size); }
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

async fn open<'a>(
    outbounds: &Outbounds,
    outbound: usize,
    selection: &'a Selection,
    first: &[u8],
    trace: &RouteTrace,
) -> io::Result<(udp::Session, &'a Destination)> {
    let mut error = io::Error::new(io::ErrorKind::NotFound, "no UDP route target");
    for target in &selection.targets {
        let result = trace
            .dial(async {
                let upstream = outbounds
                    .open_udp(outbound, target)
                    .await?
                    .connect()
                    .await?;
                upstream.send(first).await?;
                Ok(upstream)
            })
            .await;
        match result {
            Ok(upstream) => return Ok((upstream, target)),
            Err(failed) => error = failed,
        }
    }
    Err(error)
}
