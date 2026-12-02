use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    num::NonZeroUsize,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

use cheese_transport::{
    inbound::{NatBehavior, UdpNat},
    socket::Options,
    tcp::Destination,
    udp::{Association, DatagramPath, matches_source},
};
use tokio::{net::UdpSocket, sync::mpsc, task::AbortHandle};
use tokio_util::bytes::Bytes;

use super::{FlowKey, QUEUED_PACKETS};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Remote {
    Any,
    Address(IpAddr),
    Endpoint(Destination),
}

impl Remote {
    fn new(policy: NatBehavior, target: &Destination) -> Self {
        match (policy, target) {
            (NatBehavior::EndpointIndependent, _) => Self::Any,
            (NatBehavior::AddressDependent, Destination::Ip(address)) => {
                Self::Address(address.ip())
            }
            _ => Self::Endpoint(target.clone()),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Key {
    client: SocketAddr,
    remote: Remote,
    outbound: usize,
    revision: u64,
    kind: Kind,
    aliased_destination: Option<Destination>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum Kind {
    Direct {
        ipv6: bool,
        options: usize,
        interface_index: Option<u32>,
        interfaces: Vec<String>,
    },
    Proxy,
    Fixed(Destination),
}

pub(super) struct Pool {
    maps: Mutex<HashMap<Key, Weak<Mapping>>>,
    limit: usize,
}

impl Pool {
    pub(super) fn new(limit: Option<NonZeroUsize>) -> Self {
        Self {
            maps: Mutex::default(),
            limit: limit.map_or(super::MAX_FLOWS, NonZeroUsize::get),
        }
    }

    pub(super) async fn open(
        &self,
        flow: &FlowKey,
        policy: UdpNat,
        outbound: usize,
        revision: u64,
        path: DatagramPath,
        packet: &[u8],
    ) -> io::Result<Lease> {
        let mut key = Key {
            client: flow.source,
            remote: Remote::new(policy.mapping, &flow.destination),
            outbound,
            revision,
            kind: Kind::Proxy,
            aliased_destination: None,
        };
        match path {
            DatagramPath::Proxy(relay, peer) => {
                if !relay.supports_multiple_targets() {
                    key.kind = Kind::Fixed(peer.clone());
                }
                let lease = self.attach_carrier(key, policy.filtering, flow, peer, || {
                    Ok(Carrier::Proxy(relay))
                })?;
                lease.send(packet).await?;
                Ok(lease)
            }
            DatagramPath::Direct(addresses) => {
                self.direct(key, policy, flow, addresses, None, packet)
                    .await
            }
            DatagramPath::DirectWith(addresses, options) => {
                self.direct(key, policy, flow, addresses, Some(options), packet)
                    .await
            }
        }
    }

    async fn direct(
        &self,
        mut key: Key,
        policy: UdpNat,
        flow: &FlowKey,
        addresses: Vec<SocketAddr>,
        options: Option<Arc<Options>>,
        packet: &[u8],
    ) -> io::Result<Lease> {
        let mut error = io::Error::new(io::ErrorKind::NotFound, "no UDP destination");
        for address in addresses {
            let defaults = Options::default();
            let socket_options = options.as_deref().unwrap_or(&defaults);
            let (interface_index, interfaces) = match socket_options.udp_egress(address) {
                Ok(binding) => binding,
                Err(failure) => {
                    error = failure;
                    continue;
                }
            };
            key.kind = Kind::Direct {
                ipv6: address.is_ipv6(),
                options: options
                    .as_ref()
                    .map_or(0, |options| Arc::as_ptr(options) as usize),
                interface_index,
                interfaces,
            };
            let result = self.attach_carrier(
                key.clone(),
                policy.filtering,
                flow,
                Destination::Ip(address),
                || {
                    let socket = socket_options
                        .bind_udp_to(socket_options.source_address(address), address)?;
                    Ok(Carrier::Direct(socket))
                },
            );
            match result {
                Ok(lease) => match lease.send(packet).await {
                    Ok(()) => return Ok(lease),
                    Err(failure) => error = failure,
                },
                Err(failure) => error = failure,
            }
        }
        Err(error)
    }

    fn attach_carrier(
        &self,
        mut key: Key,
        filtering: NatBehavior,
        flow: &FlowKey,
        target: Destination,
        open: impl FnOnce() -> io::Result<Carrier>,
    ) -> io::Result<Lease> {
        let mut maps = self.maps.lock().unwrap();
        if let Some(mapping) = maps.get(&key).and_then(Weak::upgrade)
            && !mapping.worker.is_finished()
        {
            if !mapping.conflicts(&flow.destination, &target) {
                return mapping.attach(flow, target);
            }
            // Two logical destinations rewritten to the same wire endpoint
            // need separate carriers so a reply can be reversed unambiguously.
            key.aliased_destination = Some(flow.destination.clone());
            if let Some(mapping) = maps.get(&key).and_then(Weak::upgrade)
                && !mapping.worker.is_finished()
            {
                return mapping.attach(flow, target);
            }
        }
        maps.retain(|_, mapping| mapping.upgrade().is_some_and(|m| !m.worker.is_finished()));
        let carrier = open()?;
        if maps.len() >= self.limit
            && let Some((key, mapping)) = maps
                .iter()
                .filter_map(|(key, mapping)| Some((key.clone(), mapping.upgrade()?)))
                .min_by_key(|(_, mapping)| mapping.contacts.lock().unwrap().last)
        {
            maps.remove(&key);
            mapping.close();
        }
        let mapping = Mapping::new(carrier, filtering);
        maps.insert(key, Arc::downgrade(&mapping));
        mapping.attach(flow, target)
    }
}

struct Mapping {
    carrier: Arc<Carrier>,
    contacts: Arc<Mutex<Contacts>>,
    worker: AbortHandle,
    next: AtomicU64,
}

struct Contacts {
    peers: Vec<Contact>,
    last: Instant,
    closed: bool,
}

struct Contact {
    id: u64,
    target: Destination,
    requested: Destination,
    client_ipv6: bool,
    replies: mpsc::Sender<Reply>,
}

enum Carrier {
    Direct(UdpSocket),
    Proxy(Box<dyn Association>),
}

impl Carrier {
    async fn recv(&self, buffer: &mut [u8]) -> io::Result<(Destination, Bytes)> {
        match self {
            Self::Direct(socket) => {
                let (size, address) = socket.recv_from(buffer).await?;
                Ok((
                    Destination::Ip(address),
                    Bytes::copy_from_slice(&buffer[..size]),
                ))
            }
            Self::Proxy(relay) => relay.recv_packet().await,
        }
    }
}

impl Mapping {
    fn new(carrier: Carrier, filtering: NatBehavior) -> Arc<Self> {
        let carrier = Arc::new(carrier);
        let contacts = Arc::new(Mutex::new(Contacts {
            peers: Vec::new(),
            last: Instant::now(),
            closed: false,
        }));
        let reader = carrier.clone();
        let inbox = contacts.clone();
        let worker = tokio::spawn(async move {
            let mut buffer = vec![0; usize::from(u16::MAX)];
            loop {
                match reader.recv(&mut buffer).await {
                    Ok((source, payload)) => {
                        Self::deliver(&mut inbox.lock().unwrap(), filtering, source, payload);
                    }
                    // An unconnected socket can report an error about just one peer.
                    Err(error)
                        if matches!(reader.as_ref(), Carrier::Direct(_))
                            && matches!(
                                error.kind(),
                                io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused
                            ) => {}
                    Err(error) => {
                        tracing::debug!(%error, "UDP NAT receive ended");
                        break;
                    }
                }
            }
            let mut inbox = inbox.lock().unwrap();
            inbox.closed = true;
            inbox.peers.clear();
        });
        Arc::new(Self {
            carrier,
            contacts,
            worker: worker.abort_handle(),
            next: AtomicU64::new(0),
        })
    }

    fn close(&self) {
        self.worker.abort();
        let mut contacts = self.contacts.lock().unwrap();
        contacts.closed = true;
        contacts.peers.clear();
    }

    fn conflicts(&self, requested: &Destination, target: &Destination) -> bool {
        self.contacts
            .lock()
            .unwrap()
            .peers
            .iter()
            .any(|peer| &peer.target == target && &peer.requested != requested)
    }

    fn attach(self: Arc<Self>, flow: &FlowKey, target: Destination) -> io::Result<Lease> {
        let (tx, replies) = mpsc::channel(QUEUED_PACKETS);
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        {
            let mut contacts = self.contacts.lock().unwrap();
            if contacts.closed {
                return Err(io::ErrorKind::NotConnected.into());
            }
            contacts.peers.push(Contact {
                id,
                target: target.clone(),
                requested: flow.destination.clone(),
                client_ipv6: flow.source.is_ipv6(),
                replies: tx,
            });
        }
        Ok(Lease {
            mapping: self,
            target,
            id,
            replies,
        })
    }

    fn deliver(
        contacts: &mut Contacts,
        filtering: NatBehavior,
        source: Destination,
        payload: Bytes,
    ) {
        let exact = contacts
            .peers
            .iter()
            .find(|contact| contact.target == source);
        let exact = exact.or_else(|| {
            contacts.peers.iter().find(|contact| {
                // A numeric address supplied by the proxy for a hostname
                // cannot identify a previously contacted endpoint by itself.
                (filtering == NatBehavior::EndpointIndependent
                    || matches!(source, Destination::Domain(..)))
                    && matches_source(&contact.target, &source)
            })
        });
        if let Some(contact) = exact {
            if contact
                .replies
                .try_send(Reply {
                    source: contact.requested.clone(),
                    payload,
                })
                .is_ok()
            {
                contacts.last = Instant::now();
            }
            return;
        }
        let allowed = match filtering {
            NatBehavior::EndpointIndependent => contacts.peers.first(),
            NatBehavior::AddressDependent => {
                contacts
                    .peers
                    .iter()
                    .find(|contact| match (&contact.target, &source) {
                        (Destination::Ip(target), Destination::Ip(source)) => {
                            target.ip() == source.ip()
                        }
                        (Destination::Domain(target, _), Destination::Domain(source, _)) => {
                            target.eq_ignore_ascii_case(source)
                        }
                        _ => false,
                    })
            }
            NatBehavior::AddressAndPortDependent => None,
        };
        let Some(contact) = allowed else { return };
        if matches!(source, Destination::Ip(address) if address.is_ipv6() == contact.client_ipv6)
            && contact.replies.try_send(Reply { source, payload }).is_ok()
        {
            contacts.last = Instant::now();
        }
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

pub(super) struct Reply {
    pub(super) source: Destination,
    pub(super) payload: Bytes,
}

pub(super) struct Lease {
    mapping: Arc<Mapping>,
    target: Destination,
    id: u64,
    pub(super) replies: mpsc::Receiver<Reply>,
}

impl Lease {
    pub(super) async fn send(&self, packet: &[u8]) -> io::Result<()> {
        if self.mapping.contacts.lock().unwrap().closed {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        let result = match (self.mapping.carrier.as_ref(), &self.target) {
            (Carrier::Direct(socket), Destination::Ip(address)) => {
                socket.send_to(packet, address).await.map(|_| ())
            }
            (Carrier::Proxy(relay), target) => relay.send_to(target, packet).await,
            _ => unreachable!("native UDP uses numeric targets"),
        };
        if result.is_ok() {
            self.mapping.contacts.lock().unwrap().last = Instant::now();
        }
        result
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.mapping
            .contacts
            .lock()
            .unwrap()
            .peers
            .retain(|contact| contact.id != self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn connect(
        pool: &Pool,
        mapping: NatBehavior,
        filtering: NatBehavior,
        requested: SocketAddr,
        actual: SocketAddr,
        packet: &[u8],
    ) -> Lease {
        pool.open(
            &FlowKey {
                source: "198.18.4.1:54000".parse().unwrap(),
                destination: Destination::Ip(requested),
            },
            UdpNat { mapping, filtering },
            0,
            0,
            DatagramPath::Direct(vec![actual]),
            packet,
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn mapping_and_filtering_are_independent() {
        let peers = [
            "127.0.0.1:1234".parse().unwrap(),
            "127.0.0.1:1235".parse().unwrap(),
            "127.0.0.2:1234".parse().unwrap(),
        ];
        let policies = [
            NatBehavior::EndpointIndependent,
            NatBehavior::AddressDependent,
            NatBehavior::AddressAndPortDependent,
        ];
        for (index, mapping) in policies.into_iter().enumerate() {
            for (strength, filtering) in policies.into_iter().enumerate() {
                let pool = Pool::new(None);
                let mut first = connect(&pool, mapping, filtering, peers[0], peers[0], b"").await;
                // Deliver source tuples without relying on the machine's IPv4 aliases.
                // Only the first peer has been contacted at this point.
                for (i, peer) in peers.into_iter().enumerate() {
                    Mapping::deliver(
                        &mut first.mapping.contacts.lock().unwrap(),
                        filtering,
                        Destination::Ip(peer),
                        Bytes::new(),
                    );
                    let reply = first.replies.try_recv();
                    if i == 0 || strength == 0 || (i == 1 && strength == 1) {
                        let reply = reply.unwrap();
                        assert_eq!(reply.source, Destination::Ip(peer));
                        assert!(reply.payload.is_empty());
                    } else {
                        assert!(reply.is_err());
                    }
                }
                let same_host = connect(&pool, mapping, filtering, peers[1], peers[1], b"").await;
                let other_host = connect(&pool, mapping, filtering, peers[2], peers[2], b"").await;
                assert_eq!(Arc::ptr_eq(&first.mapping, &same_host.mapping), index < 2);
                assert_eq!(Arc::ptr_eq(&first.mapping, &other_host.mapping), index == 0);
            }
        }
    }

    #[tokio::test]
    async fn the_capacity_limit_evicts_mappings_and_closes_their_leases() {
        let pool = Pool::new(NonZeroUsize::new(1));
        let policy = NatBehavior::EndpointIndependent;
        let first = "203.0.113.5:1234".parse().unwrap();
        let second = "203.0.113.6:1234".parse().unwrap();
        let target = "127.0.0.1:51234".parse().unwrap();

        let mut lease = connect(&pool, policy, policy, first, target, b"").await;
        let other = connect(&pool, policy, policy, second, target, b"").await;
        // These targets coincide on the wire, so a separate mapping is needed.
        assert!(!Arc::ptr_eq(&lease.mapping, &other.mapping));
        assert!(lease.replies.recv().await.is_none());
        assert_eq!(
            lease.send(b"evicted").await.unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
    }

    #[tokio::test]
    async fn receives_with_the_original_destination_after_route_override() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let actual = upstream.local_addr().unwrap();
        let requested = "203.0.113.5:1234".parse().unwrap();
        let pool = Pool::new(None);
        let mut lease = connect(
            &pool,
            NatBehavior::EndpointIndependent,
            NatBehavior::AddressAndPortDependent,
            requested,
            actual,
            b"hello",
        )
        .await;
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let mut bytes = [0; 5];
            let (size, source) = upstream.recv_from(&mut bytes).await.unwrap();
            assert_eq!(&bytes[..size], b"hello");
            upstream.send_to(b"world", source).await.unwrap();
            let reply = lease.replies.recv().await.unwrap();
            assert_eq!(reply.source, Destination::Ip(requested));
            assert_eq!(reply.payload.as_ref(), b"world");
        })
        .await
        .unwrap();
    }
}
