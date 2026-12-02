use std::{io, net::SocketAddr, sync::Arc};

use crate::{Datagram, Message, Resolver, exchange_over_tcp, exchange_over_udp};
use cheese_rules::{MatchContext, Network};
use cheese_transport::{
    dns::{Protocol, SecureClient},
    stream::{DialOptions, Open, StreamDialer},
    tcp::Destination,
    udp::{self, DatagramDialer, DatagramPath},
};
use tokio::{net::UdpSocket, time::Instant};

use super::{NetworkContext, invalid, mapping::FakeIp, platform};
use crate::runtime::{DnsRuntime, DnsServer, DomainResolverConfig};

#[derive(Clone)]
pub(super) enum Server {
    Local(Arc<platform::Local>),
    FakeIp(Arc<FakeIp>),
    Remote(Remote),
    Platform(Arc<platform::Server>),
}

#[derive(Clone)]
pub(super) struct Remote {
    pub(super) protocol: Protocol,
    secure: Option<Arc<SecureClient>>,
    target: Destination,
    pub detour: Option<String>,
    pub outbound: Option<usize>,
    pub bootstrap: Option<DomainResolverConfig>,
    socket: Arc<cheese_transport::socket::Options>,
    connect_timeout: Option<std::time::Duration>,
}

impl Server {
    pub fn from_config(
        config: &DnsServer,
        clock: Option<Arc<dyn cheese_tls::TimeProvider>>,
        platform: &platform::Registry,
        cache: Option<&crate::runtime::CacheFile>,
        neighbors: &Arc<platform::Neighbors>,
    ) -> io::Result<Self> {
        Ok(match config {
            DnsServer::Local {
                prefer_go,
                neighbor_domain,
                detour,
            } => Self::Local(Arc::new(platform::Local::new(
                *prefer_go,
                neighbor_domain.clone(),
                neighbors.clone(),
                detour.clone(),
                platform.service().map(|(config, _)| config.address),
            ))),
            DnsServer::FakeIp { v4, v6 } => Self::FakeIp(Arc::new(FakeIp::new(*v4, *v6, cache)?)),
            DnsServer::Remote(remote) => Self::Remote(Remote {
                protocol: remote.protocol,
                target: remote.target.clone(),
                detour: remote.detour.clone(),
                outbound: None,
                bootstrap: remote.bootstrap.clone(),
                socket: Arc::new(remote.socket.clone()),
                connect_timeout: remote.connect_timeout,
                secure: remote
                    .secure
                    .as_ref()
                    .map(|tls| SecureClient::new(remote.protocol, tls(clock)?).map(Arc::new))
                    .transpose()?,
            }),
            config => Self::Platform(Arc::new(platform.build(config)?)),
        })
    }

    pub async fn prefers(&self, name: &str) -> bool {
        match self {
            Self::Platform(server) => server.prefers(name),
            Self::Local(server) => server.prefers(name).await,
            _ => false,
        }
    }

    pub fn kind(&self) -> &str {
        match self {
            Self::Local(_) => "local",
            Self::FakeIp(_) => "fakeip",
            Self::Remote(server) => server.protocol.name(),
            Self::Platform(server) => server.kind(),
        }
    }

    pub fn zero_id(&self) -> bool {
        matches!(self, Self::Remote(server) if matches!(server.protocol, Protocol::Https | Protocol::H3 | Protocol::Quic))
    }

    pub async fn exchange(
        &self,
        runtime: &Arc<DnsRuntime>,
        outbounds: &dyn NetworkContext,
        query: &Message,
        deadline: Instant,
    ) -> io::Result<Message> {
        match self {
            Self::Local(server) => server.exchange(query, deadline, Some(outbounds)).await,
            Self::FakeIp(server) => server.exchange(query).await,
            Self::Remote(server) => server.exchange(runtime, outbounds, query, deadline).await,
            Self::Platform(server) => server.exchange(outbounds, query, deadline).await,
        }
    }
}

impl Remote {
    async fn exchange(
        &self,
        runtime: &Arc<DnsRuntime>,
        outbounds: &dyn NetworkContext,
        query: &Message,
        deadline: Instant,
    ) -> io::Result<Message> {
        let destinations = self.destinations(runtime, outbounds).await?;
        self.exchange_candidates(outbounds, &destinations, query, deadline)
            .await
    }

    async fn exchange_candidates(
        &self,
        outbounds: &dyn NetworkContext,
        destinations: &[Destination],
        query: &Message,
        deadline: Instant,
    ) -> io::Result<Message> {
        try_candidates(destinations, deadline, |target| async move {
            self.exchange_target(outbounds,target,query,deadline).await.inspect_err(|error|{
                tracing::debug!(?target,detour=self.detour.as_deref(),%error,"DNS upstream attempt failed");
            })
        }).await
    }

    async fn destinations(
        &self,
        runtime: &Arc<DnsRuntime>,
        outbounds: &dyn NetworkContext,
    ) -> io::Result<Vec<Destination>> {
        let (Destination::Domain(host, port), Some(bootstrap)) = (&self.target, &self.bootstrap)
        else {
            return Ok(vec![self.target.clone()]);
        };
        let addresses = runtime
            .lookup(
                outbounds,
                host,
                Some(&bootstrap.server),
                bootstrap.strategy,
                &MatchContext {
                    network: Some(if self.protocol.datagram() {
                        Network::Udp
                    } else {
                        Network::Tcp
                    }),
                    ..Default::default()
                },
                bootstrap.exchange,
            )
            .await?;
        Ok(addresses
            .into_iter()
            .map(|ip| Destination::Ip(SocketAddr::new(ip, *port)))
            .collect())
    }

    async fn exchange_target(
        &self,
        outbounds: &dyn NetworkContext,
        target: &Destination,
        query: &Message,
        deadline: Instant,
    ) -> io::Result<Message> {
        let path = RemotePath {
            outbounds,
            index: self.outbound,
            socket: Some(self.socket.clone()),
            connect_timeout: self.connect_timeout,
        };
        if let Some(secure) = &self.secure {
            let packet = query.to_vec().map_err(io::Error::other)?;
            let answer = secure.exchange(target, &packet, &path, &path).await?;
            return crate::validate_response(query, &answer);
        }
        if self.protocol == Protocol::Udp {
            let datagram = path.open_datagram(target, DialOptions::FETCH).await?;
            let answer = exchange_udp_path(datagram, query, deadline).await?;
            if !answer.metadata.truncation {
                return Ok(answer);
            }
        }
        let stream = if let Some(index) = self.outbound {
            outbounds.connect_tcp(index, target).await?
        } else if *self.socket == Default::default() && self.connect_timeout.is_none() {
            outbounds.open_dns_socket(target).await?
        } else {
            path.open_stream(target, DialOptions::FETCH).await?
        };
        exchange_over_tcp(stream, query).await
    }
}

pub(super) async fn classic_exchange(
    outbounds: &dyn NetworkContext,
    index: Option<usize>,
    target: SocketAddr,
    query: &Message,
    deadline: Instant,
    socket: Option<Arc<cheese_transport::socket::Options>>,
) -> io::Result<Message> {
    Remote {
        protocol: Protocol::Udp,
        secure: None,
        target: Destination::Ip(target),
        detour: None,
        outbound: index,
        bootstrap: None,
        socket: socket.unwrap_or_default(),
        connect_timeout: None,
    }
    .exchange_candidates(outbounds, &[Destination::Ip(target)], query, deadline)
    .await
}

pub(super) async fn resolved_tls(
    outbounds: &dyn NetworkContext,
    address: SocketAddr,
    name: String,
    query: &Message,
) -> io::Result<Message> {
    let client = SecureClient::new(
        Protocol::Tls,
        cheese_transport::dns::SecureOptions {
            handshake_timeout: None,
            tls: cheese_tls::client_config(None)?,
            server_name: name,
            uri: http::Uri::from_static("https://localhost/dns-query"),
            method: http::Method::POST,
            headers: http::HeaderMap::new(),
        },
    )?;
    let path = RemotePath {
        outbounds,
        index: None,
        socket: None,
        connect_timeout: None,
    };
    let packet = query.to_vec().map_err(io::Error::other)?;
    let answer = client
        .exchange(&Destination::Ip(address), &packet, &path, &path)
        .await?;
    crate::validate_response(query, &answer)
}

struct RemotePath<'a> {
    outbounds: &'a dyn NetworkContext,
    index: Option<usize>,
    socket: Option<Arc<cheese_transport::socket::Options>>,
    connect_timeout: Option<std::time::Duration>,
}

impl StreamDialer for RemotePath<'_> {
    fn open_stream<'a>(&'a self, target: &'a Destination, options: DialOptions) -> Open<'a> {
        Box::pin(async move {
            if let Some(index) = self.index {
                self.outbounds.open_stream(index, target, options).await
            } else {
                let mut options = options;
                options.socket_timeout = self.connect_timeout.unwrap_or(options.socket_timeout);
                match (&self.socket, target) {
                    (Some(socket), Destination::Ip(address)) if **socket != Default::default() => {
                        let stream = tokio::time::timeout(
                            options.socket_timeout,
                            socket.connect_tcp(*address),
                        )
                        .await??;
                        cheese_transport::tcp::Session::from_tcp_stream(stream)
                    }
                    _ => self.outbounds.direct().open_stream(target, options).await,
                }
            }
        })
    }
}

impl DatagramDialer for RemotePath<'_> {
    fn open_datagram<'a>(
        &'a self,
        target: &'a Destination,
        options: DialOptions,
    ) -> Open<'a, DatagramPath> {
        Box::pin(async move {
            match (self.index, target) {
                (Some(index), _) => self.outbounds.open_datagram(index, target, options).await,
                (None, Destination::Ip(ip)) => Ok(match &self.socket {
                    Some(socket) if **socket != Default::default() => {
                        DatagramPath::DirectWith(vec![*ip], socket.clone())
                    }
                    _ => DatagramPath::Direct(vec![*ip]),
                }),
                _ => Err(invalid("unresolved secure DNS destination")),
            }
        })
    }
}

async fn exchange_udp_path(
    path: udp::DatagramPath,
    query: &Message,
    deadline: Instant,
) -> io::Result<Message> {
    match path {
        udp::DatagramPath::Direct(addresses) => {
            exchange_udp_addresses(&addresses, query, deadline).await
        }
        udp::DatagramPath::DirectWith(addresses, options) => {
            try_candidates(&addresses, deadline, |address| {
                let options = options.clone();
                async move {
                    let path = DatagramPath::DirectWith(vec![*address], options);
                    exchange_over_udp(&ProxyDatagram(path.connect().await?), query).await
                }
            })
            .await
        }
        path => exchange_over_udp(&ProxyDatagram(path.connect().await?), query).await,
    }
}

async fn exchange_udp_addresses(
    addresses: &[SocketAddr],
    query: &Message,
    deadline: Instant,
) -> io::Result<Message> {
    try_candidates(addresses, deadline, |addr| async move {
        let local: SocketAddr = if addr.is_ipv4() {
            ([0; 4], 0).into()
        } else {
            ([0; 8], 0).into()
        };
        let socket = UdpSocket::bind(local).await?;
        socket.connect(addr).await?;
        exchange_over_udp(&socket, query).await
    })
    .await
}

// Leave time for later candidates if an earlier server silently drops the query.
pub(super) async fn try_candidates<'a, T, F>(
    candidates: &'a [T],
    deadline: tokio::time::Instant,
    exchange: impl Fn(&'a T) -> F,
) -> io::Result<Message>
where
    F: Future<Output = io::Result<Message>> + Send,
{
    let mut last = io::Error::new(
        io::ErrorKind::NotFound,
        "DNS server has no usable addresses",
    );
    for (index, candidate) in candidates.iter().enumerate() {
        let remaining = u32::try_from(candidates.len() - index).unwrap_or(u32::MAX);
        let budget = deadline.saturating_duration_since(tokio::time::Instant::now()) / remaining;
        match tokio::time::timeout(budget, exchange(candidate))
            .await
            .map_err(io::Error::from)
            .and_then(|r| r)
        {
            Ok(reply) => return Ok(reply),
            Err(error) => last = error,
        }
    }
    Err(last)
}

struct ProxyDatagram(udp::Session);

impl Datagram for ProxyDatagram {
    async fn send(&self, message: &[u8]) -> io::Result<()> {
        self.0.send(message).await
    }

    async fn recv(&self, message: &mut [u8]) -> io::Result<usize> {
        self.0.recv(message).await
    }
}

pub(super) fn local_resolver() -> Resolver {
    Arc::new(platform::Local::new(
        false,
        Vec::new(),
        Arc::new(platform::Neighbors::new(&[])),
        None,
        None,
    ))
    .resolver()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn silent_first_dns_server_leaves_time_for_the_next_address() {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(100);
        let reply = try_candidates(&[1, 2], deadline, |&index| async move {
            if index == 1 {
                return std::future::pending().await;
            }
            Message::from_vec(&[0; 12]).map_err(io::Error::other)
        });
        tokio::time::timeout(std::time::Duration::from_secs(1), reply)
            .await
            .unwrap()
            .unwrap();
    }
}
