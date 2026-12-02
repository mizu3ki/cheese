//! TUN ingress using a single IP stack and the same routing callbacks as socket listeners.
//!
//! TUN device access uses tun-rs. Windows AMD64 and ARM64 MSVC builds bundle Wintun.

use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use cheese_transport::{
    inbound::{Datagram, Handler},
    tcp::{self, ConnectError, ConnectRequest, Destination, Session},
};
use futures_util::{SinkExt, StreamExt};
use ipnet::IpNet;
use netstack_smoltcp::{StackBuilder, TcpListener};
use tokio::{sync::mpsc, task::JoinSet};

pub mod bridge;
mod capture;
mod dns;
mod icmp;
#[cfg(target_os = "linux")]
mod queue;
#[cfg(target_os = "linux")]
mod redirect;
#[cfg(windows)]
mod strict;
mod udp;
pub use dns::{Dns, DnsMode};

/// Transport protocol parsed from an intercepted IP packet.
#[derive(Clone, Copy, Debug)]
pub enum PacketNetwork {
    /// A TCP connection opening packet.
    Tcp,
    /// A UDP datagram.
    Udp,
    /// An ICMP echo request or reply.
    Icmp,
}

/// Metadata available before a packet enters the TUN device.
pub struct Packet<'a> {
    /// Source of the packet.
    pub source: SocketAddr,
    /// Original destination.
    pub destination: SocketAddr,
    /// Protocol carried by the IP packet.
    pub network: PacketNetwork,
    /// Linux socket UID, if available.
    pub uid: Option<u32>,
    /// Ethernet source for forwarded frames, if available.
    pub mac: Option<[u8; 6]>,
    /// Application data available from the packet.
    pub payload: &'a [u8],
}

/// A routing instruction for a packet that has not entered the TUN stack.
pub enum PreMatch {
    /// Continue through the TUN stack.
    Intercept,
    /// Keep the original OS route.
    Bypass,
    /// Discard the packet.
    Drop,
}

/// A checked ICMP echo request captured on a TUN interface.
pub struct Echo {
    /// Source address from the IP header.
    pub source: IpAddr,
    /// Destination address from the IP header.
    pub destination: IpAddr,
    /// Bytes carried by the echo request.
    pub payload: Vec<u8>,
}

/// Inbound routing and optional packet pre-matching for TUN.
pub trait PacketHandler: Handler {
    /// Whether raw packets may be routed through a kernel bridge.
    fn bridges(&self) -> bool {
        false
    }

    /// Routes a full IP packet to a native bridge, returning true when consumed.
    fn forward_packet(
        &self,
        _: &[u8],
        _: mpsc::Sender<Vec<u8>>,
    ) -> impl Future<Output = bool> + Send {
        std::future::ready(false)
    }

    /// Attempts to deliver an echo to the selected native route.
    fn echo(&self, _: Echo) -> impl Future<Output = io::Result<()>> + Send {
        std::future::ready(Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "ICMP routing not configured",
        )))
    }

    /// Decides how to route a packet before creating a TCP or UDP flow.
    fn pre_match(&self, _: Packet<'_>) -> PreMatch {
        PreMatch::Intercept
    }
}

/// Linux policy routing and nftables capture settings.
#[derive(Clone, Debug)]
pub struct RedirectOptions {
    /// Capture ingress and output packets through Linux policy routing.
    pub enabled: bool,
    /// Leave Multipath TCP flows on their original OS route.
    pub exclude_mptcp: bool,
    /// Prevent traffic in an unconfigured address family from falling back to a host route.
    pub strict: bool,
    /// Kernel routing table used for intercepted traffic.
    pub table_index: u32,
    /// Priority of the policy rule for intercepted packets.
    pub rule_index: u32,
    /// Priority of the optional strict-route reject rule.
    pub fallback_index: u32,
    /// Packet mark applied to intercepted traffic.
    pub input_mark: u32,
    /// Packet mark used for outbound socket traffic that bypasses capture.
    pub output_mark: u32,
    /// Packet mark used when pre-match bypasses interception.
    pub reset_mark: u32,
    /// Optional NFQUEUE number for first-packet rule pre-matching.
    pub queue: Option<u16>,
    /// Incoming interfaces that are eligible for capture.
    pub include_interface: Vec<String>,
    /// Incoming interfaces excluded from capture.
    pub exclude_interface: Vec<String>,
    /// Local UIDs and inclusive UID ranges that are eligible for capture.
    pub include_uid: Vec<(u32, u32)>,
    /// Local UIDs and inclusive UID ranges excluded from capture.
    pub exclude_uid: Vec<(u32, u32)>,
    /// Ethernet source addresses that are eligible for capture.
    pub include_mac: Vec<[u8; 6]>,
    /// Ethernet source addresses excluded from capture.
    pub exclude_mac: Vec<[u8; 6]>,
}

impl Default for RedirectOptions {
    fn default() -> Self {
        Self {
            enabled: false,
            exclude_mptcp: false,
            strict: false,
            table_index: 2022,
            rule_index: 9000,
            fallback_index: 32768,
            input_mark: 0x2023,
            output_mark: 0x2024,
            reset_mark: 0x2025,
            queue: None,
            include_interface: Vec::new(),
            exclude_interface: Vec::new(),
            include_uid: Vec::new(),
            exclude_uid: Vec::new(),
            include_mac: Vec::new(),
            exclude_mac: Vec::new(),
        }
    }
}

/// Device settings and the destinations that should be delivered to it by the OS.
#[derive(Clone, Debug)]
pub struct Options {
    /// Requested system interface name. Windows defaults to `Cheese` or a numbered variant.
    /// Other platforms allocate the name when it is omitted.
    pub name: Option<String>,
    /// Device addresses and their interface prefix lengths.
    pub addresses: Vec<IpNet>,
    /// Link MTU. The OS chooses the default when absent.
    pub mtu: Option<u16>,
    /// Install OS routes while the ingress runs.
    pub auto_route: bool,
    /// Advanced platform policy routing settings.
    pub redirect: RedirectOptions,
    /// Native DNS and DNS interception settings.
    pub dns: Dns,
    /// Addresses whose TCP destination should be replaced with the source IP.
    pub loopback: Vec<IpAddr>,
    /// Destination prefixes to intercept. An empty list enables each configured family.
    pub include: Vec<IpNet>,
    /// Names of rule sets whose destination prefixes should be captured.
    pub include_sets: Vec<String>,
    /// Names of rule sets whose destination prefixes should be left to native routing.
    pub exclude_sets: Vec<String>,
    /// Destination prefixes that should keep using OS routing.
    pub exclude: Vec<IpNet>,
    /// Inactivity limit for an individual UDP flow.
    pub udp_timeout: Option<Duration>,
    /// Maximum tracked UDP flows on this interface.
    pub udp_nat_max: std::num::NonZeroUsize,
    /// Outbound association sharing and remote reply admission policies.
    pub udp_nat: cheese_transport::inbound::UdpNat,
}

impl Options {
    /// Returns the nonoverlapping OS routes to install for this device.
    pub fn routes(&self) -> Vec<IpNet> {
        self.routes_with(&RoutePrefixes::default())
    }

    fn routes_with(&self, extra: &RoutePrefixes) -> Vec<IpNet> {
        if !self.auto_route {
            return Vec::new();
        }
        let mut routes: Vec<IpNet> = if self.include.is_empty() && self.include_sets.is_empty() {
            self.addresses
                .iter()
                .map(|address| IpNet::new_assert(unspecified(address.addr()), 0))
                .collect()
        } else {
            self.include.clone()
        };
        routes.extend(extra.include.iter().copied());
        routes = IpNet::aggregate(&routes);
        for &excluded in self.exclude.iter().chain(&extra.exclude) {
            let mut remaining = Vec::new();
            for route in routes {
                subtract(route, excluded, &mut remaining);
            }
            routes = remaining;
        }
        for address in self.dns.servers(&self.addresses) {
            if !routes.iter().any(|route| route.contains(&address)) {
                routes.push(IpNet::from(address));
            }
        }
        // Keep the original default route visible to the uplink monitor.
        routes
            .into_iter()
            .flat_map(|route| {
                route
                    .subnets(route.prefix_len().max(1))
                    .expect("valid route prefix")
            })
            .collect()
    }
}

/// Current prefixes contributed by loaded rule sets.
#[derive(Clone, Debug, Default)]
pub struct RoutePrefixes {
    /// Prefixes selected by route_address_set.
    pub include: Vec<IpNet>,
    /// Prefixes selected by route_exclude_address_set.
    pub exclude: Vec<IpNet>,
}

fn unspecified(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V4(_) => std::net::Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => std::net::Ipv6Addr::UNSPECIFIED.into(),
    }
}

fn subtract(route: IpNet, excluded: IpNet, remaining: &mut Vec<IpNet>) {
    if excluded.contains(&route) {
        return;
    }
    if route.contains(&excluded) {
        for child in route
            .subnets(route.prefix_len() + 1)
            .expect("subnet of route")
        {
            subtract(child, excluded, remaining);
        }
    } else {
        remaining.push(route);
    }
}

/// An open, configured TUN interface.
pub struct Inbound {
    device: tun_rs::AsyncDevice,
    name: String,
    mtu: u16,
    namespace: Option<PathBuf>,
    options: Options,
}

impl Inbound {
    /// Creates and configures the device without installing capture routes.
    pub fn bind(options: Options, namespace: Option<PathBuf>) -> io::Result<Self> {
        let (device, name, mtu) = if let Some(namespace) = &namespace {
            let runtime = tokio::runtime::Handle::current();
            cheese_platform::namespace::enter(namespace, || {
                let _runtime = runtime.enter();
                Self::open_device(&options)
            })?
        } else {
            Self::open_device(&options)?
        };
        Ok(Self {
            device,
            name,
            mtu,
            namespace,
            options,
        })
    }

    fn open_device(options: &Options) -> io::Result<(tun_rs::AsyncDevice, String, u16)> {
        let mut builder = tun_rs::DeviceBuilder::new();
        #[cfg(windows)]
        {
            #[cfg(not(all(
                target_env = "msvc",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )))]
            {
                let executable = std::env::current_exe()?;
                let library = executable.with_file_name("wintun.dll");
                let path = library.to_str().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Wintun library path requires Unicode",
                    )
                })?;
                if !library.is_file() {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        "wintun.dll must be next to the executable",
                    ));
                }
                builder = builder.wintun_file(path.to_owned());
            }
            if options.name.is_none() {
                let mut name = String::from("Cheese");
                let mut suffix = 2;
                while cheese_platform::interface_index(&name).is_some() {
                    name = format!("Cheese {suffix}");
                    suffix += 1;
                }
                builder = builder.name(name);
            }
        }

        if let Some(name) = &options.name {
            builder = builder.name(name);
        }
        if let Some(mtu) = options.mtu {
            builder = builder.mtu(mtu);
        }
        let mut v4 = options
            .addresses
            .iter()
            .filter_map(|address| match address {
                IpNet::V4(address) => Some(address),
                _ => None,
            });
        if let Some(address) = v4.next() {
            builder = builder.ipv4(address.addr(), address.prefix_len(), None);
        }
        for address in &options.addresses {
            if let IpNet::V6(address) = address {
                builder = builder.ipv6(address.addr(), address.prefix_len());
            }
        }
        let device = builder.build_async()?;
        for address in v4 {
            device.add_address_v4(address.addr(), address.prefix_len())?;
        }
        let name = device.name()?;
        let mtu = device.mtu()?;
        Ok((device, name, mtu))
    }

    /// Returns the operating-system interface name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the configured primary IP address, with port zero.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.options
            .addresses
            .first()
            .map(|address| SocketAddr::new(address.addr(), 0))
            .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "TUN address missing"))
    }

    /// Installs interception routes and serves packets until shutdown.
    pub async fn serve(
        self,
        handler: impl PacketHandler + Clone + 'static,
        updates: Option<tokio::sync::watch::Receiver<RoutePrefixes>>,
        stop: impl Future<Output = ()>,
    ) -> io::Result<()> {
        let name = &self.name;
        let mut capture = capture::Capture::install(&self, updates.as_ref())?;
        #[cfg(target_os = "linux")]
        let queue = capture.queue.take();
        let _dns = dns::NativeDns::install(
            name,
            &self.device,
            &self.options.dns.servers(&self.options.addresses),
            self.namespace.is_some(),
        )?;
        let (stack, runner, _, tcp) = StackBuilder::default()
            .enable_tcp(true)
            .mtu(usize::from(self.mtu))
            .build()?;
        let (input, mut output) = stack.split();
        let device = Arc::new(self.device);
        let (datagrams, incoming) = mpsc::channel(256);
        let udp = udp::Association::new(
            device.clone(),
            incoming,
            self.options.udp_timeout,
            self.options.udp_nat_max,
            self.options.udp_nat,
        );
        tracing::info!(%name, "TUN interface started");
        #[cfg(target_os = "linux")]
        let prematch = queue::run(queue, &self.options.redirect, handler.clone());
        #[cfg(not(target_os = "linux"))]
        let prematch = std::future::pending();

        let update_routes = capture.update_routes(name, &self.options, updates);
        tokio::select! {
            result = update_routes => result,
            () = stop => Ok(()),
            result = prematch => result,
            result = runner.expect("TCP enabled") => result,
            result = serve_tcp(tcp.expect("TCP enabled"), handler.clone(), &self.options.loopback) => result,
            result = handler.relay_udp(udp) => result,
            result = Self::read_packets(&device, input, datagrams, handler.clone()) => result,
            result = async {
                while let Some(packet) = output.next().await {
                    let packet = packet?;
                    send_packet(&device, &packet).await?;
                }
                Err(io::Error::new(io::ErrorKind::UnexpectedEof, "TUN packet stack stopped"))
            } => result,
        }
    }

    async fn read_packets(
        device: &tun_rs::AsyncDevice,
        mut input: impl futures_util::Sink<Vec<u8>, Error = io::Error> + Unpin,
        datagrams: mpsc::Sender<Datagram>,
        handler: impl PacketHandler + Clone + 'static,
    ) -> io::Result<()> {
        let mut echo: JoinSet<Option<Vec<u8>>> = JoinSet::new();
        let mut packet = vec![0; 65_575];
        let bridges = handler.bridges();
        let (replies, mut reply) = mpsc::channel::<Vec<u8>>(256);
        loop {
            tokio::select! {
                Some(packet) = reply.recv() => send_packet(device, &packet).await?,
                packet = echo.join_next(), if !echo.is_empty() => {
                    if let Some(Ok(Some(reply))) = packet {
                        send_packet(device, &reply).await?;
                    }
                }
                size = device.recv(&mut packet) => {
                    let input_packet = &packet[..size?];
                    if input_packet.is_empty() {
                        continue;
                    }
                    if bridges && handler.forward_packet(input_packet, replies.clone()).await {
                        continue;
                    }
                    if let Some(datagram) = udp::read(input_packet) {
                        let _ = datagrams.try_send(datagram);
                    } else if !icmp::is_icmp(input_packet) {
                        input.send(input_packet.to_vec()).await?;
                    } else if echo.len() < 64
                        && let Some((request, response)) = icmp::request(input_packet)
                    {
                        let handler = handler.clone();
                        echo.spawn(async move { handler.echo(request).await.ok().map(|()| response) });
                    }
                }
            }
        }
    }
}

async fn serve_tcp(
    mut listener: TcpListener,
    handler: impl Handler + Clone + 'static,
    loopback: &[IpAddr],
) -> io::Result<()> {
    let mut flows = JoinSet::new();
    loop {
        tokio::select! {
            result = flows.join_next(), if !flows.is_empty() => {
                if let Some(Err(error)) = result {
                    tracing::debug!(%error, "TUN TCP task ended");
                }
            }
            flow = listener.next(), if flows.len() < 4096 => {
                let (stream, source, destination) = flow.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::UnexpectedEof, "TUN TCP stack stopped")
                })?;
                let handler = handler.clone();
                let target = if loopback.contains(&destination.ip()) {
                    SocketAddr::new(source.ip(), destination.port())
                } else {
                    destination
                };
                flows.spawn(async move {
                    let mut client = Session::from_stream(stream, destination);
                    let result = handler.connect_tcp(source, ConnectRequest {
                        destination: Destination::Ip(target),
                        auth_user: None,
                    }).await;
                    match result {
                        Ok(mut remote) => {
                            if let Err(error) = tcp::relay(&mut client, &mut remote).await {
                                tracing::debug!(%error, %destination, "TUN TCP relay ended");
                            }
                        }
                        Err(ConnectError::Dial(error)) => {
                            tracing::debug!(%error, %destination, "TUN TCP dial failed");
                        }
                        Err(_) => {}
                    }
                });
            }
        }
    }
}

async fn send_packet(device: &tun_rs::AsyncDevice, packet: &[u8]) -> io::Result<()> {
    if device.send(packet).await? == packet.len() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "short TUN packet write",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automatic_routes_preserve_defaults_and_exclude_prefixes() {
        let options = Options {
            name: None,
            addresses: vec![
                "198.18.0.1/30".parse().unwrap(),
                "fd00::1/126".parse().unwrap(),
            ],
            mtu: None,
            auto_route: true,
            dns: Dns::default(),
            redirect: RedirectOptions::default(),
            loopback: Vec::new(),
            include: Vec::new(),
            include_sets: Vec::new(),
            exclude_sets: Vec::new(),
            exclude: vec!["192.0.2.0/24".parse().unwrap(), "fc00::/7".parse().unwrap()],
            udp_timeout: None,
            udp_nat_max: std::num::NonZeroUsize::new(4096).unwrap(),
            udp_nat: Default::default(),
        };
        let routes = options.routes();
        assert!(routes.iter().all(|route| route.prefix_len() != 0));
        for (ip, captured) in [
            ("8.8.8.8", true),
            ("192.0.2.1", false),
            ("2001:db8::1", true),
            ("fd00::1", false),
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert_eq!(routes.iter().any(|route| route.contains(&ip)), captured);
        }
    }
}
