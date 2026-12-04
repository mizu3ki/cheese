//! Socket configuration shared by listeners and direct outbound paths.

use std::{
    io,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    time::Duration,
};

use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

mod network;
/// Original-destination lookup for redirected TCP.
pub mod redirect;
/// Transparent UDP association support.
#[cfg(target_os = "linux")]
pub mod tproxy;
pub use network::{InterfaceType, Selection, Strategy};

/// Settings applied before an operating system socket is bound or connected.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// Allow transparent IPv4 and IPv6 binding and receive UDP original destinations on Linux.
    pub transparent: bool,
    /// Shared uplink policy for connections that do not explicitly bind an interface.
    pub egress: Option<std::sync::Arc<cheese_platform::Egress>>,

    /// Optional interface that must carry traffic for this socket.
    pub interface: Option<String>,
    /// Linux routing mark used by policy routing.
    pub routing_mark: Option<u32>,
    /// Enable reuse of the local address.
    pub reuse_address: bool,
    /// Linux network namespace name or absolute path.
    pub namespace: Option<PathBuf>,
    /// A managed Linux namespace whose holder supplies the socket namespace at runtime.
    pub managed_namespace: Option<std::sync::Arc<cheese_platform::namespace::Managed>>,
    /// Disable TCP keepalive probes.
    pub disable_tcp_keep_alive: bool,
    /// Idle period before sending the first TCP keepalive probe.
    pub tcp_keep_alive: Option<Duration>,
    /// Interval between TCP keepalive probes.
    pub tcp_keep_alive_interval: Option<Duration>,
    /// Enable TCP Fast Open.
    pub tcp_fast_open: bool,
    /// Request Multipath TCP where available.
    pub tcp_multi_path: bool,
    /// Whether the OS may fragment UDP packets.
    pub udp_fragment: Option<bool>,
    /// Source IPv4 address for outbound sockets.
    pub inet4_bind_address: Option<std::net::Ipv4Addr>,
    /// Source IPv6 address for outbound sockets.
    pub inet6_bind_address: Option<std::net::Ipv6Addr>,
    /// Defer allocation of an ephemeral port until connecting a TCP socket.
    pub bind_address_no_port: bool,
    /// Unix socket accepting descriptors that must bypass the platform VPN.
    pub protect_path: Option<PathBuf>,
    /// Explicit routing policy across available network interfaces.
    pub network: Option<Selection>,
    /// Optional interval before starting the next TCP address candidate.
    pub fallback_delay: Option<Duration>,
}

impl Options {
    /// Inherits the global interface policy and mark where the dialer did not override them.
    pub fn inherit_egress(&mut self, defaults: &Self) {
        if self.interface.is_none() && self.namespace.is_none() && self.managed_namespace.is_none()
        {
            if self.network.is_none()
                && self.inet4_bind_address.is_none()
                && self.inet6_bind_address.is_none()
            {
                self.interface.clone_from(&defaults.interface);
                self.network.clone_from(&defaults.network);
            }
            self.egress.clone_from(&defaults.egress);
        }
        if self.routing_mark.is_none() {
            self.routing_mark = defaults.routing_mark;
        }
    }

    /// Computes the local socket address for an outbound path to this peer.
    pub fn source_address(&self, peer: SocketAddr) -> SocketAddr {
        let ip = match peer.ip() {
            IpAddr::V4(_) => self
                .inet4_bind_address
                .unwrap_or(std::net::Ipv4Addr::UNSPECIFIED)
                .into(),
            IpAddr::V6(_) => self
                .inet6_bind_address
                .unwrap_or(std::net::Ipv6Addr::UNSPECIFIED)
                .into(),
        };
        SocketAddr::new(ip, 0)
    }

    /// Binds a TCP listener using the configured socket options.
    pub fn listen_tcp(&self, address: SocketAddr) -> io::Result<TcpListener> {
        let listener = self.in_namespace(move || {
            let socket = self.tcp(address, true)?;
            socket.bind(&address.into())?;
            socket.listen(1024)?;
            Ok(std::net::TcpListener::from(socket))
        })?;
        TcpListener::from_std(listener)
    }

    /// Binds TCP and UDP listeners to the same available ephemeral port.
    pub fn listen_tcp_udp_ephemeral(
        &self,
        mut address: SocketAddr,
    ) -> io::Result<(TcpListener, std::net::UdpSocket)> {
        const MAX_ATTEMPTS: usize = 128;
        address.set_port(0);
        let mut attempts = 0;
        loop {
            // In particular, Windows can reserve different port ranges for each transport.
            let udp = self.bind_std_udp(address)?;
            let shared = udp.local_addr()?;
            attempts += 1;
            match self.listen_tcp(shared) {
                Ok(tcp) => return Ok((tcp, udp)),
                Err(error)
                    if attempts < MAX_ATTEMPTS
                        && (error.kind() == io::ErrorKind::AddrInUse
                            || (cfg!(windows) && error.raw_os_error() == Some(10013))) => {}
                Err(error) => return Err(error),
            }
        }
    }

    /// Connects a TCP stream while applying the configured local socket options.
    pub async fn connect_tcp(&self, address: SocketAddr) -> io::Result<TcpStream> {
        use futures_util::{StreamExt, stream::FuturesUnordered};
        let Some(selection) = &self.network else {
            return self.connect_on_interface(address).await;
        };
        let candidates = selection.candidates(address, self.egress.as_deref())?;
        let connect = |interface| async move {
            let options = Self {
                interface: Some(interface),
                ..self.clone()
            };
            options.connect_on_interface(address).await
        };
        let mut last = io::Error::new(io::ErrorKind::NotFound, "no usable interface");
        if selection.strategy == Strategy::Default {
            for (interface, _) in candidates {
                match connect(interface).await {
                    Ok(stream) => return Ok(stream),
                    Err(error) => last = error,
                }
            }
            return Err(last);
        }
        let mut attempts: FuturesUnordered<_> = candidates
            .into_iter()
            .map(|(interface, delay)| async move {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                connect(interface).await
            })
            .collect();
        while let Some(result) = attempts.next().await {
            match result {
                Ok(stream) => return Ok(stream),
                Err(error) => last = error,
            }
        }
        Err(last)
    }

    async fn connect_on_interface(&self, address: SocketAddr) -> io::Result<TcpStream> {
        let (socket, pending) = self.in_namespace(move || {
            let socket = self.tcp(address, false)?;
            self.bind_egress(&socket, address)?;
            let local = self.source_address(address);
            if !local.ip().is_unspecified() || self.bind_address_no_port {
                socket.bind(&local.into())?;
            }
            let pending = match socket.connect(&address.into()) {
                Ok(()) => false,
                Err(error) if in_progress(&error) => true,
                Err(error) => return Err(error),
            };
            Ok((std::net::TcpStream::from(socket), pending))
        })?;
        let stream = TcpStream::from_std(socket)?;
        if pending {
            stream.writable().await?;
            if let Some(error) = stream.take_error()? {
                return Err(error);
            }
        }
        Ok(stream)
    }

    /// Identifies peer-dependent interface bindings for reusable UDP sockets.
    pub fn udp_egress(&self, peer: SocketAddr) -> io::Result<(Option<u32>, Vec<String>)> {
        if let Some(selection) = &self.network {
            let candidates = selection.candidates(peer, self.egress.as_deref())?;
            return Ok((None, candidates.into_iter().map(|(name, _)| name).collect()));
        }
        if self.interface.is_none()
            && self.namespace.is_none()
            && self.managed_namespace.is_none()
            && let Some(egress) = &self.egress
        {
            return Ok((egress.interface_for(peer)?, Vec::new()));
        }
        Ok((None, Vec::new()))
    }

    /// Binds a Tokio UDP socket.
    pub fn bind_udp(&self, address: SocketAddr) -> io::Result<UdpSocket> {
        UdpSocket::from_std(self.bind_std_udp(address)?)
    }

    /// Binds a UDP socket with the configured source address and interface policy.
    pub fn bind_udp_to(&self, local: SocketAddr, peer: SocketAddr) -> io::Result<UdpSocket> {
        UdpSocket::from_std(self.bind_std_udp_to(local, peer)?)
    }

    /// Binds a nonblocking UDP socket with the configured interface policy.
    pub fn bind_std_udp_to(
        &self,
        local: SocketAddr,
        peer: SocketAddr,
    ) -> io::Result<std::net::UdpSocket> {
        let Some(selection) = &self.network else {
            return self.bind_udp_socket(local, Some(peer));
        };
        let mut last = io::Error::new(io::ErrorKind::NotFound, "no usable UDP interface");
        for (interface, _) in selection.candidates(peer, self.egress.as_deref())? {
            let options = Self {
                interface: Some(interface),
                ..self.clone()
            };
            match options.bind_udp_socket(local, Some(peer)) {
                Ok(socket) => return Ok(socket),
                Err(error) => last = error,
            }
        }
        Err(last)
    }

    /// Binds a nonblocking UDP socket for a caller such as the QUIC runtime.
    pub fn bind_std_udp(&self, address: SocketAddr) -> io::Result<std::net::UdpSocket> {
        self.bind_udp_socket(address, None)
    }

    fn bind_udp_socket(
        &self,
        address: SocketAddr,
        peer: Option<SocketAddr>,
    ) -> io::Result<std::net::UdpSocket> {
        self.in_namespace(move || {
            let socket = Socket::new(
                Domain::for_address(address),
                Type::DGRAM,
                Some(Protocol::UDP),
            )?;
            self.common(&socket, address)?;
            if let Some(peer) = peer {
                self.bind_egress(&socket, peer)?;
            }
            if self.transparent {
                transparent(&socket, address, true)?;
            }
            if let Some(fragment) = self.udp_fragment {
                udp_fragment(&socket, address, fragment)?;
            }
            socket.bind(&address.into())?;
            Ok(socket.into())
        })
    }

    fn tcp(&self, address: SocketAddr, listen: bool) -> io::Result<Socket> {
        let domain = Domain::for_address(address);
        let socket = tcp_socket(domain, self.tcp_multi_path)?;
        self.common(&socket, address)?;
        if self.transparent {
            transparent(&socket, address, false)?;
        }
        #[cfg(unix)]
        if listen && !self.reuse_address {
            socket.set_reuse_address(true)?;
        }
        if self.tcp_fast_open {
            fast_open(&socket, listen)?;
        }
        if !listen && self.bind_address_no_port {
            bind_no_port(&socket)?;
        }
        if self.disable_tcp_keep_alive {
            socket.set_keepalive(false)?;
        } else if self.tcp_keep_alive.is_some() || self.tcp_keep_alive_interval.is_some() {
            let mut keepalive = TcpKeepalive::new();
            if let Some(time) = self.tcp_keep_alive {
                keepalive = keepalive.with_time(time);
            }
            if let Some(interval) = self.tcp_keep_alive_interval {
                keepalive = keepalive.with_interval(interval);
            }
            socket.set_tcp_keepalive(&keepalive)?;
        }
        Ok(socket)
    }

    fn bind_egress(&self, socket: &Socket, peer: SocketAddr) -> io::Result<()> {
        if self.interface.is_none()
            && self.namespace.is_none()
            && self.managed_namespace.is_none()
            && let Some(egress) = &self.egress
        {
            egress.bind(socket, peer)?;
        }
        Ok(())
    }

    fn common(&self, socket: &Socket, address: SocketAddr) -> io::Result<()> {
        socket.set_nonblocking(true)?;
        if let Some(interface) = &self.interface {
            cheese_platform::bind_interface(socket, address, interface)?;
        }
        if let Some(mark) = self.routing_mark {
            routing_mark(socket, mark)?;
        }
        if let Some(path) = &self.protect_path {
            protect(socket, path)?;
        }
        if self.reuse_address {
            socket.set_reuse_address(true)?;
            #[cfg(unix)]
            socket.set_reuse_port(true)?;
        }
        Ok(())
    }

    /// Resolves the network namespace path, starting a configured managed namespace if needed.
    pub fn namespace_path(&self) -> io::Result<Option<PathBuf>> {
        if let Some(namespace) = &self.managed_namespace {
            return namespace.start().map(Some);
        }
        Ok(self.namespace.clone())
    }

    fn in_namespace<T: Send>(&self, f: impl FnOnce() -> io::Result<T> + Send) -> io::Result<T> {
        match self.namespace_path()? {
            None => f(),
            Some(namespace) => cheese_platform::namespace::enter(&namespace, f),
        }
    }
}

fn tcp_socket(domain: Domain, multipath: bool) -> io::Result<Socket> {
    if multipath {
        #[cfg(target_os = "linux")]
        match Socket::new(domain, Type::STREAM, Some(Protocol::MPTCP)) {
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EPROTONOSUPPORT | libc::EINVAL)
                ) => {}
            result => return result,
        }
        #[cfg(not(target_os = "linux"))]
        return Err(unsupported("tcp_multi_path"));
    }
    Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
}

fn in_progress(error: &io::Error) -> bool {
    #[cfg(unix)]
    if error.raw_os_error() == Some(libc::EINPROGRESS) {
        return true;
    }
    error.kind() == io::ErrorKind::WouldBlock
}

#[cfg(target_os = "linux")]
fn transparent(socket: &Socket, address: SocketAddr, udp: bool) -> io::Result<()> {
    tproxy::configure(socket, address.is_ipv6(), udp)
}

#[cfg(not(target_os = "linux"))]
fn transparent(_: &Socket, _: SocketAddr, _: bool) -> io::Result<()> {
    Err(unsupported("tproxy"))
}

#[cfg(target_os = "linux")]
fn routing_mark(socket: &Socket, mark: u32) -> io::Result<()> {
    socket.set_mark(mark)
}
#[cfg(not(target_os = "linux"))]
fn routing_mark(_: &Socket, _: u32) -> io::Result<()> {
    Err(unsupported("routing_mark"))
}

#[cfg(unix)]
fn set_int(
    socket: &Socket,
    level: libc::c_int,
    option: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: the live socket and initialized integer match the option's ABI.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            option,
            (&raw const value).cast(),
            std::mem::size_of_val(&value) as libc::socklen_t,
        )
    };
    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn bind_no_port(socket: &Socket) -> io::Result<()> {
    set_int(socket, libc::IPPROTO_IP, libc::IP_BIND_ADDRESS_NO_PORT, 1)
}
#[cfg(not(target_os = "linux"))]
fn bind_no_port(_: &Socket) -> io::Result<()> {
    Err(unsupported("bind_address_no_port"))
}

#[cfg(target_os = "linux")]
fn fast_open(socket: &Socket, listen: bool) -> io::Result<()> {
    let (option, value) = if listen {
        (libc::TCP_FASTOPEN, 1024)
    } else {
        (libc::TCP_FASTOPEN_CONNECT, 1)
    };
    set_int(socket, libc::IPPROTO_TCP, option, value)
}
#[cfg(any(target_os = "macos", target_os = "ios"))]
fn fast_open(socket: &Socket, listen: bool) -> io::Result<()> {
    if listen {
        set_int(socket, libc::IPPROTO_TCP, libc::TCP_FASTOPEN, 1)
    } else {
        Err(unsupported("outbound tcp_fast_open"))
    }
}
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "ios")))]
fn fast_open(_: &Socket, _: bool) -> io::Result<()> {
    Err(unsupported("tcp_fast_open"))
}

#[cfg(target_os = "linux")]
fn udp_fragment(socket: &Socket, address: SocketAddr, fragment: bool) -> io::Result<()> {
    let (level, option) = if address.is_ipv4() {
        (libc::IPPROTO_IP, libc::IP_MTU_DISCOVER)
    } else {
        (libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER)
    };
    let value = if fragment {
        libc::IP_PMTUDISC_DONT
    } else {
        libc::IP_PMTUDISC_DO
    };
    set_int(socket, level, option, value)
}
#[cfg(any(target_os = "macos", target_os = "ios"))]
fn udp_fragment(socket: &Socket, address: SocketAddr, fragment: bool) -> io::Result<()> {
    let (level, option) = if address.is_ipv4() {
        (libc::IPPROTO_IP, libc::IP_DONTFRAG)
    } else {
        (libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG)
    };
    set_int(socket, level, option, i32::from(!fragment))
}
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "ios")))]
fn udp_fragment(_: &Socket, _: SocketAddr, _: bool) -> io::Result<()> {
    Err(unsupported("udp_fragment"))
}

#[cfg(not(target_os = "linux"))]
fn unsupported(option: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!("{option} is unavailable on this platform"),
    )
}

#[cfg(unix)]
fn protect(socket: &Socket, path: &std::path::Path) -> io::Result<()> {
    use nix::sys::socket::{ControlMessage, MsgFlags, sendmsg};
    use std::{
        io::{IoSlice, Read as _},
        os::fd::AsRawFd,
        os::unix::net::UnixStream,
    };
    let mut control = UnixStream::connect(path)?;
    let limit = Some(Duration::from_secs(5));
    control.set_read_timeout(limit)?;
    control.set_write_timeout(limit)?;
    let fds = [socket.as_raw_fd()];
    sendmsg::<()>(
        control.as_raw_fd(),
        &[IoSlice::new(&[1])],
        &[ControlMessage::ScmRights(&fds)],
        MsgFlags::empty(),
        None,
    )?;
    control.read_exact(&mut [0])
}

#[cfg(not(unix))]
fn protect(_: &Socket, _: &std::path::Path) -> io::Result<()> {
    Err(unsupported("protect_path"))
}
