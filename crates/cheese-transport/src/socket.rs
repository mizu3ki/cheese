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
pub use network::{InterfaceType, Selection, Strategy};

/// Settings applied before an operating system socket is bound or connected.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// Optional interface that must carry traffic for this socket.
    pub interface: Option<String>,
    /// Linux routing mark used by policy routing.
    pub routing_mark: Option<u32>,
    /// Enable reuse of the local address.
    pub reuse_address: bool,
    /// Linux network namespace name or absolute path.
    pub namespace: Option<PathBuf>,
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

    /// Connects a TCP stream while applying the configured local socket options.
    pub async fn connect_tcp(&self, address: SocketAddr) -> io::Result<TcpStream> {
        use futures_util::{StreamExt, stream::FuturesUnordered};
        let Some(selection) = &self.network else {
            return self.connect_on_interface(address).await;
        };
        let candidates = selection.candidates(address)?;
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
            return self.bind_std_udp(local);
        };
        let mut last = io::Error::new(io::ErrorKind::NotFound, "no usable UDP interface");
        for (interface, _) in selection.candidates(peer)? {
            let options = Self {
                interface: Some(interface),
                ..self.clone()
            };
            match options.bind_std_udp(local) {
                Ok(socket) => return Ok(socket),
                Err(error) => last = error,
            }
        }
        Err(last)
    }

    /// Binds a nonblocking UDP socket for a caller such as the QUIC runtime.
    pub fn bind_std_udp(&self, address: SocketAddr) -> io::Result<std::net::UdpSocket> {
        self.in_namespace(move || {
            let socket = Socket::new(
                Domain::for_address(address),
                Type::DGRAM,
                Some(Protocol::UDP),
            )?;
            self.common(&socket, address)?;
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

    fn common(&self, socket: &Socket, address: SocketAddr) -> io::Result<()> {
        socket.set_nonblocking(true)?;
        if let Some(interface) = &self.interface {
            bind_interface(socket, address, interface)?;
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

    fn in_namespace<T: Send>(&self, f: impl FnOnce() -> io::Result<T> + Send) -> io::Result<T> {
        match &self.namespace {
            None => f(),
            Some(namespace) => in_namespace(namespace, f),
        }
    }
}

#[cfg(target_os = "linux")]
fn in_namespace<T: Send>(
    namespace: &std::path::Path,
    f: impl FnOnce() -> io::Result<T> + Send,
) -> io::Result<T> {
    let path = if namespace.is_absolute() {
        namespace.to_owned()
    } else {
        std::path::Path::new("/var/run/netns").join(namespace)
    };
    let fd = std::fs::File::open(path)?;
    // Only this disposable OS thread changes namespace. Tokio workers never switch.
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("cheese-netns".into())
            .spawn_scoped(scope, move || {
                use std::os::fd::AsRawFd;
                // SAFETY: fd remains open and identifies the requested network namespace.
                if unsafe { libc::setns(fd.as_raw_fd(), libc::CLONE_NEWNET) } == -1 {
                    return Err(io::Error::last_os_error());
                }
                f()
            })?
            .join()
            .unwrap_or_else(|error| std::panic::resume_unwind(error))
    })
}

#[cfg(not(target_os = "linux"))]
fn in_namespace<T>(_: &std::path::Path, _: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    Err(unsupported("netns"))
}

fn tcp_socket(domain: Domain, multipath: bool) -> io::Result<Socket> {
    if multipath {
        #[cfg(target_os = "linux")]
        match Socket::new(domain, Type::STREAM, Some(Protocol::MPTCP)) {
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EPROTONOSUPPORT | libc::EINVAL)
                ) =>
            {
                ()
            }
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
fn bind_interface(socket: &Socket, _: SocketAddr, interface: &str) -> io::Result<()> {
    socket.bind_device(Some(interface.as_bytes()))
}
#[cfg(any(target_os = "macos", target_os = "ios"))]
fn bind_interface(socket: &Socket, address: SocketAddr, interface: &str) -> io::Result<()> {
    let index = nix::net::if_::if_nametoindex(interface)
        .map_err(io::Error::from)
        .map(std::num::NonZeroU32::new)?;
    if address.is_ipv4() {
        socket.bind_device_by_index_v4(index)
    } else {
        socket.bind_device_by_index_v6(index)
    }
}
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "ios")))]
fn bind_interface(_: &Socket, _: SocketAddr, _: &str) -> io::Result<()> {
    Err(unsupported("bind_interface"))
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
