//! Operating-system networking primitives for listeners and outbound sockets.

use std::{
    collections::HashSet,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::RwLock,
};

/// Operating-system ICMP echo forwarding.
pub mod icmp;
/// Linux network namespace entry and managed lifecycle.
pub mod namespace;
/// Local network neighbor discovery.
pub mod neighbor;
/// Operating-system network snapshots.
pub mod network;
/// Operating-system process and socket ownership.
pub mod process;

use ipnet::IpNet;
use routex::{Route, RouteSock};
use socket2::Socket;

/// The default routes used for outbound paths, with updates shared by existing dialers.
#[derive(Debug, Default)]
pub struct Egress {
    state: RwLock<Option<Uplinks>>,
    captured: RwLock<HashSet<u32>>,
}

#[derive(Debug, PartialEq, Eq)]
struct Uplinks {
    routes: [Option<Route>; 2],
    addresses: Vec<(u32, IpAddr)>,
}

impl PartialEq for Egress {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}

impl Eq for Egress {}

impl Egress {
    /// Refreshes the active default routes and reports whether either changed.
    pub fn refresh(&self) -> io::Result<bool> {
        let mut socket = RouteSock::new()?;
        let routes = [
            default_route(&mut socket, Ipv4Addr::UNSPECIFIED.into())?,
            default_route(&mut socket, Ipv6Addr::UNSPECIFIED.into())?,
        ];
        let mut addresses = getifaddrs::getifaddrs()?
            .filter_map(|entry| {
                let index = entry.index?;
                routes
                    .iter()
                    .flatten()
                    .any(|route| route.ifindex == Some(index))
                    .then(|| Some((index, entry.address.ip_addr()?)))
                    .flatten()
            })
            .collect::<Vec<_>>();
        addresses.sort_unstable();
        addresses.dedup();
        let mut previous = self.state.write().unwrap();
        let next = Uplinks { routes, addresses };
        let changed = previous.as_ref() != Some(&next);
        *previous = Some(next);
        Ok(changed)
    }

    /// Records a capture interface that outbound sockets must bypass.
    pub fn exclude_interface(&self, name: &str) {
        if let Some(index) = interface_index(name) {
            self.captured.write().unwrap().insert(index);
        }
    }

    /// Reports whether the engine owns the supplied network interface.
    pub fn is_capture_interface(&self, index: u32) -> bool {
        self.captured.read().unwrap().contains(&index)
    }

    /// Restricts an outbound socket to the current uplink for the remote address.
    pub fn bind(&self, socket: &Socket, remote: SocketAddr) -> io::Result<()> {
        if let Some(index) = self.interface_for(remote)? {
            bind_index(socket, remote, index)?;
        }
        Ok(())
    }

    /// Returns the uplink index used to dial a peer, if binding is required.
    pub fn interface_for(&self, remote: SocketAddr) -> io::Result<Option<u32>> {
        if remote.ip().is_loopback() {
            return Ok(None);
        }
        if self.state.read().unwrap().is_none() {
            self.refresh()?;
        }
        let default = self.state.read().unwrap().as_ref().and_then(|state| {
            state.routes[usize::from(remote.is_ipv6())].and_then(|route| route.ifindex)
        });
        let index = match remote {
            SocketAddr::V6(remote) if remote.scope_id() != 0 => Some(remote.scope_id()),
            _ => {
                let route = Route::new(remote.ip(), if remote.is_ipv4() { 32 } else { 128 });
                RouteSock::new()
                    .and_then(|mut socket| socket.get(&route))
                    .ok()
                    .and_then(|route| route.ifindex)
                    .filter(|index| !self.is_capture_interface(*index))
                    .or(default)
            }
        };
        let index = index.filter(|index| *index != 0).ok_or_else(|| {
            io::Error::new(io::ErrorKind::NetworkUnreachable, "no default uplink")
        })?;
        Ok(Some(index))
    }
}

fn default_route(socket: &mut RouteSock, ip: IpAddr) -> io::Result<Option<Route>> {
    match socket.get(&Route::new(ip, 0)) {
        Ok(route) => Ok((route.prefix == 0).then_some(route)),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound
                    | io::ErrorKind::NetworkUnreachable
                    | io::ErrorKind::HostUnreachable
            ) =>
        {
            Ok(None)
        }
        #[cfg(unix)]
        Err(error) if error.raw_os_error() == Some(libc::ESRCH) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Binds a socket to a named system network interface.
pub fn bind_interface(socket: &Socket, remote: SocketAddr, interface: &str) -> io::Result<()> {
    let index = interface_index(interface);
    let index = index.ok_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, format!("interface {interface:?}"))
    })?;
    bind_index(socket, remote, index)
}

/// Looks up a system interface by native name or Windows adapter alias.
pub fn interface_index(name: &str) -> Option<u32> {
    let index = routex::if_nametoindex(name);
    #[cfg(windows)]
    let index = index.or_else(|| routex::if_friendly_name_to_index(name));
    index
}

#[cfg(target_os = "linux")]
fn bind_index(socket: &Socket, _: SocketAddr, index: u32) -> io::Result<()> {
    let mut name = [0; libc::IF_NAMESIZE];
    // SAFETY: if_indextoname writes a NUL-terminated name into IF_NAMESIZE bytes.
    if unsafe { libc::if_indextoname(index, name.as_mut_ptr()) }.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: A successful lookup NUL-terminates the name.
    let name = unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) };
    socket.bind_device(Some(name.to_bytes()))
}

#[cfg(target_os = "macos")]
fn bind_index(socket: &Socket, remote: SocketAddr, index: u32) -> io::Result<()> {
    let index = std::num::NonZeroU32::new(index);
    if remote.is_ipv4() {
        socket.bind_device_by_index_v4(index)
    } else {
        socket.bind_device_by_index_v6(index)
    }
}

#[cfg(windows)]
fn bind_index(socket: &Socket, remote: SocketAddr, index: u32) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKET_ERROR, WSAGetLastError,
        setsockopt,
    };
    let (level, option, value) = if remote.is_ipv4() {
        (IPPROTO_IP, IP_UNICAST_IF, index.to_be())
    } else {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, index)
    };
    // SAFETY: The socket is live and the option reads one u32.
    let result = unsafe {
        setsockopt(
            socket.as_raw_socket() as usize,
            level,
            option,
            (&raw const value).cast(),
            4,
        )
    };
    if result == SOCKET_ERROR {
        // SAFETY: Called immediately after the failed Winsock operation.
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(())
}

/// Routes installed by this process. Dropping the guard removes them in reverse order.
pub struct InstalledRoutes {
    socket: RouteSock,
    owned: Vec<Route>,
    interface: u32,
}

impl InstalledRoutes {
    /// Installs on-link routes to the supplied interface. A failed installation rolls back.
    pub fn install(interface: &str, prefixes: impl IntoIterator<Item = IpNet>) -> io::Result<Self> {
        let index = interface_index(interface)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "TUN interface disappeared"))?;
        let mut guard = Self {
            socket: RouteSock::new()?,
            owned: Vec::new(),
            interface: index,
        };
        #[cfg(target_os = "macos")]
        for ip in [Ipv4Addr::UNSPECIFIED.into(), Ipv6Addr::UNSPECIFIED.into()] {
            let Some(default) = default_route(&mut guard.socket, ip)? else {
                continue;
            };
            let Some(uplink) = default.ifindex.filter(|uplink| *uplink != index) else {
                continue;
            };
            if default.prefix != 0 {
                continue;
            }
            let scoped = default.ifscope(uplink);
            match guard.socket.add(&scoped) {
                Ok(()) => guard.owned.push(scoped),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        guard.replace(prefixes)?;
        Ok(guard)
    }
}

impl InstalledRoutes {
    /// Applies a changed set of capture prefixes, rolling back newly added routes on failure.
    pub fn replace(&mut self, prefixes: impl IntoIterator<Item = IpNet>) -> io::Result<()> {
        let next: Vec<_> = prefixes
            .into_iter()
            .map(|prefix| Route::new(prefix.network(), prefix.prefix_len()).ifindex(self.interface))
            .collect();
        let previous = self.owned.len();
        for route in &next {
            if self.owned.contains(route) {
                continue;
            }
            if let Err(error) = self.socket.add(route) {
                for added in self.owned.drain(previous..).rev() {
                    if let Err(error) = self.socket.delete(&added) {
                        tracing::warn!(%error, ?added, "roll back system route");
                    }
                }
                return Err(error);
            }
            self.owned.push(*route);
        }
        for index in (0..previous).rev() {
            let route = self.owned[index];
            if route.ifindex == Some(self.interface) && !next.contains(&route) {
                match self.socket.delete(&route) {
                    Ok(()) => {
                        self.owned.remove(index);
                    }
                    Err(error) => tracing::warn!(%error, ?route, "remove obsolete capture route"),
                }
            }
        }
        Ok(())
    }
}

impl Drop for InstalledRoutes {
    fn drop(&mut self) {
        for route in self.owned.iter().rev() {
            if let Err(error) = self.socket.delete(route) {
                tracing::warn!(%error, ?route, "remove system route");
            }
        }
    }
}

#[cfg(windows)]
mod proxy;
#[cfg(windows)]
pub use proxy::SystemProxy;
