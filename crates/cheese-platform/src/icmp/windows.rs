use std::{
    io,
    net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6},
    ptr::{null, null_mut},
    time::Duration,
};

use windows_sys::Win32::{
    Foundation::INVALID_HANDLE_VALUE,
    NetworkManagement::IpHelper::{
        ICMP_ECHO_REPLY, ICMPV6_ECHO_REPLY_LH, Icmp6CreateFile, Icmp6SendEcho2, IcmpCloseHandle,
        IcmpCreateFile, IcmpSendEcho2Ex,
    },
    Networking::WinSock::{AF_INET6, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN6, SOCKADDR_IN6_0},
};

pub(super) fn echo(
    destination: SocketAddr,
    mut source: Option<SocketAddr>,
    interface: Option<&str>,
    egress: Option<&crate::Egress>,
    _: Option<u32>,
    data: &[u8],
    timeout: Duration,
) -> io::Result<()> {
    let size = u16::try_from(data.len()).map_err(io::Error::other)?;
    let timeout = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX);
    let ipv6 = destination.is_ipv6();
    if source.is_none()
        && !destination.ip().is_loopback()
        && (interface.is_some() || egress.is_some())
    {
        source = Some(uplink_source(interface, ipv6)?);
    }
    // SAFETY: The selected ICMP API returns a handle owned by this function.
    let handle = unsafe {
        if ipv6 {
            Icmp6CreateFile()
        } else {
            IcmpCreateFile()
        }
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let header = if ipv6 {
        size_of::<ICMPV6_ECHO_REPLY_LH>()
    } else {
        size_of::<ICMP_ECHO_REPLY>()
    };
    let capacity = header + data.len() + 64;
    let mut reply = vec![0_u64; capacity.div_ceil(8)];
    let out = reply.as_mut_ptr().cast();
    let capacity = capacity as u32;
    // SAFETY: The function is called synchronously. Every value and buffer is live for the call.
    let count = unsafe {
        match destination {
            SocketAddr::V4(destination) => {
                let source = match source {
                    Some(SocketAddr::V4(source)) => source.ip().to_bits().to_be(),
                    _ => 0,
                };
                IcmpSendEcho2Ex(
                    handle,
                    null_mut(),
                    None,
                    null(),
                    source,
                    destination.ip().to_bits().to_be(),
                    data.as_ptr().cast(),
                    size,
                    null(),
                    out,
                    capacity,
                    timeout,
                )
            }
            SocketAddr::V6(destination) => {
                let source = match source {
                    Some(SocketAddr::V6(source)) => source,
                    _ => SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0),
                };
                Icmp6SendEcho2(
                    handle,
                    null_mut(),
                    None,
                    null(),
                    &sockaddr(source),
                    &sockaddr(destination),
                    data.as_ptr().cast(),
                    size,
                    null(),
                    out,
                    capacity,
                    timeout,
                )
            }
        }
    };
    let result = if count == 0 {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: A successful call filled the aligned buffer with the selected reply layout.
        unsafe { reply_status(&reply, ipv6) }
    };
    // SAFETY: No operation retains the synchronous handle.
    unsafe { IcmpCloseHandle(handle) };
    result
}

fn uplink_source(interface: Option<&str>, ipv6: bool) -> io::Result<SocketAddr> {
    let snapshot = crate::network::Snapshot::read(false)?;
    let uplink = match interface {
        Some(name) => snapshot
            .interfaces
            .iter()
            .find(|interface| interface.name.eq_ignore_ascii_case(name)),
        None => snapshot.default_interface(ipv6),
    }
    .ok_or_else(|| io::Error::new(io::ErrorKind::NetworkUnreachable, "no ICMP uplink"))?;
    uplink
        .addresses
        .iter()
        .find(|address| {
            address.addr().is_ipv6() == ipv6
                && !matches!(address.addr(), IpAddr::V6(ip) if ip.is_unicast_link_local())
        })
        .map(|address| SocketAddr::new(address.addr(), 0))
        .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no ICMP source on uplink"))
}

unsafe fn reply_status(reply: &[u64], ipv6: bool) -> io::Result<()> {
    // SAFETY: The caller provides an aligned buffer containing the selected reply layout.
    let status = unsafe {
        if ipv6 {
            (*reply.as_ptr().cast::<ICMPV6_ECHO_REPLY_LH>()).Status
        } else {
            (*reply.as_ptr().cast::<ICMP_ECHO_REPLY>()).Status
        }
    };
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::other(format!("ICMP status {status}")))
    }
}

fn sockaddr(address: SocketAddrV6) -> SOCKADDR_IN6 {
    SOCKADDR_IN6 {
        sin6_family: AF_INET6,
        sin6_port: 0,
        sin6_flowinfo: 0,
        sin6_addr: IN6_ADDR {
            u: IN6_ADDR_0 {
                Byte: address.ip().octets(),
            },
        },
        Anonymous: SOCKADDR_IN6_0 {
            sin6_scope_id: address.scope_id(),
        },
    }
}
