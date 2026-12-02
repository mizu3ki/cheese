use std::{io, net::SocketAddr};

/// Retrieves the pre-NAT destination of a redirected TCP connection.
#[cfg(target_os = "linux")]
pub fn destination(stream: &tokio::net::TcpStream) -> io::Result<SocketAddr> {
    use std::os::fd::AsRawFd;

    let peer = stream.peer_addr()?;
    let ipv4 = peer.ip().to_canonical().is_ipv4();
    let (level, option) = if ipv4 {
        (libc::SOL_IP, libc::SO_ORIGINAL_DST)
    } else {
        (libc::SOL_IPV6, libc::IP6T_SO_ORIGINAL_DST)
    };
    let mut address = std::mem::MaybeUninit::<libc::sockaddr_storage>::zeroed();
    let mut len = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: The storage is aligned, initialized to zero and has the advertised size.
    unsafe {
        if libc::getsockopt(
            stream.as_raw_fd(),
            level,
            option,
            address.as_mut_ptr().cast(),
            &mut len,
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }
        match (i32::from(address.assume_init_ref().ss_family), len as usize) {
            (libc::AF_INET, len) if len >= size_of::<libc::sockaddr_in>() => Ok(
                super::tproxy::address_v4(address.as_ptr().cast::<libc::sockaddr_in>().read()),
            ),
            (libc::AF_INET6, len) if len >= size_of::<libc::sockaddr_in6>() => Ok(
                super::tproxy::address_v6(address.as_ptr().cast::<libc::sockaddr_in6>().read()),
            ),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid redirect destination",
            )),
        }
    }
}

/// Retrieves the pre-NAT destination of a TCP connection redirected by PF.
#[cfg(target_os = "macos")]
pub fn destination(stream: &tokio::net::TcpStream) -> io::Result<SocketAddr> {
    use std::{
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
        os::fd::AsRawFd,
    };

    #[repr(C)]
    struct NatLookup {
        source: [u8; 16],
        dest: [u8; 16],
        original_source: [u8; 16],
        original_dest: [u8; 16],
        source_port: [u8; 4],
        dest_port: [u8; 4],
        original_source_port: [u8; 4],
        original_dest_port: [u8; 4],
        family: u8,
        protocol: u8,
        variant: u8,
        direction: u8,
    }

    fn encode(ip: IpAddr) -> [u8; 16] {
        match ip {
            IpAddr::V4(ip) => {
                let mut bytes = [0; 16];
                bytes[..4].copy_from_slice(&ip.octets());
                bytes
            }
            IpAddr::V6(ip) => ip.octets(),
        }
    }

    const DIOC_NAT_LOOK: libc::c_ulong = 0xc000_0000
        | ((size_of::<NatLookup>() as libc::c_ulong) << 16)
        | (b'D' as libc::c_ulong) << 8
        | 23;
    let source = stream.peer_addr()?;
    let dest = stream.local_addr()?;
    let ipv4 = source.ip().to_canonical().is_ipv4();
    let mut request = NatLookup {
        source: encode(source.ip().to_canonical()),
        dest: encode(dest.ip().to_canonical()),
        original_source: [0; 16],
        original_dest: [0; 16],
        source_port: [
            source.port().to_be_bytes()[0],
            source.port().to_be_bytes()[1],
            0,
            0,
        ],
        dest_port: [
            dest.port().to_be_bytes()[0],
            dest.port().to_be_bytes()[1],
            0,
            0,
        ],
        original_source_port: [0; 4],
        original_dest_port: [0; 4],
        family: if ipv4 {
            libc::AF_INET as u8
        } else {
            libc::AF_INET6 as u8
        },
        protocol: libc::IPPROTO_TCP as u8,
        variant: 0,
        direction: 2, // PF_OUT
    };
    let pf = std::fs::File::open("/dev/pf")?;
    // SAFETY: The descriptor is a live PF device, and request matches XNU's pfioc_natlook.
    if unsafe { libc::ioctl(pf.as_raw_fd(), DIOC_NAT_LOOK, &mut request) } == -1 {
        return Err(io::Error::last_os_error());
    }
    let ip = if ipv4 {
        Ipv4Addr::from(<[u8; 4]>::try_from(&request.original_dest[..4]).unwrap()).into()
    } else {
        Ipv6Addr::from(request.original_dest).into()
    };
    let port = u16::from_be_bytes([request.original_dest_port[0], request.original_dest_port[1]]);
    Ok(SocketAddr::new(ip, port))
}

/// Reports that pre-NAT lookup is unsupported on this operating system.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn destination(_: &tokio::net::TcpStream) -> io::Result<SocketAddr> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "redirect requires Linux or macOS",
    ))
}
