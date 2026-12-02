use std::{
    io,
    mem::MaybeUninit,
    net::SocketAddr,
    time::{Duration, Instant},
};

use socket2::{Domain, Protocol, Socket, Type};

pub(super) fn echo(
    destination: SocketAddr,
    source: Option<SocketAddr>,
    interface: Option<&str>,
    egress: Option<&crate::Egress>,
    mark: Option<u32>,
    data: &[u8],
    timeout: Duration,
) -> io::Result<()> {
    let (protocol, kind, reply) = if destination.is_ipv4() {
        (Protocol::ICMPV4, 8, 0)
    } else {
        (Protocol::ICMPV6, 128, 129)
    };
    let domain = Domain::for_address(destination);
    let socket = Socket::new(domain, Type::DGRAM, Some(protocol))
        .or_else(|_| Socket::new(domain, Type::RAW, Some(protocol)))?;
    if let Some(interface) = interface {
        crate::bind_interface(&socket, destination, interface)?;
    } else if let Some(egress) = egress {
        egress.bind(&socket, destination)?;
    }
    #[cfg(target_os = "linux")]
    if let Some(mark) = mark {
        socket.set_mark(mark)?;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = mark;
    if let Some(source) = source {
        socket.bind(&source.into())?;
    }
    socket.connect(&destination.into())?;
    let mut message = Vec::with_capacity(8 + data.len());
    message.extend_from_slice(&[kind, 0, 0, 0, 0xc7, 0x52, 0, 1]);
    message.extend_from_slice(data);
    if destination.is_ipv4() {
        let checksum = super::checksum(&[&message]);
        message[2..4].copy_from_slice(&checksum.to_be_bytes());
    }
    if socket.send(&message)? != message.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "short ICMP request",
        ));
    }
    let start = Instant::now();
    let mut buffer = vec![MaybeUninit::uninit(); 65_575];
    loop {
        let remaining = timeout
            .checked_sub(start.elapsed())
            .filter(|time| !time.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "no ICMP echo reply"))?;
        socket.set_read_timeout(Some(remaining))?;
        let size = socket.recv(&mut buffer)?;
        // SAFETY: recv initializes the returned number of bytes.
        let frame = unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), size) };
        let message = match frame.first().map(|byte| byte >> 4) {
            Some(4) => frame.get(usize::from(frame[0] & 0xf) * 4..).unwrap_or(&[]),
            Some(6) => frame.get(40..).unwrap_or(&[]),
            _ => frame,
        };
        if message.len() >= 8 && message[0] == reply && &message[8..] == data {
            return Ok(());
        }
    }
}
