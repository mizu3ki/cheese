//! Shared ATYP, address, and port encoding for SOCKS5 and Trojan.

use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
};

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::tcp::Destination;

pub(crate) fn encode_address(request: &mut Vec<u8>, target: &Destination) -> io::Result<()> {
    match target {
        Destination::Ip(address) => encode_ip(request, *address),
        Destination::Domain(host, port) => {
            let length = u8::try_from(host.len())
                .ok()
                .filter(|length| *length != 0 && !host.contains('\0'))
                .ok_or_else(|| invalid("invalid target domain"))?;
            request.extend([3, length]);
            request.extend(host.as_bytes());
            request.extend(port.to_be_bytes());
        }
    }
    Ok(())
}

pub(crate) async fn read_address(
    stream: &mut (impl AsyncRead + Unpin),
    address_type: u8,
) -> io::Result<Destination> {
    match address_type {
        1 => {
            let mut octets = [0; 4];
            stream.read_exact(&mut octets).await?;
            let ip = Ipv4Addr::from(octets);
            let port = stream.read_u16().await?;
            Ok(Destination::Ip(SocketAddr::from((ip, port))))
        }
        4 => {
            let mut octets = [0; 16];
            stream.read_exact(&mut octets).await?;
            let ip = Ipv6Addr::from(octets);
            let port = stream.read_u16().await?;
            Ok(Destination::Ip(SocketAddr::from((ip, port))))
        }
        3 => read_domain(stream).await,
        _ => Err(invalid("unknown address type")),
    }
}

async fn read_domain(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Destination> {
    let length = usize::from(stream.read_u8().await?);
    let mut bytes = vec![0; length];
    stream.read_exact(&mut bytes).await?;
    let port = stream.read_u16().await?;
    match String::from_utf8(bytes) {
        Ok(host) if !host.is_empty() && !host.contains('\0') => Ok(Destination::Domain(host, port)),
        _ => Err(invalid("invalid domain")),
    }
}

pub(crate) fn encode_ip(response: &mut Vec<u8>, address: SocketAddr) {
    match address {
        SocketAddr::V4(address) => {
            response.push(1);
            response.extend(address.ip().octets());
        }
        SocketAddr::V6(address) => {
            response.push(4);
            response.extend(address.ip().octets());
        }
    }
    response.extend(address.port().to_be_bytes());
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
