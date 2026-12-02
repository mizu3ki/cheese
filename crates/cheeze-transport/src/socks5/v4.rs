use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{
    auth::{Credentials, authenticate},
    tcp::{ConnectRequest, Destination, Session},
};

pub(super) async fn read_request(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    users: &[Credentials],
) -> io::Result<ConnectRequest> {
    let command = stream.read_u8().await?;
    let port = stream.read_u16().await?;
    let octets = super::read_array::<4>(stream).await?;
    let username = read_string(stream).await?;
    let auth_user = if users.is_empty() {
        None
    } else if let Some(user) = authenticate(users, &username, b"") {
        Some(user.to_owned())
    } else {
        reply(stream, false).await?;
        return Err(super::denied("SOCKS4 user rejected"));
    };
    if command != 1 {
        reply(stream, false).await?;
        return Err(super::invalid("invalid SOCKS4 CONNECT"));
    }
    let destination = if octets[..3] == [0; 3] && octets[3] != 0 {
        let host = String::from_utf8(read_string(stream).await?)
            .ok()
            .filter(|host| !host.is_empty())
            .ok_or_else(|| super::invalid("invalid SOCKS4a host"))?;
        match host.parse::<std::net::IpAddr>() {
            Ok(ip) => Destination::Ip(SocketAddr::new(ip, port)),
            Err(_) => Destination::Domain(host, port),
        }
    } else {
        Destination::Ip((Ipv4Addr::from(octets), port).into())
    };
    if port == 0 && crate::uot::Version::inbound(&destination).is_none() {
        reply(stream, false).await?;
        return Err(super::invalid("SOCKS4 destination requires a port"));
    }
    Ok(ConnectRequest {
        destination,
        auth_user,
    })
}

async fn read_string(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    for _ in 0..=255 {
        let byte = stream.read_u8().await?;
        if byte == 0 {
            return Ok(data);
        }
        data.push(byte);
    }
    Err(super::invalid("SOCKS4 field exceeds 255 bytes"))
}

pub(super) async fn reply(stream: &mut (impl AsyncWrite + Unpin), success: bool) -> io::Result<()> {
    let status = if success { 90 } else { 91 };
    stream.write_all(&[0, status, 0, 0, 0, 0, 0, 0]).await
}

pub(super) async fn connect(
    mut session: Session,
    target: &Destination,
    username: &str,
) -> io::Result<Session> {
    if username.contains('\0') {
        return Err(super::invalid("SOCKS4 username contains NUL"));
    }
    let (address, port, domain) = match target {
        Destination::Ip(SocketAddr::V4(address)) => (address.ip().octets(), address.port(), None),
        Destination::Domain(host, port)
            if !host.is_empty() && host.len() <= 255 && !host.contains('\0') =>
        {
            ([0, 0, 0, 1], *port, Some(host))
        }
        _ => return Err(super::invalid("SOCKS4 requires an IPv4 destination")),
    };
    let mut request = vec![4, 1];
    request.extend(port.to_be_bytes());
    request.extend(address);
    request.extend(username.as_bytes());
    request.push(0);
    if let Some(domain) = domain {
        request.extend(domain.as_bytes());
        request.push(0);
    }
    session.write_all(&request).await?;
    let response = super::read_array::<8>(&mut session).await?;
    if response[0] != 0 || response[1] != 90 {
        return Err(super::denied("SOCKS4 proxy rejected CONNECT"));
    }
    let port = u16::from_be_bytes([response[2], response[3]]);
    let ip = Ipv4Addr::new(response[4], response[5], response[6], response[7]);
    session.set_bound_addr(Some((ip, port).into()));
    Ok(session)
}
