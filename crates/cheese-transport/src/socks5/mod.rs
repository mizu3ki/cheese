//! SOCKS5 authentication, TCP CONNECT and UDP ASSOCIATE.
//!
//! [RFC 1928 §3–6] defines method negotiation, requests and replies.
//! [RFC 1929 §2] defines the username/password exchange. For a UDP association,
//! the TCP connection carries this negotiation and stays open for the lifetime
//! of the relay. Keeping it in the association lets a TCP close end UDP I/O
//! even while the UDP socket is idle.
//!
//! [RFC 1928 §7] makes SOCKS-level fragmentation optional. Cheese accepts
//! standalone datagrams and drops packets with a nonzero `FRAG` field, as
//! required for an implementation without SOCKS fragment reassembly.
//!
//! The outbound relay uses the TCP peer's IP if the server returns an
//! unspecified bind address. For a relay named by domain, [`RelayResolver`]
//! lets the caller apply the same DNS policy it uses for other outbound
//! destinations.
//!
//! [RFC 1928 §3–6]: https://www.rfc-editor.org/rfc/rfc1928.html#section-3
//! [RFC 1928 §7]: https://www.rfc-editor.org/rfc/rfc1928.html#section-7
//! [RFC 1929 §2]: https://www.rfc-editor.org/rfc/rfc1929.html#section-2

mod client;
mod v4;
pub use client::{Client, RelayResolver, Version};
use tokio::net::TcpStream;
mod udp;

pub(crate) use udp::UdpAssociation;
use udp::udp_associate_with;

use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

use crate::{
    address::{encode_address, encode_ip, read_address},
    auth::{Credentials, authenticate},
    inbound::Handler,
    tcp::{self, ConnectError, ConnectRequest, Destination, Session},
};

const VERSION: u8 = 5;
const AUTH_VERSION: u8 = 1;
const NO_AUTH: u8 = 0;
const USER_PASSWORD: u8 = 2;
const NO_ACCEPTABLE_METHOD: u8 = 0xff;

#[derive(Clone, Copy, Debug)]
#[repr(u8)]
enum Failure {
    General = 1,
    NotAllowed = 2,
    NetworkUnreachable = 3,
    HostUnreachable = 4,
    ConnectionRefused = 5,
    CommandUnsupported = 7,
    AddressUnsupported = 8,
}

/// Serves TCP tunnels and bidirectional UDP associations through a common routing handler.
pub async fn serve_with_handler(
    client: TcpStream,
    users: &[Credentials],
    handler: &impl Handler,
) -> io::Result<()> {
    serve_with_options(client, users, handler, &Default::default(), None).await
}

/// Serves a SOCKS connection with configured UDP relay sockets and idle timeout.
pub async fn serve_with_options(
    client: TcpStream,
    users: &[Credentials],
    handler: &impl Handler,
    socket: &crate::socket::Options,
    udp_timeout: Option<Duration>,
) -> io::Result<()> {
    let local = client.local_addr()?;
    let peer = client.peer_addr()?;
    serve_stream(
        Session::from_tcp_stream(client)?,
        local,
        peer,
        users,
        handler,
        socket,
        udp_timeout,
    )
    .await
}

/// Serves a SOCKS connection carried by an existing byte stream.
pub async fn serve_stream(
    mut client: Session,
    local: SocketAddr,
    peer: SocketAddr,
    users: &[Credentials],
    handler: &impl Handler,
    socket: &crate::socket::Options,
    udp_timeout: Option<Duration>,
) -> io::Result<()> {
    let (version, command, request) = timeout(Duration::from_secs(10), async {
        let version = client.read_u8().await?;
        if version == 4 {
            let request = v4::read_request(&mut client, users).await?;
            return Ok((version, 1, request));
        }
        if version != VERSION {
            return Err(invalid("unknown SOCKS version"));
        }
        let auth_user = negotiate_inbound(&mut client, users).await?;
        let (command, destination) = read_request(&mut client).await?;
        Ok::<_, io::Error>((
            version,
            command,
            ConnectRequest {
                destination,
                auth_user: auth_user.map(str::to_owned),
            },
        ))
    })
    .await??;
    if command == 3 {
        return udp::serve_association(
            client,
            local,
            peer,
            request,
            socket,
            udp_timeout,
            |association| handler.relay_udp(association),
        )
        .await;
    }
    if let Some(uot) = crate::uot::Version::inbound(&request.destination) {
        connect_reply(&mut client, version, Ok(([0; 4], 0).into())).await?;
        let stream = client;
        let inbound =
            crate::uot::Inbound::accept(stream, uot, peer, request.auth_user, udp_timeout).await?;
        return handler.relay_udp(inbound).await;
    }
    let mut upstream = match handler.connect_tcp(peer, request).await {
        Ok(stream) => stream,
        Err(ConnectError::Rejected) => {
            return connect_reply(&mut client, version, Err(Failure::NotAllowed)).await;
        }
        Err(ConnectError::Unavailable) => {
            return connect_reply(&mut client, version, Err(Failure::General)).await;
        }
        Err(ConnectError::Dial(error)) => {
            connect_reply(&mut client, version, Err(dial_failure(&error))).await?;
            return Err(error);
        }
    };
    connect_reply(&mut client, version, Ok(upstream.bound_addr())).await?;
    tcp::relay(&mut client, &mut upstream).await
}

async fn connect_reply(
    client: &mut Session,
    version: u8,
    result: Result<SocketAddr, Failure>,
) -> io::Result<()> {
    if version == 4 {
        v4::reply(client, result.is_ok()).await
    } else {
        reply(client, result).await
    }
}

fn dial_failure(error: &io::Error) -> Failure {
    match error.kind() {
        io::ErrorKind::ConnectionRefused => Failure::ConnectionRefused,
        io::ErrorKind::NetworkUnreachable => Failure::NetworkUnreachable,
        io::ErrorKind::HostUnreachable | io::ErrorKind::NotFound | io::ErrorKind::TimedOut => {
            Failure::HostUnreachable
        }
        io::ErrorKind::PermissionDenied => Failure::NotAllowed,
        _ => Failure::General,
    }
}

/// Opens a tunnel, using username/password authentication when configured.
async fn connect_over_with_auth(
    mut stream: Session,
    target: &Destination,
    credentials: Option<&Credentials>,
) -> io::Result<Session> {
    let bound = match send_command(&mut stream, 1, "CONNECT", target, credentials).await? {
        Destination::Ip(address) => Some(address),
        Destination::Domain(..) => None,
    };
    stream.set_bound_addr(bound);
    Ok(stream)
}

async fn send_command(
    stream: &mut Session,
    command: u8,
    name: &str,
    target: &Destination,
    credentials: Option<&Credentials>,
) -> io::Result<Destination> {
    let mut request = Vec::with_capacity(22);
    request.extend([VERSION, command, 0]);
    encode_address(&mut request, target)?;
    negotiate_outbound(stream, credentials)
        .await
        .inspect_err(|error| {
            tracing::debug!(command = name, ?target, %error, "SOCKS5 negotiation failed");
        })?;
    stream.write_all(&request).await?;
    let [version, code, reserved, address_type] = read_array(stream).await?;
    if version != VERSION || reserved != 0 {
        return Err(invalid("invalid SOCKS5 command response"));
    }
    tracing::debug!(
        command = name,
        ?target,
        reply_code = code,
        "SOCKS5 command result"
    );
    if code != 0 {
        return Err(connect_error(code, name));
    }
    read_address(stream, address_type).await
}

async fn negotiate_outbound(
    stream: &mut Session,
    credentials: Option<&Credentials>,
) -> io::Result<()> {
    let method = if let Some(credentials) = credentials {
        credentials.validate_socks5()?;
        USER_PASSWORD
    } else {
        NO_AUTH
    };
    stream.write_all(&[VERSION, 1, method]).await?;
    match read_array(stream).await? {
        [VERSION, selected] if selected == method => {}
        [VERSION, _] => {
            return Err(denied(
                "SOCKS5 proxy declined the configured authentication method",
            ));
        }
        _ => return Err(invalid("invalid SOCKS5 method response")),
    }
    if let Some(credentials) = credentials {
        let username = credentials.username.as_bytes();
        let password = credentials.password.as_bytes();
        let mut request = Vec::with_capacity(username.len() + password.len() + 3);
        request.extend([AUTH_VERSION, username.len() as u8]);
        request.extend(username);
        request.push(password.len() as u8);
        request.extend(password);
        stream.write_all(&request).await?;
        match read_array(stream).await? {
            [AUTH_VERSION, 0] => {}
            [AUTH_VERSION, _] => return Err(denied("SOCKS5 proxy rejected credentials")),
            _ => return Err(invalid("invalid SOCKS5 authentication response")),
        }
    }
    Ok(())
}

fn connect_error(code: u8, command: &str) -> io::Error {
    let kind = match code {
        2 => io::ErrorKind::PermissionDenied,
        3 => io::ErrorKind::NetworkUnreachable,
        4 => io::ErrorKind::HostUnreachable,
        5 => io::ErrorKind::ConnectionRefused,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(
        kind,
        format!("SOCKS5 proxy rejected {command} with code {code}"),
    )
}

async fn negotiate_inbound<'a>(
    stream: &mut Session,
    users: &'a [Credentials],
) -> io::Result<Option<&'a str>> {
    let count = stream.read_u8().await?;
    let mut methods = vec![0; usize::from(count)];
    stream.read_exact(&mut methods).await?;
    let method = if users.is_empty() {
        NO_AUTH
    } else {
        USER_PASSWORD
    };
    if !methods.contains(&method) {
        stream.write_all(&[VERSION, NO_ACCEPTABLE_METHOD]).await?;
        return Err(denied(
            "SOCKS5 client did not offer the required authentication method",
        ));
    }
    stream.write_all(&[VERSION, method]).await?;
    if method == NO_AUTH {
        return Ok(None);
    }

    if stream.read_u8().await? != AUTH_VERSION {
        stream.write_all(&[AUTH_VERSION, 1]).await?;
        return Err(invalid("invalid SOCKS5 authentication version"));
    }
    let username = read_counted(stream).await?;
    let password = read_counted(stream).await?;
    let authenticated = if username.is_empty() {
        None
    } else {
        authenticate(users, &username, &password)
    };
    stream
        .write_all(&[AUTH_VERSION, u8::from(authenticated.is_none())])
        .await?;
    authenticated
        .map(Some)
        .ok_or_else(|| denied("SOCKS5 credentials rejected"))
}

async fn read_counted(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let length = stream.read_u8().await?;
    let mut bytes = vec![0; usize::from(length)];
    stream.read_exact(&mut bytes).await?;
    Ok(bytes)
}

async fn read_request(stream: &mut Session) -> io::Result<(u8, Destination)> {
    let [version, command, reserved, address_type] = read_array(stream).await?;
    if version != VERSION || reserved != 0 {
        return reject(stream, Failure::General, "invalid SOCKS5 request").await;
    }
    if command != 1 && command != 3 {
        return reject(
            stream,
            Failure::CommandUnsupported,
            "unsupported SOCKS5 command",
        )
        .await;
    }
    match read_address(stream, address_type).await {
        Err(error) if error.kind() == io::ErrorKind::InvalidData => {
            reply(stream, Err(Failure::AddressUnsupported)).await?;
            Err(error)
        }
        result => result.map(|destination| (command, destination)),
    }
}

async fn reply(stream: &mut Session, result: Result<SocketAddr, Failure>) -> io::Result<()> {
    let (code, address) = match result {
        Ok(address) => (0, address),
        Err(failure) => (failure as u8, SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))),
    };
    let mut response = Vec::with_capacity(22);
    response.extend([VERSION, code, 0]);
    encode_ip(&mut response, address);
    stream.write_all(&response).await
}

async fn reject<T>(stream: &mut Session, failure: Failure, message: &str) -> io::Result<T> {
    reply(stream, Err(failure)).await?;
    Err(invalid(message))
}

async fn read_array<const N: usize>(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    stream.read_exact(&mut bytes).await?;
    Ok(bytes)
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn denied(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}
