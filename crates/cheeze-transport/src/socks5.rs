//! SOCKS5 authentication, TCP CONNECT and UDP ASSOCIATE.

mod udp;

pub use udp::{UdpAssociation, udp_associate, udp_associate_with};

use std::{
    future::Future,
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

use crate::{
    auth::{Credentials, authenticate},
    inbound::Handler,
    tcp::{self, ConnectError, ConnectRequest, Destination, Session, TcpStream},
};

const VERSION: u8 = 5;
const AUTH_VERSION: u8 = 1;
const NO_AUTH: u8 = 0;
const USER_PASSWORD: u8 = 2;
const NO_ACCEPTABLE_METHOD: u8 = 0xff;

#[derive(Clone, Copy, Debug)]
#[repr(u8)]
pub enum Failure {
    General = 1,
    NotAllowed = 2,
    NetworkUnreachable = 3,
    HostUnreachable = 4,
    ConnectionRefused = 5,
    CommandUnsupported = 7,
    AddressUnsupported = 8,
}

/// Serves one SOCKS5 CONNECT request using a caller-supplied connection function.
pub async fn serve<F>(client: TcpStream, connect: impl FnOnce(Destination) -> F) -> io::Result<()>
where
    F: Future<Output = Result<Session, ConnectError>>,
{
    serve_with_auth(client, &[], |request| connect(request.destination)).await
}

/// Serves a CONNECT request, requiring username/password when users are configured.
pub async fn serve_with_auth<F>(
    client: TcpStream,
    users: &[Credentials],
    connect: impl FnOnce(ConnectRequest) -> F,
) -> io::Result<()>
where
    F: Future<Output = Result<Session, ConnectError>>,
{
    serve_session(
        client,
        users,
        connect,
        None::<fn(udp::InboundAssociation) -> std::future::Ready<io::Result<()>>>,
    )
    .await
}

/// Serves TCP CONNECT and UDP ASSOCIATE using the supplied handlers.
pub async fn serve_with_udp<F, U>(
    client: TcpStream,
    users: &[Credentials],
    connect: impl FnOnce(ConnectRequest) -> F,
    exchange: impl Fn(SocketAddr, ConnectRequest, Vec<u8>) -> U,
) -> io::Result<()>
where
    F: Future<Output = Result<Session, ConnectError>>,
    U: Future<Output = io::Result<Option<Vec<u8>>>> + Send + 'static,
{
    serve_session(
        client,
        users,
        connect,
        Some(|association| udp::serve_exchanges(association, exchange)),
    )
    .await
}

/// Serves TCP tunnels and bidirectional UDP associations through a common routing handler.
pub async fn serve_with_handler(
    client: TcpStream,
    users: &[Credentials],
    handler: &impl Handler,
) -> io::Result<()> {
    let peer = client.peer_addr()?;
    serve_session(
        client,
        users,
        |request| handler.connect_tcp(peer, request),
        Some(|association| handler.relay_udp(association)),
    )
    .await
}

async fn serve_session<F, U>(
    mut client: TcpStream,
    users: &[Credentials],
    connect: impl FnOnce(ConnectRequest) -> F,
    udp_handler: Option<impl FnOnce(udp::InboundAssociation) -> U>,
) -> io::Result<()>
where
    F: Future<Output = Result<Session, ConnectError>>,
    U: Future<Output = io::Result<()>>,
{
    let (command, request) = timeout(Duration::from_secs(10), async {
        let auth_user = negotiate_inbound(&mut client, users).await?;
        let (command, destination) = read_request(&mut client, udp_handler.is_some()).await?;
        Ok::<_, io::Error>((
            command,
            ConnectRequest {
                destination,
                auth_user: auth_user.map(str::to_owned),
            },
        ))
    })
    .await??;
    if command == 3 {
        let handler = udp_handler.ok_or_else(|| invalid("UDP ASSOCIATE is unavailable"))?;
        return udp::serve_association(client, request, handler).await;
    }
    let mut upstream = match connect(request).await {
        Ok(stream) => stream,
        Err(ConnectError::Rejected) => return reply(&mut client, Err(Failure::NotAllowed)).await,
        Err(ConnectError::Unavailable) => return reply(&mut client, Err(Failure::General)).await,
        Err(ConnectError::Dial(error)) => {
            reply(&mut client, Err(dial_failure(&error))).await?;
            return Err(error);
        }
    };
    reply(&mut client, Ok(upstream.bound_addr())).await?;
    tcp::relay(&mut client, &mut upstream).await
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

/// Opens a TCP tunnel over a session connected to a SOCKS5 proxy.
pub async fn connect_over(stream: Session, target: &Destination) -> io::Result<Session> {
    connect_over_with_auth(stream, target, None).await
}

/// Opens a tunnel, using username/password authentication when configured.
pub async fn connect_over_with_auth(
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

pub(crate) fn encode_address(request: &mut Vec<u8>, target: &Destination) -> io::Result<()> {
    match target {
        Destination::Ip(address) => encode_ip(request, *address),
        Destination::Domain(host, port) => {
            let length = u8::try_from(host.len())
                .ok()
                .filter(|length| *length != 0 && !host.contains('\0'))
                .ok_or_else(|| invalid("invalid SOCKS5 target domain"))?;
            request.extend([3, length]);
            request.extend(host.as_bytes());
            request.extend(port.to_be_bytes());
        }
    }
    Ok(())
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

/// Reads exactly one CONNECT request, leaving any subsequent payload in the stream.
pub async fn read_connect(stream: &mut TcpStream) -> io::Result<Destination> {
    negotiate_inbound(stream, &[]).await?;
    read_request(stream, false)
        .await
        .map(|(_, destination)| destination)
}

async fn negotiate_inbound<'a>(
    stream: &mut TcpStream,
    users: &'a [Credentials],
) -> io::Result<Option<&'a str>> {
    let [version, count] = read_array(stream).await?;
    if version != VERSION {
        return Err(invalid("expected SOCKS5 greeting"));
    }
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
    let authenticated = if username.is_empty() || password.is_empty() {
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

async fn read_request(stream: &mut TcpStream, allow_udp: bool) -> io::Result<(u8, Destination)> {
    let [version, command, reserved, address_type] = read_array(stream).await?;
    if version != VERSION || reserved != 0 {
        return reject(stream, Failure::General, "invalid SOCKS5 request").await;
    }
    if command != 1 && !(allow_udp && command == 3) {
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

pub(crate) async fn read_address(
    stream: &mut (impl AsyncRead + Unpin),
    address_type: u8,
) -> io::Result<Destination> {
    match address_type {
        1 => {
            let ip = Ipv4Addr::from(read_array::<4>(stream).await?);
            let port = stream.read_u16().await?;
            Ok(Destination::Ip(SocketAddr::from((ip, port))))
        }
        4 => {
            let ip = Ipv6Addr::from(read_array::<16>(stream).await?);
            let port = stream.read_u16().await?;
            Ok(Destination::Ip(SocketAddr::from((ip, port))))
        }
        3 => read_domain(stream).await,
        _ => Err(invalid("unknown SOCKS5 address type")),
    }
}

async fn read_domain(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Destination> {
    let bytes = read_counted(stream).await?;
    let port = stream.read_u16().await?;
    match String::from_utf8(bytes) {
        Ok(host) if !host.is_empty() && !host.contains('\0') => Ok(Destination::Domain(host, port)),
        _ => Err(invalid("invalid SOCKS5 domain")),
    }
}

pub async fn reply(stream: &mut TcpStream, result: Result<SocketAddr, Failure>) -> io::Result<()> {
    let (code, address) = match result {
        Ok(address) => (0, address),
        Err(failure) => (failure as u8, SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))),
    };
    let mut response = Vec::with_capacity(22);
    response.extend([VERSION, code, 0]);
    encode_ip(&mut response, address);
    stream.write_all(&response).await
}

fn encode_ip(response: &mut Vec<u8>, address: SocketAddr) {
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

async fn reject<T>(stream: &mut TcpStream, failure: Failure, message: &str) -> io::Result<T> {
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
