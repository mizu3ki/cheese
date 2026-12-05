//! Trojan streams and framed datagrams over a TLS or TCP carrier.
//!
//! # Request and carrier
//!
//! The [Trojan protocol] defines a request on top of TLS. It starts with
//! the 56-byte hex SHA-224 password digest, a CRLF, the command and
//! [SOCKS5-style destination], then a second CRLF before the payload.
//! The digest is the wire credential, so [`Key`] omits it from debug output.
//!
//! [`Client`] asks its lower [`StreamDialer`] for a connection to the Trojan
//! server and puts the final destination in the request. The lower layer
//! owns carrier setup, including TLS and the route to the server. This
//! lets a Trojan hop reuse direct or detoured connections and the same
//! authentication and framing across [V2Ray carriers](crate::v2ray).
//! [`MultiplexClient`] layers sing-mux sessions over a Trojan connection.
//!
//! CONNECT goes directly into byte-stream relay. On the native carrier,
//! Cheese tries to send the request with the first payload write to avoid
//! a separate write for the header. A first read or flush can send the
//! header alone, which lets a server-first protocol deliver its greeting.
//!
//! # UDP associations
//!
//! UDP ASSOCIATE uses the byte-stream carrier to carry framed datagrams.
//! Each frame has its own address and a big-endian 16-bit payload length,
//! so one association can carry traffic for multiple destinations.
//! Cheese retains partial frames across canceled reads. After a canceled
//! write, the next send finishes the pending frame before starting a new
//! one. This keeps the peer's parser aligned with the next frame.
//!
//! # Inbound fallback
//!
//! The [upstream fallback design] lets an HTTPS service handle other traffic
//! on the same listener. Cheese considers [`Fallback`] when the credential
//! prefix fails authentication. It replays the inspected bytes so the
//! fallback receives the original stream. Once the credential matches, an
//! invalid request is handled as a Trojan protocol error.
//!
//! Fallback selection uses the negotiated [ALPN] when a protocol map is
//! configured, allowing different backends for HTTP/1.1 and HTTP/2.
//! An unmatched ALPN in a populated map leaves the connection without a
//! fallback target. Use `cargo xtask test-compat trojan` to check interoperability
//! with the pinned sing-box reference.
//!
//! [Trojan protocol]: https://trojan-gfw.github.io/trojan/protocol#valid-trojan-protocol
//! [SOCKS5-style destination]: https://www.rfc-editor.org/rfc/rfc1928.html#section-5
//! [upstream fallback design]: https://trojan-gfw.github.io/trojan/protocol#other-protocols
//! [ALPN]: https://www.rfc-editor.org/rfc/rfc7301.html#section-3

use crate::multiplex as mux;
mod packet;

use cheese_multiplex::Options as MultiplexOptions;
/// A sing-mux client carried by a Trojan proxy.
pub type MultiplexClient = mux::Client<Client>;
mod quic;
pub use crate::v2ray::QuicDialer as QuicClient;
use cheese_v2ray::{StreamIo, Transport};
pub use quic::Server as QuicServer;
mod stream;

use std::{collections::HashMap, fmt, io, net::SocketAddr, time::Duration};

use crate::stream::{DialOptions, Open, StreamDialer};
use bytes::Bytes;
use sha2::{Digest, Sha224};
use subtle::ConstantTimeEq;
use tokio::{io::AsyncReadExt, time::timeout};

use crate::{
    address::{encode_address, read_address},
    inbound::Handler,
    tcp::{self, ConnectRequest, Destination, Session},
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT: u8 = 1;
const UDP_ASSOCIATE: u8 = 3;
const CRLF: [u8; 2] = *b"\r\n";

/// Trojan's 56-byte lowercase hexadecimal SHA-224 password digest.
/// The digest is a credential and is omitted from `Debug` output.
#[derive(Clone, Eq, Hash, PartialEq)]
pub struct Key([u8; 56]);

impl Key {
    /// Derives the Trojan wire credential from the UTF-8 bytes of a password.
    pub fn new(password: &str) -> Self {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut key = [0; 56];
        for (index, byte) in Sha224::digest(password.as_bytes()).into_iter().enumerate() {
            key[2 * index] = HEX[usize::from(byte >> 4)];
            key[2 * index + 1] = HEX[usize::from(byte & 15)];
        }
        Self(key)
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Key").finish_non_exhaustive()
    }
}

/// An accepted Trojan credential and its corresponding routing identity.
#[derive(Clone, Debug)]
pub struct User {
    /// User name passed to routing after authentication. An empty name is treated as absent.
    pub name: String,
    /// Credential used to authenticate this user.
    pub key: Key,
}

/// Targets for connections whose initial bytes fail Trojan authentication.
/// When an ALPN is negotiated and the ALPN map is nonempty, only a
/// matching entry selects a target. Otherwise the default target applies.
#[derive(Clone, Debug, Default)]
pub struct Fallback {
    /// Fallback used when no ALPN was negotiated or the ALPN map is empty.
    pub default: Option<Destination>,
    /// Fallback targets keyed by raw negotiated ALPN bytes.
    pub by_alpn: HashMap<Vec<u8>, Destination>,
}

impl Fallback {
    fn target(&self, alpn: Option<&[u8]>) -> Option<&Destination> {
        match alpn {
            Some(alpn) if !self.by_alpn.is_empty() => self.by_alpn.get(alpn),
            _ => self.default.as_ref(),
        }
    }
}

/// A Trojan client that opens TCP tunnels and framed UDP associations.
pub struct Client {
    /// Carrier dialer used to reach the Trojan server. A TLS layer can wrap the carrier.
    pub lower: std::sync::Arc<dyn StreamDialer>,
    /// Address of the Trojan server, separate from each requested tunnel target.
    pub server: Destination,
    /// Credential sent in the Trojan request header.
    pub key: Key,
    /// Optional transport wrapping the native Trojan stream.
    pub transport: Option<Transport>,
    /// Whether the lower byte-stream carrier runs TLS.
    pub encrypted: bool,
}

impl StreamDialer for Client {
    fn open_stream<'a>(&'a self, target: &'a Destination, opts: DialOptions) -> Open<'a> {
        Box::pin(self.connect(target, opts, false))
    }
}

impl crate::udp::DatagramDialer for Client {
    fn open_datagram<'a>(
        &'a self,
        target: &'a Destination,
        opts: DialOptions,
    ) -> Open<'a, crate::udp::DatagramPath> {
        Box::pin(async move {
            let header = request(&self.key, UDP_ASSOCIATE, target)?;
            let (carrier, header) = self.carrier(header, opts, false).await?;
            Ok(packet::outbound(carrier, target.clone(), header))
        })
    }
}

impl Client {
    async fn connect(
        &self,
        target: &Destination,
        opts: DialOptions,
        brutal: bool,
    ) -> io::Result<Session> {
        let header = request(&self.key, CONNECT, target)?;
        let (carrier, header) = self.carrier(header, opts, brutal).await?;
        let control = carrier.tcp_control.clone();
        let mut session = Session::from_stream(
            stream::PendingRequest::new(carrier, header),
            ([0; 4], 0).into(),
        );
        session.tcp_control = control;
        Ok(session)
    }

    async fn carrier(
        &self,
        header: Bytes,
        opts: DialOptions,
        brutal: bool,
    ) -> io::Result<(Session, Bytes)> {
        let mut carrier = self.lower.open_stream(&self.server, opts).await?;
        if brutal {
            carrier.retain_tcp_control()?;
        }
        match &self.transport {
            Some(transport) => {
                let control = carrier.tcp_control.clone();
                let bound = carrier.bound_addr();
                let authority = match &self.server {
                    Destination::Ip(address) => address.to_string(),
                    Destination::Domain(host, port) => format!("{host}:{port}"),
                };
                let (stream, header) = timeout(
                    opts.handshake_timeout,
                    transport.connect(StreamIo::new(carrier), &authority, header, self.encrypted),
                )
                .await??;
                let mut session = Session::from_stream(stream, bound);
                session.tcp_control = control;
                Ok((session, header))
            }
            None => Ok((carrier, header)),
        }
    }
}

fn request(key: &Key, command: u8, destination: &Destination) -> io::Result<Bytes> {
    let mut bytes = Vec::with_capacity(80);
    bytes.extend_from_slice(&key.0);
    bytes.extend_from_slice(&CRLF);
    bytes.push(command);
    encode_address(&mut bytes, destination)?;
    bytes.extend_from_slice(&CRLF);
    Ok(bytes.into())
}

/// Handles one accepted Trojan byte stream after the caller has accepted the
/// carrier and performed any TLS handshake. `peer` identifies the original
/// client and `alpn` selects a configured fallback. A fallback replays the
/// bytes already consumed during authentication. The future runs through the
/// end of the tunnel or datagram association.
pub async fn serve_stream(
    session: Session,
    peer: SocketAddr,
    alpn: Option<&[u8]>,
    users: &[User],
    fallback: &Fallback,
    handler: &impl Handler,
) -> io::Result<()> {
    serve_inner(
        session,
        peer,
        alpn,
        users,
        fallback,
        handler,
        async |_, _| Err(invalid("Trojan multiplex is disabled")),
    )
    .await
}

/// Handles one inbound Trojan stream and optionally accepts multiplex sessions.
pub async fn serve_stream_with_mux(
    session: Session,
    peer: SocketAddr,
    alpn: Option<&[u8]>,
    users: &[User],
    fallback: &Fallback,
    handler: &(impl Handler + Clone + 'static),
    multiplex: Option<MultiplexOptions>,
) -> io::Result<()> {
    serve_inner(
        session,
        peer,
        alpn,
        users,
        fallback,
        handler,
        async |stream, user| {
            if let Some(options) = multiplex {
                mux::serve(stream, peer, user, handler.clone(), options).await
            } else {
                Err(invalid("Trojan multiplex is disabled"))
            }
        },
    )
    .await
}

/// Negotiates a V2Ray transport and delivers each decoded byte stream as a Trojan session.
pub async fn serve_transport<F>(
    carrier: Session,
    transport: &Transport,
    alpn: Option<&[u8]>,
    mut handle: impl FnMut(Session) -> F,
) -> io::Result<()>
where
    F: std::future::Future<Output = io::Result<()>> + Send + 'static,
{
    let bound = carrier.bound_addr();
    let control = carrier.tcp_control.clone();
    let mut carrier = StreamIo::new(carrier);
    let mut handle = move |stream| {
        let mut session = Session::from_stream(stream, bound);
        session.tcp_control = control.clone();
        handle(session)
    };
    if timeout(HANDSHAKE_TIMEOUT, transport.uses_http2(&mut carrier, alpn)).await?? {
        transport.serve_http2(carrier, handle).await
    } else {
        let stream = timeout(HANDSHAKE_TIMEOUT, transport.accept(carrier)).await??;
        handle(stream).await
    }
}

async fn serve_inner(
    mut session: Session,
    peer: SocketAddr,
    alpn: Option<&[u8]>,
    users: &[User],
    fallback: &Fallback,
    handler: &impl Handler,
    multiplex: impl AsyncFnOnce(Session, Option<String>) -> io::Result<()>,
) -> io::Result<()> {
    let mut prefix = [0; 56];
    let (size, auth) = timeout(
        HANDSHAKE_TIMEOUT,
        authenticate(&mut session, users, &mut prefix),
    )
    .await??;
    let Some(user) = auth else {
        let Some(destination) = fallback.target(alpn) else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Trojan authentication failed",
            ));
        };
        tracing::debug!(%peer, ?destination, "Trojan connection using fallback");
        session.prepend_read_ahead(Bytes::copy_from_slice(&prefix[..size]));
        return relay(session, peer, destination.clone(), None, handler).await;
    };
    let (command, destination) = timeout(HANDSHAKE_TIMEOUT, read_request(&mut session)).await??;
    let user = (!user.name.is_empty()).then(|| user.name.clone());
    tracing::debug!(%peer, command, ?destination, "Trojan request accepted");
    match command {
        CONNECT if mux::is_target(&destination) => multiplex(session, user).await,
        CONNECT => relay(session, peer, destination, user, handler).await,
        UDP_ASSOCIATE => {
            handler
                .relay_udp(packet::Association::new(session, peer, user))
                .await
        }
        _ => Err(invalid("unsupported Trojan command")),
    }
}

async fn authenticate<'a>(
    session: &mut Session,
    users: &'a [User],
    prefix: &mut [u8; 56],
) -> io::Result<(usize, Option<&'a User>)> {
    let mut size = 0;
    while size != prefix.len() {
        let n = session.read(&mut prefix[size..]).await?;
        if n == 0 {
            return if size == 0 {
                Err(io::ErrorKind::UnexpectedEof.into())
            } else {
                Ok((size, None))
            };
        }
        let next = size + n;
        if prefix[size..next]
            .iter()
            .any(|byte| !byte.is_ascii_hexdigit())
        {
            return Ok((next, None));
        }
        size = next;
    }
    let mut selected = None;
    for user in users {
        if bool::from(user.key.0.ct_eq(prefix)) {
            selected = Some(user);
        }
    }
    Ok((size, selected))
}

async fn read_request(session: &mut Session) -> io::Result<(u8, Destination)> {
    read_crlf(session).await?;
    let command = session.read_u8().await?;
    let kind = session.read_u8().await?;
    let destination = read_address(session, kind).await?;
    read_crlf(session).await?;
    Ok((command, destination))
}

async fn read_crlf(session: &mut Session) -> io::Result<()> {
    let mut delimiter = [0; 2];
    session.read_exact(&mut delimiter).await?;
    (delimiter == CRLF)
        .then_some(())
        .ok_or_else(|| invalid("invalid Trojan request delimiter"))
}

async fn relay(
    mut client: Session,
    peer: SocketAddr,
    destination: Destination,
    auth_user: Option<String>,
    handler: &impl Handler,
) -> io::Result<()> {
    let mut upstream = handler
        .connect_tcp(
            peer,
            ConnectRequest {
                destination,
                auth_user,
            },
        )
        .await
        .map_err(|error| match error {
            tcp::ConnectError::Dial(error) => error,
            tcp::ConnectError::Rejected => {
                io::Error::new(io::ErrorKind::PermissionDenied, "Trojan route rejected")
            }
            tcp::ConnectError::Unavailable => {
                io::Error::new(io::ErrorKind::Unsupported, "Trojan route unavailable")
            }
        })?;
    tcp::relay(&mut client, &mut upstream).await
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

impl mux::Proxy for Client {
    fn connect_mux<'a>(
        &'a self,
        target: &'a Destination,
        options: DialOptions,
        brutal: bool,
    ) -> Open<'a> {
        Box::pin(self.connect(target, options, brutal))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn dials_proxy_and_sends_requested_target_even_when_peer_speaks_first() {
        use std::sync::Mutex;
        use tokio::io::{AsyncWriteExt, duplex};

        struct Lower {
            server: Destination,
            stream: Mutex<Option<Session>>,
        }

        impl StreamDialer for Lower {
            fn open_stream<'a>(&'a self, peer: &'a Destination, _: DialOptions) -> Open<'a> {
                assert_eq!(peer, &self.server);
                Box::pin(async { Ok(self.stream.lock().unwrap().take().unwrap()) })
            }
        }

        let (stream, mut wire) = duplex(512);
        let server = Destination::Domain("proxy.test".into(), 443);
        let target = Destination::Domain("db.test".into(), 5432);
        let lower = Lower {
            server: server.clone(),
            stream: Mutex::new(Some(Session::from_stream(
                stream,
                ([127, 0, 0, 1], 1234).into(),
            ))),
        };
        let key = Key::new("test");
        let client = Client {
            transport: None,
            encrypted: false,
            lower: std::sync::Arc::new(lower),
            server,
            key: key.clone(),
        };
        let opts = DialOptions {
            socket_timeout: HANDSHAKE_TIMEOUT,
            handshake_timeout: HANDSHAKE_TIMEOUT,
        };
        let mut session = client.open_stream(&target, opts).await.unwrap();
        let expected = request(&key, CONNECT, &target).unwrap();

        let peer = async {
            let mut header = vec![0; expected.len()];
            wire.read_exact(&mut header).await.unwrap();
            assert_eq!(header, expected);
            wire.write_all(b"!").await.unwrap();
        };
        let exchange = async { tokio::join!(peer, session.read_u8()).1.unwrap() };
        assert_eq!(
            timeout(Duration::from_secs(2), exchange).await.unwrap(),
            b'!'
        );
    }

    #[tokio::test]
    async fn invalid_target_fails_before_opening_tcp_or_udp_carrier() {
        use crate::udp::DatagramDialer;
        struct UnexpectedDial;
        impl StreamDialer for UnexpectedDial {
            fn open_stream<'a>(&'a self, _: &'a Destination, _: DialOptions) -> Open<'a> {
                panic!("invalid target reached the carrier");
            }
        }
        let client = Client {
            transport: None,
            encrypted: false,
            lower: std::sync::Arc::new(UnexpectedDial),
            server: Destination::Domain("proxy.test".into(), 443),
            key: Key::new("test"),
        };
        for host in [String::new(), "x".repeat(256), "x\0y".into()] {
            let target = Destination::Domain(host, 80);
            assert!(
                matches!(client.open_stream(&target,DialOptions::FETCH).await, Err(e) if e.kind()==io::ErrorKind::InvalidData)
            );
            assert!(
                matches!(client.open_datagram(&target,DialOptions::FETCH).await, Err(e) if e.kind()==io::ErrorKind::InvalidData)
            );
        }
    }

    #[test]
    fn encodes_the_sha224_password_and_address_header() {
        let key = Key::new("abc");
        let header = request(&key, CONNECT, &Destination::Domain("test".into(), 443)).unwrap();
        assert_eq!(
            &header[..56],
            b"23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
        );
        assert_eq!(&header[56..], b"\r\n\x01\x03\x04test\x01\xbb\r\n");
    }
}
