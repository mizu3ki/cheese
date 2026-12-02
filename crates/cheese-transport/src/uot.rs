//! Sing-box UDP-over-TCP v1 and v2 framing over a byte-stream proxy.

use std::{io, net::SocketAddr, time::Duration};

use bytes::{Buf, Bytes, BytesMut};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf},
    sync::Mutex,
    time::timeout,
};

use crate::{
    address::{encode_address, read_address},
    inbound::{Datagram, DatagramSession},
    stream::{DialOptions, Open, StreamDialer},
    tcp::{Destination, Session},
    udp::{Association, DatagramPath},
};

/// UDP-over-TCP versions supported by SOCKS and TUIC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Version {
    /// Legacy framing with an address on every datagram.
    Legacy,
    /// Version 2, with an initial request header.
    V2,
}

impl Version {
    fn domain(self) -> &'static str {
        match self {
            Self::Legacy => "sp.udp-over-tcp.arpa",
            Self::V2 => "sp.v2.udp-over-tcp.arpa",
        }
    }

    pub(crate) fn inbound(target: &Destination) -> Option<Self> {
        let Destination::Domain(domain, _) = target else {
            return None;
        };
        [Self::Legacy, Self::V2]
            .into_iter()
            .find(|version| version.domain().eq_ignore_ascii_case(domain))
    }
}

pub(crate) async fn open(
    dialer: &impl StreamDialer,
    target: &Destination,
    options: DialOptions,
    version: Version,
) -> io::Result<DatagramPath> {
    let relay = Destination::Domain(version.domain().into(), 0);
    let mut stream = dialer.open_stream(&relay, options).await?;
    if version == Version::V2 {
        let mut header = vec![0];
        encode_address(&mut header, target)?;
        timeout(options.handshake_timeout, async {
            stream.write_all(&header).await?;
            stream.flush().await
        })
        .await??;
    }
    Ok(DatagramPath::Proxy(
        Box::new(Relay::new(stream, None)),
        target.clone(),
    ))
}

pub(crate) struct Inbound {
    inner: Relay,
    peer: SocketAddr,
    auth_user: Option<String>,
    idle: Option<Duration>,
}

impl Inbound {
    pub(crate) fn from_relay(inner: Relay, peer: SocketAddr, auth_user: Option<String>) -> Self {
        Self {
            inner,
            peer,
            auth_user,
            idle: None,
        }
    }

    pub(crate) async fn accept(
        mut stream: Session,
        version: Version,
        peer: SocketAddr,
        auth_user: Option<String>,
        idle: Option<Duration>,
    ) -> io::Result<Self> {
        let destination = if version == Version::V2 {
            timeout(Duration::from_secs(10), async {
                let connected = match stream.read_u8().await? {
                    0 => false,
                    1 => true,
                    _ => return Err(invalid("invalid UDP-over-TCP connection flag")),
                };
                let atyp = stream.read_u8().await?;
                let destination = read_address(&mut stream, atyp).await?;
                Ok(connected.then_some(destination))
            })
            .await??
        } else {
            None
        };
        Ok(Self {
            inner: Relay::new(stream, destination),
            peer,
            auth_user,
            idle,
        })
    }
}

impl DatagramSession for Inbound {
    fn auth_user(&self) -> Option<&str> {
        self.auth_user.as_deref()
    }

    async fn recv(&self) -> io::Result<Datagram> {
        let receive = self.inner.receive();
        let (destination, packet) = match self.idle {
            Some(idle) => timeout(idle, receive).await??,
            None => receive.await?,
        };
        Ok(Datagram {
            source: self.peer,
            destination,
            payload: packet.to_vec(),
        })
    }

    async fn send(&self, _: SocketAddr, source: &Destination, data: &[u8]) -> io::Result<()> {
        self.inner.send(source, data).await
    }
}

pub(crate) struct Relay {
    reader: Mutex<Reader>,
    writer: Mutex<WriteHalf<Session>>,
    target: Option<Destination>,
    socks_addresses: bool,
}

struct Reader {
    stream: ReadHalf<Session>,
    buffer: BytesMut,
}

impl Relay {
    fn new(stream: Session, target: Option<Destination>) -> Self {
        Self::from_stream(stream, target, false)
    }

    pub(crate) fn from_stream(
        stream: Session,
        target: Option<Destination>,
        socks_addresses: bool,
    ) -> Self {
        let (stream, writer) = tokio::io::split(stream);
        Self {
            reader: Mutex::new(Reader {
                stream,
                buffer: BytesMut::with_capacity(4096),
            }),
            writer: Mutex::new(writer),
            target,
            socks_addresses,
        }
    }

    async fn receive(&self) -> io::Result<(Destination, Bytes)> {
        let mut reader = self.reader.lock().await;
        loop {
            if let Some((address_len, payload_len)) =
                frame(&reader.buffer, self.target.is_some(), self.socks_addresses)?
            {
                let mut bytes = reader
                    .buffer
                    .split_to(address_len + 2 + payload_len)
                    .freeze();
                let target = match &self.target {
                    Some(target) => target.clone(),
                    None => {
                        let atyp = address_type(bytes.get_u8(), self.socks_addresses)?;
                        read_address(&mut &bytes.split_to(address_len - 1)[..], atyp).await?
                    }
                };
                bytes.advance(2);
                return Ok((target, bytes));
            }
            let Reader { stream, buffer } = &mut *reader;
            if stream.read_buf(buffer).await? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "UDP-over-TCP stream closed",
                ));
            }
        }
    }

    async fn send(&self, target: &Destination, data: &[u8]) -> io::Result<()> {
        let length =
            u16::try_from(data.len()).map_err(|_| invalid("UDP-over-TCP packet too large"))?;
        let mut frame = Vec::with_capacity(data.len() + 24);
        if self.target.is_none() {
            encode_address(&mut frame, target)?;
            if !self.socks_addresses {
                frame[0] = match frame[0] {
                    1 => 0,
                    4 => 1,
                    3 => 2,
                    _ => unreachable!(),
                };
            }
        }
        frame.extend(length.to_be_bytes());
        frame.extend_from_slice(data);
        let mut writer = self.writer.lock().await;
        writer.write_all(&frame).await?;
        writer.flush().await
    }
}

impl Association for Relay {
    fn supports_multiple_targets(&self) -> bool {
        self.target.is_none()
    }
    fn send_to<'a>(&'a self, target: &'a Destination, data: &'a [u8]) -> Open<'a, ()> {
        Box::pin(self.send(target, data))
    }

    fn recv_packet(&self) -> Open<'_, (Destination, Bytes)> {
        Box::pin(self.receive())
    }
}

fn address_type(byte: u8, socks_addresses: bool) -> io::Result<u8> {
    match (byte, socks_addresses) {
        (1 | 3 | 4, true) => Ok(byte),
        (0, false) => Ok(1),
        (1, false) => Ok(4),
        (2, false) => Ok(3),
        _ => Err(invalid("invalid datagram address family")),
    }
}

fn frame(
    bytes: &[u8],
    connected: bool,
    socks_addresses: bool,
) -> io::Result<Option<(usize, usize)>> {
    let address = if connected {
        0
    } else {
        let Some(first) = bytes.first() else {
            return Ok(None);
        };
        match address_type(*first, socks_addresses)? {
            1 => 7,
            4 => 19,
            3 => match bytes.get(1) {
                Some(length) => usize::from(*length) + 4,
                None => return Ok(None),
            },
            _ => unreachable!(),
        }
    };
    let Some(length) = bytes.get(address..address + 2) else {
        return Ok(None);
    };
    let length = usize::from(u16::from_be_bytes([length[0], length[1]]));
    Ok((bytes.len() >= address + 2 + length).then_some((address, length)))
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
