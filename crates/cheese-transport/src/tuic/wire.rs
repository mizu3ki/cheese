use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
    time::Duration,
};

use bytes::{BufMut, Bytes, BytesMut};
use quinn::Connection;
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    task::JoinSet,
};

use crate::tcp::Destination;

use super::{RelayMode, invalid};

pub(super) const VERSION: u8 = 5;
pub(super) const AUTHENTICATE: u8 = 0;
pub(super) const CONNECT: u8 = 1;
pub(super) const PACKET: u8 = 2;
pub(super) const DISSOCIATE: u8 = 3;
pub(super) const HEARTBEAT: u8 = 4;
pub(super) const MAX_PAYLOAD: usize = u16::MAX as usize;
const MAX_WIRE_PACKET: usize = 10 + 259 + MAX_PAYLOAD;
pub(super) const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) async fn read_command(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<u8> {
    if reader.read_u8().await? != VERSION {
        return Err(invalid("unsupported TUIC version"));
    }
    reader.read_u8().await
}

pub(super) async fn read_address(
    reader: &mut (impl AsyncRead + Unpin),
) -> io::Result<Option<Destination>> {
    let address = match reader.read_u8().await? {
        0xff => return Ok(None),
        0 => {
            let length = usize::from(reader.read_u8().await?);
            let mut name = vec![0; length];
            reader.read_exact(&mut name).await?;
            let host = String::from_utf8(name).map_err(invalid)?;
            if host.is_empty() {
                return Err(invalid("empty TUIC hostname"));
            }
            Destination::Domain(host, reader.read_u16().await?)
        }
        1 => Destination::Ip(
            (
                Ipv4Addr::from(reader.read_u32().await?),
                reader.read_u16().await?,
            )
                .into(),
        ),
        2 => Destination::Ip(
            (
                Ipv6Addr::from(reader.read_u128().await?),
                reader.read_u16().await?,
            )
                .into(),
        ),
        _ => return Err(invalid("unknown TUIC address type")),
    };
    Ok(Some(address))
}

pub(super) fn write_address(output: &mut BytesMut, target: &Destination) -> io::Result<()> {
    match target {
        Destination::Domain(host, port) => {
            let length = u8::try_from(host.len()).map_err(invalid)?;
            if length == 0 {
                return Err(invalid("empty TUIC hostname"));
            }
            output.put_u8(0);
            output.put_u8(length);
            output.extend_from_slice(host.as_bytes());
            output.put_u16(*port);
        }
        Destination::Ip(std::net::SocketAddr::V4(address)) => {
            output.put_u8(1);
            output.extend_from_slice(&address.ip().octets());
            output.put_u16(address.port());
        }
        Destination::Ip(std::net::SocketAddr::V6(address)) => {
            output.put_u8(2);
            output.extend_from_slice(&address.ip().octets());
            output.put_u16(address.port());
        }
    }
    Ok(())
}

pub(super) struct Fragment {
    pub association: u16,
    pub packet: u16,
    pub total: u8,
    pub index: u8,
    pub address: Option<Destination>,
    pub bytes: Bytes,
}

async fn read_fragment(mut input: &[u8]) -> io::Result<Fragment> {
    let association = input.read_u16().await?;
    let packet = input.read_u16().await?;
    let total = input.read_u8().await?;
    let index = input.read_u8().await?;
    let size = usize::from(input.read_u16().await?);
    let address = read_address(&mut input).await?;
    if total == 0 || index >= total || address.is_some() != (index == 0) || size != input.len() {
        return Err(invalid("invalid TUIC UDP packet framing"));
    }
    Ok(Fragment {
        association,
        packet,
        total,
        index,
        address,
        bytes: Bytes::copy_from_slice(input),
    })
}

pub(super) enum Event {
    Authenticate([u8; 48]),
    Packet(RelayMode, Fragment),
    Dissociate(u16),
}

impl Event {
    async fn parse(mut input: &[u8], mode: RelayMode) -> io::Result<Option<Self>> {
        match (read_command(&mut input).await?, mode) {
            (AUTHENTICATE, RelayMode::Quic) => {
                Ok(Some(Self::Authenticate(input.try_into().map_err(invalid)?)))
            }
            (DISSOCIATE, RelayMode::Quic) => Ok(Some(Self::Dissociate(u16::from_be_bytes(
                input.try_into().map_err(invalid)?,
            )))),
            (PACKET, _) => Ok(Some(Self::Packet(mode, read_fragment(input).await?))),
            (HEARTBEAT, RelayMode::Native) if input.is_empty() => Ok(None),
            _ => Err(invalid("unexpected TUIC command")),
        }
    }
}

pub(super) async fn send_uni(connection: &Connection, bytes: &[u8]) -> io::Result<()> {
    let mut stream = connection.open_uni().await.map_err(io::Error::other)?;
    stream.write_all(bytes).await.map_err(io::Error::other)?;
    stream.finish().map_err(io::Error::other)
}

#[derive(Default)]
pub(super) struct Reader {
    readers: JoinSet<io::Result<Option<Event>>>,
}

impl Reader {
    pub async fn next(&mut self, conn: &Connection) -> io::Result<Event> {
        loop {
            let event = tokio::select! {
                stream = conn.accept_uni(), if self.readers.len() < 128 => {
                    let mut stream = stream.map_err(io::Error::other)?;
                    self.readers.spawn(async move {
                        let input = tokio::time::timeout(COMMAND_TIMEOUT, stream.read_to_end(MAX_WIRE_PACKET))
                            .await?.map_err(io::Error::other)?;
                        Event::parse(&input, RelayMode::Quic).await
                    });
                    continue;
                }
                Some(event) = self.readers.join_next(), if !self.readers.is_empty() => {
                    event.map_err(io::Error::other)??
                }
                packet = conn.read_datagram() => {
                    let packet = packet.map_err(io::Error::other)?;
                    // A datagram can be truncated or malformed in isolation.
                    Event::parse(&packet, RelayMode::Native).await.ok().flatten()
                }
            };
            if let Some(event) = event {
                return Ok(event);
            }
        }
    }
}
