use std::{io, net::SocketAddr};

use bytes::{Bytes, BytesMut};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf},
    sync::Mutex,
};

use crate::{
    address::{encode_address, read_address},
    inbound::{Datagram, DatagramSession},
    tcp::{Destination, Session},
    udp,
};

use super::{CRLF, Key, UDP_ASSOCIATE, invalid, request};

pub struct UdpSession {
    io: PacketIo,
    target: Destination,
}

impl UdpSession {
    pub(super) fn new(stream: Session, target: Destination, key: Key) -> Self {
        Self {
            io: PacketIo::new(stream, Some(key)),
            target,
        }
    }

    pub(crate) fn target(&self) -> &Destination {
        &self.target
    }

    pub async fn send(&self, data: &[u8]) -> io::Result<()> {
        self.send_to(&self.target, data).await
    }

    pub async fn recv(&self, data: &mut [u8]) -> io::Result<usize> {
        loop {
            let (source, payload) = self.recv_from().await?;
            if udp::matches_source(&self.target, &source) {
                let length = payload.len();
                data.get_mut(..length)
                    .ok_or_else(|| invalid("Trojan UDP receive buffer too small"))?
                    .copy_from_slice(&payload);
                return Ok(length);
            }
        }
    }

    pub(crate) async fn send_to(&self, target: &Destination, data: &[u8]) -> io::Result<()> {
        self.io.send(target, data).await
    }

    pub(crate) async fn recv_from(&self) -> io::Result<(Destination, Bytes)> {
        self.io.recv().await
    }
}

pub(super) struct Association {
    io: PacketIo,
    peer: SocketAddr,
    user: Option<String>,
}

impl Association {
    pub fn new(stream: Session, peer: SocketAddr, user: Option<String>) -> Self {
        Self {
            io: PacketIo::new(stream, None),
            peer,
            user,
        }
    }
}

impl DatagramSession for Association {
    fn auth_user(&self) -> Option<&str> {
        self.user.as_deref()
    }

    async fn recv(&self) -> io::Result<Datagram> {
        let (destination, payload) = self.io.recv().await?;
        Ok(Datagram {
            source: self.peer,
            destination,
            payload: payload.to_vec(),
        })
    }

    async fn send(&self, _client: SocketAddr, source: &Destination, data: &[u8]) -> io::Result<()> {
        self.io.send(source, data).await
    }
}

struct PacketIo {
    reader: Mutex<Reader<ReadHalf<Session>>>,
    writer: Mutex<Writer>,
}

impl PacketIo {
    fn new(stream: Session, initial_key: Option<Key>) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            reader: Mutex::new(Reader {
                buffer: BytesMut::new(),
                stream: reader,
            }),
            writer: Mutex::new(Writer {
                stream: writer,
                pending: Bytes::new(),
                initial_key,
            }),
        }
    }

    async fn recv(&self) -> io::Result<(Destination, Bytes)> {
        self.reader.lock().await.next().await
    }

    async fn send(&self, destination: &Destination, data: &[u8]) -> io::Result<()> {
        self.writer.lock().await.send(destination, data).await
    }
}

struct Reader<S> {
    stream: S,
    buffer: BytesMut,
}

impl<S: AsyncRead + Unpin> Reader<S> {
    async fn next(&mut self) -> io::Result<(Destination, Bytes)> {
        loop {
            if let Some((address_end, end)) = frame(&self.buffer)? {
                let packet = self.buffer.split_to(end).freeze();
                let mut address = &packet[1..address_end];
                let destination = read_address(&mut address, packet[0]).await?;
                return Ok((destination, packet.slice(address_end + 4..)));
            }
            // Retain partial data when an inbound datagram wins the relay's select.
            if self.stream.read_buf(&mut self.buffer).await? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Trojan UDP stream closed",
                ));
            }
        }
    }
}

fn frame(buf: &[u8]) -> io::Result<Option<(usize, usize)>> {
    let address_end = match buf {
        [] | [3] => return Ok(None),
        [1, ..] => 7,
        [4, ..] => 19,
        [3, len, ..] => usize::from(*len) + 4,
        _ => return Err(invalid("invalid Trojan UDP address type")),
    };
    let Some(header) = buf.get(address_end..address_end + 4) else {
        return Ok(None);
    };
    if header[2..] != CRLF {
        return Err(invalid("invalid Trojan UDP delimiter"));
    }
    let amount = usize::from(u16::from_be_bytes([header[0], header[1]]));
    let end = address_end + 4 + amount;
    Ok((buf.len() >= end).then_some((address_end, end)))
}

struct Writer {
    stream: WriteHalf<Session>,
    pending: Bytes,
    initial_key: Option<Key>,
}

impl Writer {
    async fn send(&mut self, destination: &Destination, data: &[u8]) -> io::Result<()> {
        let length = u16::try_from(data.len())
            .map_err(|_| invalid("Trojan UDP payload exceeds 65535 bytes"))?;
        let mut frame = Vec::with_capacity(data.len() + 80);
        if let Some(key) = &self.initial_key {
            frame.extend_from_slice(&request(key, UDP_ASSOCIATE, destination)?);
        }
        encode_address(&mut frame, destination)?;
        frame.extend_from_slice(&length.to_be_bytes());
        frame.extend_from_slice(&CRLF);
        frame.extend_from_slice(data);
        if !self.pending.is_empty() {
            self.drain().await?;
        }
        self.initial_key = None;
        self.pending = frame.into();
        self.drain().await
    }

    async fn drain(&mut self) -> io::Result<()> {
        // A canceled send can leave a partial frame on the stream. Finish that
        // frame before assigning the pending buffer to another datagram.
        self.stream.write_all_buf(&mut self.pending).await?;
        self.stream.flush().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{future::Future, task::Poll};

    #[tokio::test]
    async fn canceled_receive_keeps_the_length_and_partial_payload() {
        let (mut sender, stream) = tokio::io::duplex(128);
        let mut reader = Reader {
            stream,
            buffer: BytesMut::new(),
        };
        let target = Destination::Domain("dns.test".into(), 53);
        let mut frame = Vec::new();
        encode_address(&mut frame, &target).unwrap();
        frame.extend_from_slice(b"\0\x03\r\na");
        sender.write_all(&frame).await.unwrap();
        let mut pending = Box::pin(reader.next());
        assert!(
            std::future::poll_fn(|cx| Poll::Ready(pending.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        drop(pending);
        sender.write_all(b"bc").await.unwrap();
        let (source, data) = reader.next().await.unwrap();
        assert_eq!(source, target);
        assert_eq!(data.as_ref(), b"abc");
    }
}
