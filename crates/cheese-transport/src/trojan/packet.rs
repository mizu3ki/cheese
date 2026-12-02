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

use super::{CRLF, invalid};

pub(super) fn outbound(stream: Session, target: Destination, header: Bytes) -> udp::DatagramPath {
    udp::DatagramPath::Proxy(Box::new(PacketIo::new(stream, header)), target)
}

impl udp::Association for PacketIo {
    fn supports_multiple_targets(&self) -> bool {
        true
    }
    fn send_to<'a>(
        &'a self,
        target: &'a Destination,
        data: &'a [u8],
    ) -> crate::stream::Open<'a, ()> {
        Box::pin(self.send(target, data))
    }
    fn recv_packet(&self) -> crate::stream::Open<'_, (Destination, Bytes)> {
        Box::pin(self.recv())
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
            io: PacketIo::new(stream, Bytes::new()),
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
    fn new(stream: Session, header: Bytes) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            reader: Mutex::new(Reader {
                buffer: BytesMut::new(),
                stream: reader,
            }),
            writer: Mutex::new(Writer {
                stream: writer,
                pending: header,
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
}

impl Writer {
    async fn send(&mut self, destination: &Destination, data: &[u8]) -> io::Result<()> {
        let length = u16::try_from(data.len())
            .map_err(|_| invalid("Trojan UDP payload exceeds 65535 bytes"))?;
        let mut frame = Vec::with_capacity(data.len() + 80);
        encode_address(&mut frame, destination)?;
        frame.extend_from_slice(&length.to_be_bytes());
        frame.extend_from_slice(&CRLF);
        frame.extend_from_slice(data);
        if !self.pending.is_empty() {
            self.drain().await?;
        }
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
