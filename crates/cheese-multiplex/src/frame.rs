use std::io;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{Protocol, invalid};

pub(super) const SYN: u16 = 1;
pub(super) const ACK: u16 = 2;
pub(super) const FIN: u16 = 4;
pub(super) const RST: u16 = 8;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Kind {
    Data,
    Window,
    Ping,
    GoAway,
    Nop,
}

pub(super) struct Frame {
    pub(super) id: u32,
    pub(super) kind: Kind,
    pub(super) flags: u16,
    pub(super) value: u32,
}

impl Frame {
    pub(super) fn control(id: u32, flags: u16, value: u32) -> Self {
        Self {
            id,
            kind: Kind::Window,
            flags,
            value,
        }
    }

    pub(super) fn data(id: u32, size: usize) -> Self {
        Self {
            id,
            kind: Kind::Data,
            flags: 0,
            value: size as u32,
        }
    }

    pub(super) fn payload(&self) -> usize {
        if self.kind == Kind::Data {
            self.value as usize
        } else {
            0
        }
    }

    pub(super) async fn read(
        protocol: Protocol,
        io: &mut (impl AsyncRead + Unpin),
    ) -> io::Result<Self> {
        match protocol {
            Protocol::Smux => Self::read_smux(io).await,
            Protocol::Yamux => Self::read_yamux(io).await,
            Protocol::H2mux => unreachable!(),
        }
    }

    async fn read_smux(io: &mut (impl AsyncRead + Unpin)) -> io::Result<Self> {
        let mut header = [0; 8];
        io.read_exact(&mut header).await?;
        let length = u16::from_le_bytes([header[2], header[3]]);
        let id = u32::from_le_bytes(header[4..].try_into().unwrap());
        if header[0] != 1 {
            return Err(invalid("unsupported SMUX version"));
        }
        match (header[1], length, id) {
            (0, 0, 1..) => Ok(Self::control(id, SYN, 0)),
            (1, 0, 1..) => Ok(Self::control(id, FIN, 0)),
            (2, size, 1..) => Ok(Self::data(id, usize::from(size))),
            (3, 0, 0) => Ok(Self {
                id,
                kind: Kind::Nop,
                flags: 0,
                value: 0,
            }),
            _ => Err(invalid("invalid SMUX frame")),
        }
    }

    async fn read_yamux(io: &mut (impl AsyncRead + Unpin)) -> io::Result<Self> {
        let mut header = [0; 12];
        io.read_exact(&mut header).await?;
        let flags = u16::from_be_bytes([header[2], header[3]]);
        let id = u32::from_be_bytes(header[4..8].try_into().unwrap());
        let value = u32::from_be_bytes(header[8..].try_into().unwrap());
        if header[0] != 0 || flags & !(SYN | ACK | FIN | RST) != 0 {
            return Err(invalid("invalid Yamux header"));
        }
        let kind = match (header[1], id, flags) {
            (0, 1.., _) => Kind::Data,
            (1, 1.., _) => Kind::Window,
            (2, 0, SYN | ACK) => Kind::Ping,
            (3, 0, 0) => Kind::GoAway,
            _ => return Err(invalid("invalid Yamux frame")),
        };
        if flags & SYN != 0 && flags & (ACK | RST) != 0 {
            return Err(invalid("invalid Yamux stream open flags"));
        }
        Ok(Self {
            id,
            kind,
            flags,
            value,
        })
    }

    pub(super) async fn write(
        &self,
        protocol: Protocol,
        bytes: Bytes,
        io: &mut (impl AsyncWrite + Unpin),
    ) -> io::Result<()> {
        match protocol {
            Protocol::Smux => {
                let mut header = [0; 8];
                header[0] = 1;
                header[1] = match (self.kind, self.flags) {
                    (Kind::Window, SYN) => 0,
                    (Kind::Window, FIN | RST) => 1,
                    (Kind::Data, 0) => 2,
                    (Kind::Nop, 0) => 3,
                    _ => unreachable!(),
                };
                header[2..4].copy_from_slice(&(bytes.len() as u16).to_le_bytes());
                header[4..].copy_from_slice(&self.id.to_le_bytes());
                io.write_all(&header).await?;
            }
            Protocol::Yamux => {
                let mut header = [0; 12];
                header[1] = match self.kind {
                    Kind::Data => 0,
                    Kind::Window => 1,
                    Kind::Ping => 2,
                    Kind::GoAway => 3,
                    Kind::Nop => unreachable!(),
                };
                header[2..4].copy_from_slice(&self.flags.to_be_bytes());
                header[4..8].copy_from_slice(&self.id.to_be_bytes());
                header[8..].copy_from_slice(&self.value.to_be_bytes());
                io.write_all(&header).await?;
            }
            Protocol::H2mux => unreachable!(),
        }
        io.write_all(&bytes).await?;
        io.flush().await
    }
}
