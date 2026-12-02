use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::super::stream::PendingWrite;
use crate::tcp::Session;

const CHUNK: usize = 16 * 1024;

pub(super) enum Decoded {
    Data(Bytes),
    NeedInput,
    Eof,
}

pub(super) trait Framing: Send + Unpin + 'static {
    fn encode(&mut self, data: &[u8], wire: &mut Vec<u8>) -> io::Result<()>;
    fn decode(&mut self, wire: &mut BytesMut) -> io::Result<Decoded>;
}

pub(super) fn wrap(socket: Session, framing: impl Framing) -> Session {
    let bound = socket.bound_addr();
    let control = socket.tcp_control.clone();
    let mut session = Session::from_stream(
        Framed {
            socket,
            framing,
            wire: BytesMut::new(),
            plaintext: Bytes::new(),
            pending: PendingWrite::default(),
            ended: false,
        },
        bound,
    );
    session.tcp_control = control;
    session
}

struct Framed<F> {
    socket: Session,
    framing: F,
    wire: BytesMut,
    plaintext: Bytes,
    pending: PendingWrite,
    ended: bool,
}

impl<F: Framing> AsyncRead for Framed<F> {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if output.remaining() == 0 || this.ended {
            return Poll::Ready(Ok(()));
        }
        this.pending.drain_from_reader(context, &mut this.socket)?;
        loop {
            if !this.plaintext.is_empty() {
                let count = output.remaining().min(this.plaintext.len());
                output.put_slice(&this.plaintext.split_to(count));
                return Poll::Ready(Ok(()));
            }
            match this.framing.decode(&mut this.wire)? {
                Decoded::Data(data) => this.plaintext = data,
                Decoded::Eof => {
                    this.ended = true;
                    return Poll::Ready(Ok(()));
                }
                Decoded::NeedInput => {
                    let mut chunk = [0; 8192];
                    let mut read = ReadBuf::new(&mut chunk);
                    ready!(Pin::new(&mut this.socket).poll_read(context, &mut read))?;
                    if read.filled().is_empty() {
                        this.ended = true;
                        return Poll::Ready(if this.wire.is_empty() {
                            Ok(())
                        } else {
                            Err(io::ErrorKind::UnexpectedEof.into())
                        });
                    }
                    this.wire.extend_from_slice(read.filled());
                }
            }
        }
    }
}

impl<F: Framing> AsyncWrite for Framed<F> {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.pending.drain_from_writer(context, &mut this.socket))?;
        let count = data.len().min(CHUNK);
        if count == 0 {
            return Poll::Ready(Ok(0));
        }
        this.framing
            .encode(&data[..count], &mut this.pending.wire)?;
        if let Poll::Ready(result) = this.pending.drain(context, &mut this.socket) {
            result?;
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.pending.drain_from_writer(context, &mut this.socket))?;
        Pin::new(&mut this.socket).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.pending.drain_from_writer(context, &mut this.socket))?;
        Pin::new(&mut this.socket).poll_shutdown(context)
    }
}

pub(super) fn frame_payload(input: &mut BytesMut, offset: usize, length: usize) -> Decoded {
    if input.len() < offset + length {
        return Decoded::NeedInput;
    }
    input.advance(offset);
    Decoded::Data(input.split_to(length).freeze())
}
