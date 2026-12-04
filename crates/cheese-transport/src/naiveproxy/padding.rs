use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const FRAMES: u8 = 8;
const SYMBOLS: &[u8; 16] = b"!#$()+<>?@[]^`{}";

pub(super) fn header(min: usize, max: usize) -> String {
    let length = fastrand::usize(min..=max);
    let mut value = String::with_capacity(length);
    for _ in 0..16 {
        value.push(char::from(SYMBOLS[fastrand::usize(..16)]));
    }
    for _ in 16..length {
        value.push('~');
    }
    value
}

pub(super) struct Padded<T> {
    lower: T,
    read_frames: u8,
    header: [u8; 3],
    header_len: usize,
    payload_left: usize,
    padding_left: usize,
    write_frames: u8,
    pending: Vec<u8>,
    written: usize,
}

impl<T> Padded<T> {
    pub(super) fn new(lower: T, enabled: bool) -> Self {
        let frames = if enabled { 0 } else { FRAMES };
        Self {
            lower,
            read_frames: frames,
            header: [0; 3],
            header_len: 0,
            payload_left: 0,
            padding_left: 0,
            write_frames: frames,
            pending: Vec::new(),
            written: 0,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Padded<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        let mut scratch = [0; 4096];
        while this.read_frames < FRAMES {
            if this.header_len < this.header.len() {
                let header = &mut this.header[this.header_len..];
                let mut buf = ReadBuf::new(header);
                ready!(Pin::new(&mut this.lower).poll_read(cx, &mut buf))?;
                if buf.filled().is_empty() {
                    return Poll::Ready(if this.header_len == 0 {
                        Ok(())
                    } else {
                        Err(truncated())
                    });
                }
                this.header_len += buf.filled().len();
                if this.header_len == this.header.len() {
                    this.payload_left =
                        usize::from(u16::from_be_bytes([this.header[0], this.header[1]]));
                    this.padding_left = usize::from(this.header[2]);
                }
                continue;
            }
            if this.payload_left != 0 {
                let limit = output.remaining().min(this.payload_left).min(scratch.len());
                let mut buf = ReadBuf::new(&mut scratch[..limit]);
                ready!(Pin::new(&mut this.lower).poll_read(cx, &mut buf))?;
                if buf.filled().is_empty() {
                    return Poll::Ready(Err(truncated()));
                }
                this.payload_left -= buf.filled().len();
                output.put_slice(buf.filled());
                return Poll::Ready(Ok(()));
            }
            if this.padding_left != 0 {
                let mut buf = ReadBuf::new(&mut scratch[..this.padding_left]);
                ready!(Pin::new(&mut this.lower).poll_read(cx, &mut buf))?;
                if buf.filled().is_empty() {
                    return Poll::Ready(Err(truncated()));
                }
                this.padding_left -= buf.filled().len();
                continue;
            }
            this.header_len = 0;
            this.read_frames += 1;
        }
        Pin::new(&mut this.lower).poll_read(cx, output)
    }
}

impl<T: AsyncWrite + Unpin> Padded<T> {
    fn send_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.written < self.pending.len() {
            let size =
                ready!(Pin::new(&mut self.lower).poll_write(cx, &self.pending[self.written..]))?;
            if size == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.written += size;
        }
        self.pending.clear();
        self.written = 0;
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Padded<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.send_pending(cx))?;
        if this.write_frames == FRAMES || bytes.is_empty() {
            return Pin::new(&mut this.lower).poll_write(cx, bytes);
        }
        let count = bytes.len().min(usize::from(u16::MAX));
        let padding = fastrand::u8(..);
        this.pending
            .extend_from_slice(&(count as u16).to_be_bytes());
        this.pending.push(padding);
        this.pending.extend_from_slice(&bytes[..count]);
        this.pending.resize(3 + count + usize::from(padding), 0);
        this.write_frames += 1;
        if let Poll::Ready(result) = this.send_pending(cx) {
            result?;
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.send_pending(cx))?;
        Pin::new(&mut this.lower).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.send_pending(cx))?;
        Pin::new(&mut this.lower).poll_shutdown(cx)
    }
}

fn truncated() -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "truncated Naive padding frame",
    )
}
