use std::{
    collections::VecDeque,
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker, ready},
};

use bytes::{Bytes, BytesMut};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{OwnedSemaphorePermit, oneshot},
};
use tokio_util::sync::PollSemaphore;

use crate::{
    Protocol,
    frame::{FIN, Frame, Kind, RST},
    invalid,
};

use super::{Command, Driver, INITIAL_WINDOW, Shared};

const FRAME_SIZE: usize = 16 * 1024;
const WINDOW_UPDATE_THRESHOLD: u32 = INITIAL_WINDOW / 4;

pub(super) struct Flow(Mutex<State>);

struct State {
    incoming: VecDeque<Chunk>,
    read: Option<Waker>,
    write: Option<Waker>,
    peer_fin: bool,
    abandoned: bool,
    failure: Option<io::ErrorKind>,
    send_window: u32,
    receive_window: u32,
    consumed: u32,
}

struct Chunk {
    bytes: BytesMut,
    _permit: Option<OwnedSemaphorePermit>,
}

impl Flow {
    pub(super) fn new() -> Self {
        Self(Mutex::new(State {
            incoming: VecDeque::new(),
            read: None,
            write: None,
            peer_fin: false,
            abandoned: false,
            failure: None,
            send_window: INITIAL_WINDOW,
            receive_window: INITIAL_WINDOW,
            consumed: 0,
        }))
    }

    pub(super) fn disconnect(&self) {
        let mut state = self.0.lock().unwrap();
        state.failure.get_or_insert(io::ErrorKind::UnexpectedEof);
        state.wake_read();
        state.wake_write();
    }

    pub(super) fn receive(
        &self,
        frame: &Frame,
        bytes: BytesMut,
        permit: Option<OwnedSemaphorePermit>,
        yamux: bool,
    ) -> io::Result<()> {
        let mut state = self.0.lock().unwrap();
        if state.abandoned {
            return Ok(());
        }
        if frame.flags & RST != 0 {
            state.failure = Some(io::ErrorKind::ConnectionReset);
            state.incoming.clear();
            state.wake_read();
            state.wake_write();
            return Ok(());
        }
        if !bytes.is_empty() && !state.peer_fin {
            if yamux {
                state.receive_window = state
                    .receive_window
                    .checked_sub(bytes.len() as u32)
                    .ok_or_else(|| invalid("Yamux data exceeds the receive window"))?;
            }
            if yamux
                && let Some(chunk) = state.incoming.back_mut()
                && chunk.bytes.len() + bytes.len() <= FRAME_SIZE
            {
                chunk.bytes.extend_from_slice(&bytes);
            } else {
                state.incoming.push_back(Chunk {
                    bytes,
                    _permit: permit,
                });
            }
            state.wake_read();
        }
        if yamux && frame.kind == Kind::Window && frame.value != 0 {
            state.send_window = state
                .send_window
                .checked_add(frame.value)
                .ok_or_else(|| invalid("Yamux send window overflow"))?;
            state.wake_write();
        }
        if frame.flags & FIN != 0 {
            state.peer_fin = true;
            state.wake_read();
        }
        Ok(())
    }
}

impl State {
    fn wake_read(&mut self) {
        if let Some(waker) = self.read.take() {
            waker.wake();
        }
    }

    fn wake_write(&mut self) {
        if let Some(waker) = self.write.take() {
            waker.wake();
        }
    }
}

pub(super) struct Logical {
    id: u32,
    flow: Arc<Flow>,
    shared: Arc<Shared>,
    write_slots: PollSemaphore,
    dirty: bool,
    flushing: Option<oneshot::Receiver<()>>,
    write_closed: bool,
    _driver: Arc<Driver>,
}

impl Logical {
    pub(super) fn new(id: u32, flow: Arc<Flow>, shared: Arc<Shared>, driver: Arc<Driver>) -> Self {
        Self {
            id,
            flow,
            write_slots: PollSemaphore::new(shared.slots.clone()),
            shared,
            dirty: false,
            flushing: None,
            write_closed: false,
            _driver: driver,
        }
    }

    fn yamux(&self) -> bool {
        matches!(self.shared.protocol, Protocol::Yamux)
    }
}

impl AsyncRead for Logical {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut state = self.flow.0.lock().unwrap();
        let Some(chunk) = state.incoming.front_mut() else {
            if state.peer_fin {
                return Poll::Ready(Ok(()));
            }
            if let Some(failure) = state.failure {
                return Poll::Ready(Err(failure.into()));
            }
            state.read = Some(cx.waker().clone());
            return Poll::Pending;
        };
        let count = chunk.bytes.len().min(out.remaining());
        out.put_slice(&chunk.bytes.split_to(count));
        if chunk.bytes.is_empty() {
            state.incoming.pop_front();
        }
        if self.yamux() && !state.peer_fin && state.failure.is_none() {
            state.consumed += count as u32;
            if state.consumed >= WINDOW_UPDATE_THRESHOLD {
                let credit = std::mem::take(&mut state.consumed);
                state.receive_window += credit;
                // Payload already copied into the caller's buffer remains readable on disconnect.
                let _ = self.shared.control(Frame::control(self.id, 0, credit));
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Logical {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.write_closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let count = {
            let mut state = self.flow.0.lock().unwrap();
            if let Some(failure) = state.failure {
                return Poll::Ready(Err(failure.into()));
            }
            let mut count = data.len().min(FRAME_SIZE);
            if self.yamux() {
                count = count.min(state.send_window as usize);
                if count == 0 {
                    state.write = Some(cx.waker().clone());
                    return Poll::Pending;
                }
            }
            count
        };
        let permit = ready!(self.write_slots.poll_acquire(cx))
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
        let mut state = self.flow.0.lock().unwrap();
        if let Some(failure) = state.failure {
            return Poll::Ready(Err(failure.into()));
        }
        self.shared.send(Command::Write(
            Frame::data(self.id, count),
            Bytes::copy_from_slice(&data[..count]),
            permit,
        ))?;
        if self.yamux() {
            state.send_window -= count as u32;
        }
        drop(state);
        self.dirty = true;
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if let Some(done) = &mut self.flushing {
                ready!(Pin::new(done).poll(cx)).map_err(|_| io::ErrorKind::BrokenPipe)?;
                self.flushing = None;
            }
            if !self.dirty {
                return Poll::Ready(Ok(()));
            }
            let (done, wait) = oneshot::channel();
            self.shared.flush(done)?;
            self.dirty = false;
            self.flushing = Some(wait);
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_closed {
            self.shared.control(Frame::control(self.id, FIN, 0))?;
            self.write_closed = true;
            self.dirty = true;
        }
        self.poll_flush(cx)
    }
}

impl Drop for Logical {
    fn drop(&mut self) {
        self.shared.streams.lock().unwrap().entries.remove(&self.id);
        let mut state = self.flow.0.lock().unwrap();
        state.abandoned = true;
        state.incoming.clear();
        if !self.write_closed && state.failure.is_none() {
            let flag = if self.yamux() { RST } else { FIN };
            let _ = self.shared.control(Frame::control(self.id, flag, 0));
        }
    }
}
