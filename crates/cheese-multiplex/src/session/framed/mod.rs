mod flow;
#[cfg(test)]
mod tests;

use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::atomic::{AtomicBool, Ordering},
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

use bytes::{Bytes, BytesMut};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, split},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
    task::AbortHandle,
};
use tokio_util::sync::CancellationToken;

use crate::{
    Protocol, StreamIo,
    frame::{ACK, Frame, Kind, RST, SYN},
    invalid,
};

use self::flow::{Flow, Logical};

pub(super) const MAX_STREAMS: usize = 256;
const INITIAL_WINDOW: u32 = 256 * 1024;
const MAX_QUEUED_BYTES: usize = 4 * 1024 * 1024;
const WRITE_SLOTS: usize = 128;
const CONTROL_SLOTS: usize = 4 * MAX_STREAMS;
const SMUX_NOOP_INTERVAL: Duration = Duration::from_secs(10);

pub(crate) struct Connection {
    shared: Arc<Shared>,
    driver: Arc<Driver>,
}

impl Connection {
    pub(super) fn start(
        stream: StreamIo,
        protocol: Protocol,
        inbound: Option<mpsc::Sender<StreamIo>>,
    ) -> Self {
        let (send, recv) = mpsc::unbounded_channel();
        let shared = Arc::new(Shared {
            bound: stream.bound_addr(),
            protocol,
            streams: Mutex::default(),
            slots: Arc::new(Semaphore::new(WRITE_SLOTS)),
            controls: Arc::new(Semaphore::new(CONTROL_SLOTS)),
            read_budget: Arc::new(Semaphore::new(MAX_QUEUED_BYTES)),
            send,
            closed: CancellationToken::new(),
            retiring: AtomicBool::new(false),
        });
        let driver = Arc::new(Driver {
            shared: shared.clone(),
            task: Mutex::new(None),
        });
        let handle = tokio::spawn(run(
            stream,
            recv,
            Arc::downgrade(&driver),
            shared.clone(),
            inbound,
        ));
        *driver.task.lock().unwrap() = Some(handle.abort_handle());
        Self { shared, driver }
    }

    pub(super) fn open(&self) -> io::Result<StreamIo> {
        if self.is_closed() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let mut streams = self.shared.streams.lock().unwrap();
        if streams.entries.len() >= MAX_STREAMS {
            return Err(io::Error::other("multiplex stream limit reached"));
        }
        // Opens and stream ID allocation use the same lock to preserve wire order.
        let id = streams.next_local.checked_add(2).ok_or_else(|| {
            self.shared.retiring.store(true, Ordering::Relaxed);
            io::Error::other("multiplex stream IDs exhausted")
        })?;
        streams.next_local = id;
        self.shared.control(Frame::control(id, SYN, 0))?;
        let flow = Arc::new(Flow::new());
        streams.entries.insert(id, flow.clone());
        Ok(self.shared.stream(id, flow, self.driver.clone()))
    }

    pub(super) fn active(&self) -> usize {
        self.shared.streams.lock().unwrap().entries.len()
    }

    pub(super) fn is_closed(&self) -> bool {
        self.shared.closed.is_cancelled() || self.shared.retiring.load(Ordering::Relaxed)
    }

    pub(super) async fn closed(&self) {
        self.shared.closed.cancelled().await;
    }
}

struct Driver {
    shared: Arc<Shared>,
    task: Mutex<Option<AbortHandle>>,
}

impl Drop for Driver {
    fn drop(&mut self) {
        if let Some(task) = self.task.get_mut().unwrap().take() {
            task.abort();
        }
        self.shared.close();
    }
}

struct Shared {
    bound: SocketAddr,
    protocol: Protocol,
    streams: Mutex<Streams>,
    slots: Arc<Semaphore>,
    controls: Arc<Semaphore>,
    read_budget: Arc<Semaphore>,
    send: mpsc::UnboundedSender<Command>,
    closed: CancellationToken,
    retiring: AtomicBool,
}

struct Streams {
    entries: HashMap<u32, Arc<Flow>>,
    next_local: u32,
}

impl Default for Streams {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            next_local: 1,
        }
    }
}

impl Shared {
    fn control(&self, frame: Frame) -> io::Result<()> {
        let permit = self.control_permit()?;
        self.send(Command::Write(frame, Bytes::new(), permit))
    }

    fn flush(&self, done: oneshot::Sender<()>) -> io::Result<()> {
        let permit = self.control_permit()?;
        self.send(Command::Flush(done, permit))
    }

    fn control_permit(&self) -> io::Result<OwnedSemaphorePermit> {
        self.controls.clone().try_acquire_owned().map_err(|error| {
            self.closed.cancel();
            io::Error::other(error)
        })
    }

    fn stream(self: &Arc<Self>, id: u32, flow: Arc<Flow>, driver: Arc<Driver>) -> StreamIo {
        StreamIo::new(Logical::new(id, flow, self.clone(), driver), self.bound)
    }

    fn close(&self) {
        self.closed.cancel();
        self.slots.close();
        self.controls.close();
        self.read_budget.close();
        for flow in self.streams.lock().unwrap().entries.values() {
            flow.disconnect();
        }
    }

    fn send(&self, value: Command) -> io::Result<()> {
        self.send
            .send(value)
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }
}

enum Command {
    Write(Frame, Bytes, OwnedSemaphorePermit),
    Flush(oneshot::Sender<()>, OwnedSemaphorePermit),
}

async fn run(
    stream: StreamIo,
    outgoing: mpsc::UnboundedReceiver<Command>,
    driver: Weak<Driver>,
    shared: Arc<Shared>,
    incoming: Option<mpsc::Sender<StreamIo>>,
) {
    let (read, write) = split(stream);
    let result = tokio::select! {
        () = shared.closed.cancelled() => Ok(()),
        result = receive(read, &driver, &shared, incoming.as_ref()) => result,
        result = transmit(write, outgoing, shared.protocol) => result,
    };
    if let Err(error) = result
        && error.kind() != io::ErrorKind::UnexpectedEof
    {
        tracing::debug!(%error, "multiplex carrier ended");
    }
    shared.close();
}

async fn transmit(
    mut wire: impl AsyncWrite + Unpin,
    mut outgoing: mpsc::UnboundedReceiver<Command>,
    protocol: Protocol,
) -> io::Result<()> {
    loop {
        tokio::select! {
            next = outgoing.recv() => match next {
                Some(Command::Write(frame, bytes, _permit)) => frame.write(protocol, bytes, &mut wire).await?,
                Some(Command::Flush(done, _permit)) => { let _ = done.send(()); }
                None => return Ok(()),
            },
            () = tokio::time::sleep(SMUX_NOOP_INTERVAL), if matches!(protocol, Protocol::Smux) => {
                Frame { id: 0, kind: Kind::Nop, flags: 0, value: 0 }.write(protocol, Bytes::new(), &mut wire).await?;
            }
        }
    }
}

async fn receive(
    mut wire: impl AsyncRead + Unpin,
    driver: &Weak<Driver>,
    shared: &Arc<Shared>,
    incoming: Option<&mpsc::Sender<StreamIo>>,
) -> io::Result<()> {
    loop {
        let frame = Frame::read(shared.protocol, &mut wire).await?;
        match frame.kind {
            Kind::GoAway => {
                shared.retiring.store(true, Ordering::Relaxed);
                if frame.value != 0 {
                    return Err(invalid("Yamux peer terminated the session"));
                }
            }
            Kind::Ping if frame.flags == SYN => {
                let permit = shared
                    .controls
                    .clone()
                    .acquire_owned()
                    .await
                    .map_err(io::Error::other)?;
                let ack = Frame {
                    flags: ACK,
                    ..frame
                };
                shared.send(Command::Write(ack, Bytes::new(), permit))?;
            }
            Kind::Ping | Kind::Nop => (),
            Kind::Data | Kind::Window => {
                receive_stream_frame(&mut wire, driver, shared, incoming, frame).await?
            }
        }
    }
}

async fn receive_stream_frame(
    wire: &mut (impl AsyncRead + Unpin),
    driver: &Weak<Driver>,
    shared: &Arc<Shared>,
    incoming: Option<&mpsc::Sender<StreamIo>>,
    frame: Frame,
) -> io::Result<()> {
    let yamux = matches!(shared.protocol, Protocol::Yamux);
    let size = frame.payload();
    if yamux && size > INITIAL_WINDOW as usize {
        return Err(invalid("Yamux data exceeds the receive window"));
    }
    let mut accept = None;
    let flow = if frame.flags & SYN != 0 {
        let id = frame.id;
        if (id & 1 == 1) != incoming.is_some() {
            return Err(invalid("invalid remote multiplex stream ID parity"));
        }
        let reserved = incoming.and_then(|queue| queue.try_reserve().ok());
        match (
            reserved,
            driver.upgrade(),
            open_remote(shared, id, incoming.is_some())?,
        ) {
            (Some(reserved), Some(driver), Some(flow)) => {
                if yamux {
                    shared.control(Frame::control(id, ACK, 0))?;
                }
                accept = Some((reserved, shared.stream(id, flow.clone(), driver)));
                Some(flow)
            }
            (_, _, flow) => {
                if flow.is_some() {
                    shared.streams.lock().unwrap().entries.remove(&id);
                }
                shared.control(Frame::control(id, RST, 0))?;
                None
            }
        }
    } else {
        shared
            .streams
            .lock()
            .unwrap()
            .entries
            .get(&frame.id)
            .cloned()
    };
    let permit = if size > 0 && !yamux && flow.is_some() {
        Some(
            shared
                .read_budget
                .clone()
                .acquire_many_owned(size.max(128) as u32)
                .await
                .map_err(io::Error::other)?,
        )
    } else {
        None
    };
    let mut payload = BytesMut::zeroed(size);
    wire.read_exact(&mut payload).await?;
    if let Some(flow) = flow {
        flow.receive(&frame, payload, permit, yamux)?;
    }
    if let Some((reserved, stream)) = accept {
        reserved.send(stream);
    }
    Ok(())
}

fn open_remote(shared: &Shared, id: u32, accepting: bool) -> io::Result<Option<Arc<Flow>>> {
    let mut streams = shared.streams.lock().unwrap();
    if streams.entries.contains_key(&id) {
        return Err(invalid("duplicate remote multiplex stream ID"));
    }
    if !accepting || streams.entries.len() >= MAX_STREAMS {
        return Ok(None);
    }
    let flow = Arc::new(Flow::new());
    streams.entries.insert(id, flow.clone());
    Ok(Some(flow))
}
