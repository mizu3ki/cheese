use std::{
    future::Future,
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
};

use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use tokio::{sync::mpsc, task::JoinHandle};

use crate::{
    tcp::Destination,
    udp::{Association, matches_source},
};

type Packet = (SocketAddr, bytes::Bytes);
const QUEUE: usize = 128;

pub(crate) fn socket<A: Association + ?Sized>(
    session: Box<A>,
    target: Destination,
    hopping: bool,
) -> (Arc<dyn AsyncUdpSocket>, SocketAddr) {
    let remote = match &target {
        Destination::Ip(address) => *address,
        Destination::Domain(_, port) => ([127, 0, 0, 1], *port).into(),
    };
    let local = if remote.is_ipv4() {
        ([0; 4], 0).into()
    } else {
        ([0; 8], 0).into()
    };
    let (tx, outgoing) = mpsc::channel(QUEUE);
    let (incoming, rx) = mpsc::channel(QUEUE);
    let worker = tokio::spawn(transfer(
        session, outgoing, incoming, target, remote, hopping,
    ));
    (
        Arc::new(Socket {
            tx,
            rx: Mutex::new(rx),
            local,
            worker,
        }),
        remote,
    )
}

fn target_at(target: &Destination, port: u16) -> Destination {
    match target {
        Destination::Ip(ip) => Destination::Ip(SocketAddr::new(ip.ip(), port)),
        Destination::Domain(host, _) => Destination::Domain(host.clone(), port),
    }
}

async fn transfer<A: Association + ?Sized>(
    session: Box<A>,
    mut outgoing: mpsc::Receiver<Packet>,
    incoming: mpsc::Sender<Packet>,
    target: Destination,
    remote: SocketAddr,
    hopping: bool,
) {
    let send = async {
        while let Some((address, data)) = outgoing.recv().await {
            if address == remote || (hopping && address.ip() == remote.ip()) {
                let destination = target_at(&target, address.port());
                session.send_to(&destination, &data).await?;
            }
        }
        Ok::<(), io::Error>(())
    };
    let receive = async {
        loop {
            let (source, data) = session.recv_packet().await?;
            let port = if hopping {
                match &source {
                    Destination::Ip(address) => address.port(),
                    Destination::Domain(_, port) => *port,
                }
            } else {
                remote.port()
            };
            if matches_source(&target_at(&target, port), &source) {
                let peer = SocketAddr::new(remote.ip(), port);
                let _ = incoming.try_send((peer, data));
            }
        }
    };
    let result = tokio::select! { result = send => result, result = receive => result };
    if let Err(error) = result {
        tracing::debug!(%error, "QUIC datagram tunnel ended");
    }
}

#[derive(Debug)]
struct Socket {
    tx: mpsc::Sender<Packet>,
    rx: Mutex<mpsc::Receiver<Packet>>,
    local: SocketAddr,
    worker: JoinHandle<()>,
}

impl Drop for Socket {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        queue_poller(self.tx.clone())
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        match self.tx.try_send((
            transmit.destination,
            bytes::Bytes::copy_from_slice(transmit.contents),
        )) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => Err(io::ErrorKind::WouldBlock.into()),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(closed()),
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let (Some(buf), Some(meta)) = (bufs.first_mut(), meta.first_mut()) else {
            return Poll::Ready(Ok(0));
        };
        let mut receiver = self.rx.lock().unwrap();
        loop {
            let (addr, bytes) = ready!(receiver.poll_recv(cx)).ok_or_else(closed)?;
            if let Some(dest) = buf.get_mut(..bytes.len()) {
                dest.copy_from_slice(&bytes);
                *meta = RecvMeta {
                    addr,
                    len: bytes.len(),
                    stride: bytes.len(),
                    ecn: None,
                    dst_ip: None,
                };
                return Poll::Ready(Ok(1));
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }
}

type Wait = Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>;

pub(crate) fn queue_poller<T: Send + 'static>(sender: mpsc::Sender<T>) -> Pin<Box<dyn UdpPoller>> {
    Box::pin(Writable {
        sender,
        waiting: None,
    })
}
struct Writable<T> {
    sender: mpsc::Sender<T>,
    waiting: Option<Wait>,
}

impl<T> std::fmt::Debug for Writable<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Writable").finish_non_exhaustive()
    }
}

impl<T: Send + 'static> UdpPoller for Writable<T> {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let sender = self.sender.clone();
        let future = self.waiting.get_or_insert_with(|| {
            Box::pin(async move { sender.reserve_owned().await.map(drop).map_err(|_| closed()) })
        });
        let result = ready!(future.as_mut().poll(cx));
        self.waiting = None;
        Poll::Ready(result)
    }
}

fn closed() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "QUIC datagram tunnel closed",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::Open;
    use std::{future::poll_fn, time::Duration};
    use tokio::sync::Notify;

    #[derive(Default)]
    struct Gates {
        send: Notify,
        close: Notify,
    }
    struct Relay(Arc<Gates>);
    impl Association for Relay {
        fn send_to<'a>(&'a self, _: &'a Destination, _: &'a [u8]) -> Open<'a, ()> {
            Box::pin(async move {
                self.0.send.notified().await;
                Ok(())
            })
        }
        fn recv_packet(&self) -> Open<'_, (Destination, bytes::Bytes)> {
            Box::pin(async move {
                self.0.close.notified().await;
                Err(closed())
            })
        }
    }
    #[tokio::test]
    async fn queued_socket_wakes_writers_on_capacity_and_close() {
        let gates = Arc::new(Gates::default());
        let remote = SocketAddr::from(([127, 0, 0, 1], 443));
        let (socket, _) = Box::new(Relay(gates.clone()))
            .quic_socket(Destination::Ip(remote), false)
            .unwrap();
        let packet = Transmit {
            destination: remote,
            contents: b"packet",
            ecn: None,
            segment_size: None,
            src_ip: None,
        };
        for _ in 0..QUEUE {
            socket.try_send(&packet).unwrap();
        }
        assert_eq!(
            socket.try_send(&packet).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let poller = socket.clone().create_io_poller();
        let writable = |mut poller: Pin<Box<dyn UdpPoller>>| async move {
            let result = tokio::time::timeout(
                Duration::from_secs(2),
                poll_fn(|cx| poller.as_mut().poll_writable(cx)),
            )
            .await
            .unwrap();
            (poller, result)
        };
        let (poller, result) = writable(poller).await;
        result.unwrap();
        socket.try_send(&packet).unwrap();
        gates.send.notify_one();
        let (poller, result) = writable(poller).await;
        result.unwrap();
        socket.try_send(&packet).unwrap();
        gates.close.notify_one();
        let (_, result) = writable(poller).await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
    }
}
