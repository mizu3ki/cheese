use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{Arc, Mutex as Activity, atomic::AtomicU16},
    time::Duration,
};

use quinn::Connection;
use tokio::{
    sync::{Mutex, mpsc, watch},
    task::JoinSet,
    time::{Instant, timeout_at},
};

use crate::{
    inbound::{Datagram, DatagramSession, Handler},
    tcp::Destination,
};

use super::{super::packet, Identity};

const MAX_SESSIONS: usize = 1024;

pub(super) async fn serve(
    conn: &Connection,
    auth: watch::Receiver<Option<Identity>>,
    handler: Arc<impl Handler + 'static>,
    idle: Duration,
) -> io::Result<()> {
    let mut sessions = HashMap::<u32, mpsc::Sender<packet::Packet>>::new();
    let mut tasks = JoinSet::new();
    let mut reassembly = packet::Reassembly::default();
    loop {
        tokio::select! {
            result = conn.read_datagram() => {
                let bytes = result.map_err(io::Error::other)?;
                if auth.borrow().is_none() {
                    continue;
                }
                let Some((id, packet)) = reassembly.accept(bytes) else { continue };
                if let Some(sender) = sessions.get(&id) {
                    let _ = sender.try_send(packet);
                    continue;
                }
                if sessions.len() >= MAX_SESSIONS {
                    continue;
                }
                let (sender, receiver) = mpsc::channel(64);
                let _ = sender.try_send(packet);
                sessions.insert(id, sender);
                let user = auth.borrow().as_ref().unwrap().name.clone();
                let association = Association {
                    conn: conn.clone(), id, user, idle,
                    receiver: Mutex::new(receiver), sequence: AtomicU16::new(1),
                    activity: Activity::new(Instant::now()),
                };
                let handler = handler.clone();
                tasks.spawn(async move {
                    if let Err(error) = handler.relay_udp(association).await
                        && error.kind() != io::ErrorKind::TimedOut
                    {
                        tracing::debug!(session = id, %error, "Hysteria 2 UDP session failed");
                    }
                    id
                });
            }
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                match result {
                    Ok(id) => { sessions.remove(&id); }
                    Err(error) => {
                        sessions.retain(|_, sender| !sender.is_closed());
                        tracing::warn!(%error, "Hysteria 2 UDP task failed");
                    }
                }
            }
        }
    }
}

struct Association {
    conn: Connection,
    id: u32,
    user: String,
    receiver: Mutex<mpsc::Receiver<packet::Packet>>,
    sequence: AtomicU16,
    idle: Duration,
    activity: Activity<Instant>,
}

impl Association {
    fn expiry(&self) -> Instant {
        *self.activity.lock().unwrap() + self.idle
    }

    fn touch(&self) {
        *self.activity.lock().unwrap() = Instant::now();
    }
}

impl DatagramSession for Association {
    fn auth_user(&self) -> Option<&str> {
        Some(self.user.as_str()).filter(|user| !user.is_empty())
    }

    async fn recv(&self) -> io::Result<Datagram> {
        let mut receiver = self.receiver.lock().await;
        let packet = loop {
            let expiry = self.expiry();
            match timeout_at(expiry, receiver.recv()).await {
                Ok(Some(packet)) => break packet,
                Ok(None) => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "Hysteria 2 UDP session closed",
                    ));
                }
                Err(error) if self.expiry() <= expiry => return Err(error.into()),
                Err(_) => {}
            }
        };
        self.touch();
        Ok(Datagram {
            source: self.conn.remote_address(),
            destination: packet.destination,
            payload: packet.payload.to_vec(),
        })
    }

    async fn send(
        &self,
        _client: SocketAddr,
        source: &Destination,
        payload: &[u8],
    ) -> io::Result<()> {
        packet::send(&self.conn, self.id, &self.sequence, source, payload).await?;
        self.touch();
        Ok(())
    }
}
