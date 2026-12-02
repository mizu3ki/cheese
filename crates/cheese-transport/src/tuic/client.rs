use std::{
    collections::HashMap,
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU16, Ordering},
    },
    time::Duration,
};

use bytes::BytesMut;
use quinn::{Connection, Endpoint, crypto::rustls::QuicClientConfig};
use tokio::{
    io::join,
    sync::{Mutex as AsyncMutex, mpsc},
    task::JoinHandle,
    time::timeout,
};

use crate::{
    quic,
    stream::{DialOptions, Open, StreamDialer},
    tcp::{Destination, Session},
    udp::{Association, DatagramDialer, DatagramPath},
};

use super::{
    Credential, Options, RelayMode, heartbeat, invalid,
    packet::{Packet, Reassembly, Sender},
    token,
    wire::{self, Event, Reader},
};

/// Transport and authentication settings for a TUIC outbound.
pub struct ClientOptions {
    /// QUIC TLS configuration, including trust and optional ALPN values.
    pub tls: cheese_tls::ClientConfig,
    /// TLS server identity.
    pub server_name: String,
    /// Optional deadline for the QUIC handshake.
    pub handshake_timeout: Option<Duration>,
    /// TUIC authentication credential.
    pub credential: Credential,
    /// Mode used by outgoing UDP associations.
    pub relay_mode: RelayMode,
    /// Carries UDP packets through the sing-box UDP-over-stream extension.
    pub udp_over_stream: bool,
    /// QUIC and heartbeat settings.
    pub transport: Options,
}

/// A TUIC proxy client sharing a QUIC connection across TCP and UDP requests.
pub struct Client {
    server: Destination,
    lower: Arc<dyn DatagramDialer>,
    quic: quinn::ClientConfig,
    server_name: String,
    handshake_timeout: Option<Duration>,
    credential: Credential,
    relay_mode: RelayMode,
    udp_over_stream: bool,
    zero_rtt_handshake: bool,
    heartbeat_interval: Duration,
    current: AsyncMutex<Option<Arc<Link>>>,
}

type Associations = Arc<Mutex<HashMap<u16, mpsc::Sender<Packet>>>>;

struct Link {
    revision: u64,
    endpoint: Endpoint,
    conn: Connection,
    associations: Associations,
    next_association: AtomicU16,
    dissociate: mpsc::Sender<u16>,
    driver: JoinHandle<()>,
}

impl Client {
    /// Validates the QUIC settings and creates a lazily connected client.
    pub fn new(
        server: Destination,
        lower: Arc<dyn DatagramDialer>,
        mut options: ClientOptions,
    ) -> io::Result<Self> {
        options.tls.enable_early_data = options.transport.zero_rtt_handshake;
        let crypto = QuicClientConfig::try_from(options.tls).map_err(invalid)?;
        let mut quic = quinn::ClientConfig::new(Arc::new(crypto));
        quic.transport_config(options.transport.transport()?);
        Ok(Self {
            server,
            lower,
            quic,
            server_name: options.server_name,
            handshake_timeout: options.handshake_timeout,
            credential: options.credential,
            relay_mode: options.relay_mode,
            udp_over_stream: options.udp_over_stream,
            zero_rtt_handshake: options.transport.zero_rtt_handshake,
            heartbeat_interval: options.transport.heartbeat,
            current: AsyncMutex::default(),
        })
    }

    async fn link(
        &self,
        opts: DialOptions,
        opening: Option<&[u8]>,
    ) -> io::Result<(Arc<Link>, Option<quic::EarlyStream>)> {
        let opening = opening.filter(|_| self.zero_rtt_handshake);
        let mut current = self.current.lock().await;
        if let Some(link) = current.as_ref().filter(|link| {
            link.revision == crate::stream::route_revision().unwrap_or_default()
                && link.conn.close_reason().is_none()
        }) {
            return Ok((link.clone(), None));
        }
        let candidates = timeout(opts.socket_timeout, self.lower.targets(&self.server)).await??;
        let (link, early_stream) = timeout(
            opts.handshake_timeout
                .max(self.handshake_timeout.unwrap_or_default()),
            quic::race(candidates, |server| async move {
                let path =
                    timeout(opts.socket_timeout, self.lower.open_datagram(&server, opts)).await??;
                let (endpoint, conn, early_stream) = quic::connect_with_opening(
                    path,
                    &self.quic,
                    &self.server_name,
                    opening,
                    self.handshake_timeout,
                )
                .await?;
                let mut auth = [0; 50];
                auth[..2].copy_from_slice(&[wire::VERSION, wire::AUTHENTICATE]);
                auth[2..18].copy_from_slice(&self.credential.uuid);
                auth[18..].copy_from_slice(&token(&conn, &self.credential)?);
                wire::send_uni(&conn, &auth).await?;
                Ok((
                    Link::new(endpoint, conn, self.relay_mode, self.heartbeat_interval),
                    early_stream,
                ))
            }),
        )
        .await??;
        let link = Arc::new(link);
        *current = Some(link.clone());
        Ok((link, early_stream))
    }
}

impl StreamDialer for Client {
    fn open_stream<'a>(&'a self, target: &'a Destination, opts: DialOptions) -> Open<'a> {
        Box::pin(async move {
            let mut header = BytesMut::from(&[wire::VERSION, wire::CONNECT][..]);
            wire::write_address(&mut header, target)?;
            let (link, early_stream) = self.link(opts, Some(&header)).await?;
            let (send, recv) = if let Some(stream) = early_stream {
                stream
            } else {
                let (mut send, recv) = timeout(opts.handshake_timeout, link.conn.open_bi())
                    .await?
                    .map_err(io::Error::other)?;
                timeout(opts.handshake_timeout, send.write_all(&header))
                    .await?
                    .map_err(io::Error::other)?;
                (send, recv)
            };
            Ok(Session::from_stream(join(recv, send), link.endpoint.local_addr()?).hold(link))
        })
    }
}

impl DatagramDialer for Client {
    fn open_datagram<'a>(
        &'a self,
        target: &'a Destination,
        opts: DialOptions,
    ) -> Open<'a, DatagramPath> {
        Box::pin(async move {
            if self.udp_over_stream {
                return crate::uot::open(self, target, opts, crate::uot::Version::V2).await;
            }
            wire::write_address(&mut BytesMut::new(), target)?;
            let (link, _) = self.link(opts, None).await?;
            let relay = link.associate(self.relay_mode)?;
            Ok(DatagramPath::Proxy(Box::new(relay), target.clone()))
        })
    }
}

impl Link {
    fn new(
        endpoint: Endpoint,
        conn: Connection,
        mode: RelayMode,
        heartbeat_interval: Duration,
    ) -> Self {
        let associations = Associations::default();
        let (dissociate, closed) = mpsc::channel(128);
        let driver_conn = conn.clone();
        let table = associations.clone();
        let driver = tokio::spawn(async move {
            let result = tokio::try_join!(
                receive(&driver_conn, &table, mode),
                send_dissociations(&driver_conn, closed),
                heartbeat(&driver_conn, heartbeat_interval)
            );
            if let Err(error) = result {
                tracing::debug!(%error, "TUIC client connection ended");
            }
            driver_conn.close(0u32.into(), b"");
            table.lock().unwrap().clear();
        });
        Self {
            revision: crate::stream::route_revision().unwrap_or_default(),
            endpoint,
            conn,
            associations,
            next_association: AtomicU16::new(0),
            dissociate,
            driver,
        }
    }

    fn associate(self: &Arc<Self>, mode: RelayMode) -> io::Result<Relay> {
        let mut table = self.associations.lock().unwrap();
        if let Some(error) = self.conn.close_reason() {
            return Err(io::Error::other(error));
        }
        for _ in 0..=u16::MAX {
            let id = self.next_association.fetch_add(1, Ordering::Relaxed);
            if let std::collections::hash_map::Entry::Vacant(entry) = table.entry(id) {
                let (send, receive) = mpsc::channel(64);
                entry.insert(send);
                return Ok(Relay {
                    link: self.clone(),
                    id,
                    sender: Sender::new(id, mode),
                    receive: AsyncMutex::new(receive),
                });
            }
        }
        Err(io::Error::other("TUIC association IDs exhausted"))
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.conn.close(0u32.into(), b"");
        self.driver.abort();
    }
}

async fn receive(conn: &Connection, table: &Associations, expected: RelayMode) -> io::Result<()> {
    let mut reader = Reader::default();
    let mut fragments = Reassembly::default();
    loop {
        let Event::Packet(mode, fragment) = reader.next(conn).await? else {
            return Err(invalid("unexpected TUIC server command"));
        };
        if mode != expected {
            continue;
        }
        let channel = table.lock().unwrap().get(&fragment.association).cloned();
        if let Some(channel) = channel
            && let Some(packet) = fragments.insert(fragment)
        {
            if mode == RelayMode::Quic {
                // Preserve stream-backed packets under receiver backpressure.
                let _ = channel.send(packet).await;
            } else {
                let _ = channel.try_send(packet);
            }
        }
    }
}

async fn send_dissociations(conn: &Connection, mut closed: mpsc::Receiver<u16>) -> io::Result<()> {
    while let Some(id) = closed.recv().await {
        let [high, low] = id.to_be_bytes();
        timeout(
            wire::COMMAND_TIMEOUT,
            wire::send_uni(conn, &[wire::VERSION, wire::DISSOCIATE, high, low]),
        )
        .await??;
    }
    Ok(())
}

struct Relay {
    link: Arc<Link>,
    id: u16,
    sender: Sender,
    receive: AsyncMutex<mpsc::Receiver<Packet>>,
}

impl Association for Relay {
    fn supports_multiple_targets(&self) -> bool {
        true
    }
    fn send_to<'a>(&'a self, target: &'a Destination, data: &'a [u8]) -> Open<'a, ()> {
        Box::pin(self.sender.send(&self.link.conn, target, data))
    }

    fn recv_packet(&self) -> Open<'_, Packet> {
        Box::pin(async {
            self.receive
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| io::ErrorKind::BrokenPipe.into())
        })
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        let mut table = self.link.associations.lock().unwrap();
        let _ = self.link.dissociate.try_send(self.id);
        table.remove(&self.id);
    }
}
