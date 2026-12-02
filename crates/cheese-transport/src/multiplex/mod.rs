//! Sing-mux over an authenticated proxy carrier.

use std::{io, net::SocketAddr, time::Duration};

mod brutal_socket;

use cheese_multiplex::{CARRIER_HOST, CARRIER_PORT, Carrier, Options, StreamIo, brutal};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

use crate::{
    address::{encode_address, read_address},
    inbound::Handler,
    stream::{DialOptions, Open, StreamDialer},
    tcp::{self, ConnectRequest, Destination, Session},
    udp::{DatagramDialer, DatagramPath},
    uot,
};

/// Establishes the underlying authenticated proxy stream for a multiplex connection.
pub trait Proxy: Send + Sync {
    /// Connects to the carrier target, retaining a native TCP handle if Brutal is enabled.
    fn connect_mux<'a>(
        &'a self,
        target: &'a Destination,
        options: DialOptions,
        brutal: bool,
    ) -> Open<'a>;
}

/// Outbound stream and datagram dialer backed by a pool of sing-mux connections.
pub struct Client<P> {
    proxy: P,
    pool: cheese_multiplex::Client,
}

impl<P: Proxy> Client<P> {
    /// Wraps a proxy client with a pool of multiplex connections.
    pub fn new(proxy: P, options: Options) -> Self {
        Self {
            proxy,
            pool: cheese_multiplex::Client::new(options),
        }
    }

    async fn open(
        &self,
        target: &Destination,
        flags: u16,
        opts: DialOptions,
    ) -> io::Result<Session> {
        let mut request = flags.to_be_bytes().to_vec();
        encode_address(&mut request, target)?;
        let stream = self
            .pool
            .open(
                request,
                crate::stream::route_revision().unwrap_or_default(),
                |brutal| async move {
                    let target = Destination::Domain(CARRIER_HOST.into(), CARRIER_PORT);
                    let stream = self.proxy.connect_mux(&target, opts, brutal).await?;
                    let bound = stream.bound_addr();
                    let control = stream.tcp_control.clone();
                    Ok(
                        Carrier::new(StreamIo::new(stream, bound)).with_rate_control(
                            move |limit| brutal_socket::configure(control.as_ref(), limit),
                        ),
                    )
                },
            )
            .await?;
        let bound = stream.bound_addr();
        Ok(Session::from_stream(stream, bound))
    }
}

impl<P: Proxy> StreamDialer for Client<P> {
    fn open_stream<'a>(&'a self, target: &'a Destination, opts: DialOptions) -> Open<'a> {
        Box::pin(async move { timeout(opts.handshake_timeout, self.open(target, 0, opts)).await? })
    }
}

impl<P: Proxy> DatagramDialer for Client<P> {
    fn open_datagram<'a>(
        &'a self,
        target: &'a Destination,
        opts: DialOptions,
    ) -> Open<'a, DatagramPath> {
        Box::pin(async move {
            let stream = timeout(opts.handshake_timeout, self.open(target, 3, opts)).await??;
            let relay = uot::Relay::from_stream(stream, None, true);
            Ok(DatagramPath::Proxy(Box::new(relay), target.clone()))
        })
    }
}

pub(crate) fn is_target(target: &Destination) -> bool {
    matches!(target, Destination::Domain(domain, CARRIER_PORT) if domain.eq_ignore_ascii_case(CARRIER_HOST))
}

pub(crate) async fn serve(
    stream: Session,
    peer: SocketAddr,
    user: Option<String>,
    handler: impl Handler + Clone + 'static,
    options: Options,
) -> io::Result<()> {
    let control = stream.tcp_control.clone();
    let bound = stream.bound_addr();
    cheese_multiplex::serve(StreamIo::new(stream, bound), options, move |stream| {
        let user = user.clone();
        let handler = handler.clone();
        let control = control.clone();
        async move {
            let bound = stream.bound_addr();
            serve_stream(
                Session::from_stream(stream, bound),
                peer,
                user,
                &handler,
                options.brutal,
                control.as_ref(),
            )
            .await
        }
    })
    .await
}

async fn serve_stream(
    mut stream: Session,
    peer: SocketAddr,
    user: Option<String>,
    handler: &impl Handler,
    bandwidth: Option<brutal::Bandwidth>,
    control: Option<&tcp::SocketControl>,
) -> io::Result<()> {
    let (flags, destination) = timeout(Duration::from_secs(10), async {
        let flags = stream.read_u16().await?;
        let atyp = stream.read_u8().await?;
        Ok::<_, io::Error>((flags, read_address(&mut stream, atyp).await?))
    })
    .await??;
    if flags & 1 != 0 {
        stream.write_u8(0).await?;
        let target = (flags & 2 == 0).then_some(destination);
        let relay = uot::Relay::from_stream(stream, target, true);
        return handler
            .relay_udp(uot::Inbound::from_relay(relay, peer, user))
            .await;
    }
    if matches!(&destination, Destination::Domain(host, _) if host == brutal::HOST) {
        return timeout(
            Duration::from_secs(10),
            brutal::respond(stream, bandwidth, |limit| {
                brutal_socket::configure(control, limit)
            }),
        )
        .await?;
    }
    match handler
        .connect_tcp(
            peer,
            ConnectRequest {
                destination,
                auth_user: user,
            },
        )
        .await
    {
        Ok(mut remote) => {
            stream.write_u8(0).await?;
            tcp::relay(&mut stream, &mut remote).await
        }
        Err(error) => {
            stream.write_all(&[1, 0]).await?;
            Err(io::Error::other(format!(
                "multiplex TCP request failed: {error:?}"
            )))
        }
    }
}
