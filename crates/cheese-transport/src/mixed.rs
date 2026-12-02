use std::{io, net::SocketAddr, time::Duration};

use bytes::Bytes;
use tokio::io::AsyncReadExt;

use crate::{auth::Credentials, http, inbound::Handler, socket, socks5, tcp::Session};

/// Receives SOCKS4, SOCKS5 and HTTP proxy requests on the same TCP listener.
pub async fn serve(
    mut stream: Session,
    local: SocketAddr,
    peer: SocketAddr,
    users: &[Credentials],
    handler: &impl Handler,
    socket: &socket::Options,
    udp_timeout: Option<Duration>,
) -> io::Result<()> {
    let first = tokio::time::timeout(Duration::from_secs(10), stream.read_u8()).await??;
    stream.prepend_read_ahead(Bytes::copy_from_slice(&[first]));
    if matches!(first, 4 | 5) {
        socks5::serve_stream(stream, local, peer, users, handler, socket, udp_timeout).await
    } else {
        http::serve_with_auth(stream, users, |request| handler.connect_tcp(peer, request)).await
    }
}
