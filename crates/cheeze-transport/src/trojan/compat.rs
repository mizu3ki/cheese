//! Compatibility entry points for callers that supply TLS with the carrier.
use super::*;
use crate::stream::{accept_tls, connect_tls};
use cheeze_tls::{Client, Server};

async fn carrier(session: Session, tls: Option<&Client>) -> io::Result<Session> {
    match tls {
        Some(tls) => connect_tls(session, tls).await,
        None => Ok(session),
    }
}

pub async fn connect(
    session: Session,
    tls: Option<&Client>,
    key: &Key,
    destination: &Destination,
) -> io::Result<Session> {
    let header = request(key, CONNECT, destination)?;
    let stream = carrier(session, tls).await?;
    Ok(Session::from_stream(
        stream::PendingRequest::new(stream, header),
        ([0; 4], 0).into(),
    ))
}

pub async fn open_udp(
    session: Session,
    tls: Option<&Client>,
    key: &Key,
    destination: Destination,
) -> io::Result<UdpSession> {
    Ok(udp_over(carrier(session, tls).await?, key, destination))
}

pub async fn serve(
    session: Session,
    peer: SocketAddr,
    tls: Option<&Server>,
    users: &[User],
    fallback: &Fallback,
    handler: &impl Handler,
) -> io::Result<()> {
    let (stream, alpn) = match tls {
        Some(tls) => timeout(HANDSHAKE_TIMEOUT, accept_tls(session, tls)).await??,
        None => (session, None),
    };
    serve_stream(stream, peer, alpn.as_deref(), users, fallback, handler).await
}
