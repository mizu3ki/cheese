use std::{io, net::SocketAddr, sync::Arc};

use quinn::AsyncUdpSocket;

use crate::udp::DatagramPath;

pub(crate) mod socks;
pub(crate) mod tunnel;

/// Direct paths retain every address so the client can race connection attempts.
pub(crate) enum ClientPath {
    Direct(Vec<SocketAddr>),
    Proxied {
        socket: Arc<dyn AsyncUdpSocket>,
        remote: SocketAddr,
    },
}

impl ClientPath {
    pub(crate) fn from_outbound(path: DatagramPath, hopping: bool) -> io::Result<Self> {
        let (socket, remote) = match path {
            DatagramPath::Direct(addresses) => return Ok(Self::Direct(addresses)),
            DatagramPath::Proxy(relay, target) => relay.quic_socket(target, hopping)?,
        };
        Ok(Self::Proxied { socket, remote })
    }
}

/// A UDP association alone does not establish that a candidate answers QUIC.
pub(crate) async fn race<T, F: Future<Output = io::Result<T>>>(
    candidates: Vec<crate::tcp::Destination>,
    attempt: impl Fn(crate::tcp::Destination) -> F,
) -> io::Result<T> {
    use futures_util::{StreamExt, stream::FuturesUnordered};
    let mut attempts: FuturesUnordered<_> = candidates.into_iter().map(attempt).collect();
    let mut last = io::Error::new(io::ErrorKind::NotFound, "no QUIC destination");
    while let Some(result) = attempts.next().await {
        match result {
            Ok(value) => return Ok(value),
            Err(error) => last = error,
        }
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tcp::Destination;

    #[tokio::test]
    async fn silent_proxy_candidate_does_not_block_a_reachable_peer() {
        let silent = Destination::Ip(([127, 0, 0, 1], 443).into());
        let reachable = Destination::Ip(([127, 0, 0, 2], 443).into());
        let attempts = race(vec![silent.clone(), reachable.clone()], |target| {
            let stalled = target == silent;
            async move {
                if stalled {
                    std::future::pending().await
                } else {
                    Ok(target)
                }
            }
        });
        let peer = tokio::time::timeout(std::time::Duration::from_secs(1), attempts)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(peer, reachable);
    }
}
