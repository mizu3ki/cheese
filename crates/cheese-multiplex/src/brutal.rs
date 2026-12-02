use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Reserved hostname of the TCP Brutal control stream.
pub const HOST: &str = "_BrutalBwExchange";
const MAX_ERROR: usize = 4096;
const REQUEST: &[u8] = b"\0\0\x03\x11_BrutalBwExchange\0\0";

/// TCP Brutal's send and receive limits in bytes per second.
#[derive(Clone, Copy, Debug)]
pub struct Bandwidth {
    /// Maximum native TCP send rate, subject to the peer's receive limit.
    pub send: u64,
    /// Receive rate advertised to the peer during the multiplex exchange.
    pub receive: u64,
}

pub(crate) async fn negotiate(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin + Send),
    bandwidth: Bandwidth,
    configure: impl FnOnce(u64) -> io::Result<()> + Send,
) -> io::Result<()> {
    let mut request = REQUEST.to_vec();
    request.extend_from_slice(&bandwidth.receive.to_be_bytes());
    stream.write_all(&request).await?;
    if stream.read_u8().await? != 0 {
        return Err(remote_error(stream).await?);
    }
    match stream.read_u8().await? {
        0 => return Err(remote_error(stream).await?),
        1 => {}
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid TCP Brutal response",
            ));
        }
    }
    let limit = stream.read_u64().await?;
    if let Err(error) = configure(bandwidth.send.min(limit)) {
        tracing::debug!(%error, "could not enable TCP Brutal on the client");
    }
    Ok(())
}

/// Completes a received bandwidth exchange using the native TCP control callback.
pub async fn respond(
    mut stream: impl AsyncRead + AsyncWrite + Unpin + Send,
    bandwidth: Option<Bandwidth>,
    configure: impl FnOnce(u64) -> io::Result<()> + Send,
) -> io::Result<()> {
    let receive = stream.read_u64().await?;
    let mut response = vec![0];
    match bandwidth
        .ok_or_else(|| io::Error::other("brutal is not enabled by the server"))
        .and_then(|limit| configure(limit.send.min(receive)).map(|()| limit.receive))
    {
        Ok(limit) => {
            response.push(1);
            response.extend_from_slice(&limit.to_be_bytes());
        }
        Err(error) => {
            let message = error.to_string();
            let mut size = message.len();
            response.push(0);
            while size >= 128 {
                response.push((size as u8 & 0x7f) | 0x80);
                size >>= 7;
            }
            response.push(size as u8);
            response.extend_from_slice(message.as_bytes());
        }
    }
    stream.write_all(&response).await?;
    stream.shutdown().await
}

async fn remote_error(stream: &mut (impl AsyncRead + Unpin + Send)) -> io::Result<io::Error> {
    let mut size = 0;
    for shift in [0, 7, 14] {
        let next = stream.read_u8().await?;
        size |= usize::from(next & 0x7f) << shift;
        if next & 0x80 == 0 {
            if size > MAX_ERROR {
                break;
            }
            let mut text = vec![0; size];
            stream.read_exact(&mut text).await?;
            return Ok(io::Error::other(format!(
                "TCP Brutal remote error: {}",
                String::from_utf8_lossy(&text),
            )));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid TCP Brutal error length",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn exchange_reports_when_tcp_brutal_is_disabled() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let bandwidth = Bandwidth {
            send: 125_000,
            receive: 250_000,
        };
        let (result, reply) = tokio::join!(
            negotiate(&mut client, bandwidth, |_| unreachable!()),
            async {
                let mut request = [0; REQUEST.len()];
                server.read_exact(&mut request).await.unwrap();
                assert_eq!(request, *REQUEST);
                respond(server, None, |_| unreachable!()).await
            }
        );
        reply.unwrap();
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("not enabled by the server")
        );
    }
}
