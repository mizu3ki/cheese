use std::io;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{
    address::encode_address,
    tcp::{Destination, Session, SocketControl},
};

const DOMAIN: &str = "_BrutalBwExchange";
const MAX_ERROR: usize = 4096;

/// TCP Brutal's send and receive limits in bytes per second.
#[derive(Clone, Copy, Debug)]
pub struct Bandwidth {
    /// Maximum native TCP send rate, subject to the peer's receive limit.
    pub send: u64,
    /// Receive rate advertised to the peer during the multiplex exchange.
    pub receive: u64,
}

pub(super) fn is_exchange(target: &Destination) -> bool {
    matches!(target, Destination::Domain(host, _) if host == DOMAIN)
}

pub(super) async fn negotiate(
    stream: &mut Session,
    bandwidth: Bandwidth,
    control: Option<&SocketControl>,
) -> io::Result<()> {
    let mut request = vec![0, 0];
    encode_address(&mut request, &Destination::Domain(DOMAIN.into(), 0))?;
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
    if let Err(error) = configure(control, bandwidth.send.min(limit)) {
        tracing::debug!(%error, "could not enable TCP Brutal on the client");
    }
    Ok(())
}

pub(super) async fn respond(
    mut stream: Session,
    bandwidth: Option<Bandwidth>,
    control: Option<&SocketControl>,
) -> io::Result<()> {
    let receive = stream.read_u64().await?;
    let mut response = vec![0];
    match bandwidth
        .ok_or_else(|| io::Error::other("brutal is not enabled by the server"))
        .and_then(|limit| configure(control, limit.send.min(receive)).map(|()| limit.receive))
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

async fn remote_error(stream: &mut Session) -> io::Result<io::Error> {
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

#[cfg(target_os = "linux")]
fn configure(control: Option<&SocketControl>, bytes_per_second: u64) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    let fd = control
        .ok_or_else(|| io::Error::other("TCP Brutal requires a native TCP socket"))?
        .fd
        .as_raw_fd();
    let algorithm = b"brutal\0";
    // The module's ABI is a u64 rate, a u32 congestion window gain and four padding bytes.
    let mut params = [0; 16];
    params[..8].copy_from_slice(&bytes_per_second.to_ne_bytes());
    params[8..12].copy_from_slice(&20u32.to_ne_bytes());
    for (name, value) in [
        (libc::TCP_CONGESTION, algorithm.as_slice()),
        (23301, &params[..]),
    ] {
        // SAFETY: the owned connection keeps the descriptor open and each buffer
        // is initialized and valid for its supplied length.
        if unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                name,
                value.as_ptr().cast(),
                libc::socklen_t::try_from(value.len()).unwrap_or_default(),
            )
        } != 0
        {
            return Err(io::Error::other(format!(
                "enable TCP Brutal (requires the Linux tcp_brutal module): {}",
                io::Error::last_os_error()
            )));
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn configure(_: Option<&SocketControl>, _: u64) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TCP Brutal requires Linux",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn exchange_reports_when_tcp_brutal_is_disabled() {
        let (client, server) = tokio::io::duplex(1024);
        let address = ([127, 0, 0, 1], 0).into();
        let mut client = Session::from_stream(client, address);
        let mut server = Session::from_stream(server, address);
        let bandwidth = Bandwidth {
            send: 125_000,
            receive: 250_000,
        };
        let (result, reply) = tokio::join!(negotiate(&mut client, bandwidth, None), async move {
            assert_eq!(server.read_u16().await.unwrap(), 0);
            let atyp = server.read_u8().await.unwrap();
            let address = crate::address::read_address(&mut server, atyp)
                .await
                .unwrap();
            assert_eq!(address, Destination::Domain(DOMAIN.into(), 0));
            respond(server, None, None).await
        },);
        reply.unwrap();
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("not enabled by the server")
        );
    }
}
