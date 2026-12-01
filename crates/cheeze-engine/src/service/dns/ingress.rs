use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use cheeze_transport::tcp::Session;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, DuplexStream, ReadBuf},
    task::AbortHandle,
    time::timeout,
};

pub(crate) fn session<F>(handle: impl FnOnce(DuplexStream) -> F) -> Session
where
    F: Future<Output = ()> + Send + 'static,
{
    let (client, service) = tokio::io::duplex(8192);
    let task = tokio::spawn(handle(service)).abort_handle();
    Session::from_stream(TaskStream { client, task }, ([0; 4], 0).into())
}

struct TaskStream {
    client: DuplexStream,
    task: AbortHandle,
}

impl Drop for TaskStream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl AsyncRead for TaskStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.client).poll_read(cx, buf)
    }
}

impl AsyncWrite for TaskStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.client).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.client).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.client).poll_shutdown(cx)
    }
}

pub(crate) fn is_dns(packet: &[u8]) -> bool {
    cheeze_dns::Message::from_vec(packet).is_ok_and(|message| cheeze_dns::is_query(&message))
}

pub(crate) async fn sniff(stream: &mut DuplexStream, prefix: &mut Vec<u8>) -> &'static str {
    match timeout(Duration::from_millis(300), sniff_dns(stream, prefix)).await {
        Ok(Ok(true)) => "dns",
        _ => "",
    }
}

async fn sniff_dns(stream: &mut DuplexStream, prefix: &mut Vec<u8>) -> io::Result<bool> {
    let mut buffer = [0; 4096];
    loop {
        if let Some(bytes) = prefix.first_chunk::<2>() {
            let len = usize::from(u16::from_be_bytes(*bytes));
            if len < 12 {
                return Ok(false);
            }
            if let Some(header) = prefix.get(2..14)
                && (header[2] & 0xf8 != 0 || header[4..6] != [0, 1])
            {
                return Ok(false);
            }
            if let Some(packet) = prefix.get(2..len + 2) {
                return Ok(is_dns(packet));
            }
        }
        let len = stream.read(&mut buffer).await?;
        if len == 0 {
            return Ok(false);
        }
        prefix.extend(&buffer[..len]);
    }
}
