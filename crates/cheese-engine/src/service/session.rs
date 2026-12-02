use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
};

use cheese_transport::tcp::Session;
use tokio::{
    io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf},
    task::AbortHandle,
};

pub(super) fn bridge<F>(handle: impl FnOnce(DuplexStream) -> F) -> Session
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
