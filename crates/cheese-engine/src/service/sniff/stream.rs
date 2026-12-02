use cheese_transport::tcp::{ConnectError, Session};
use tokio::{
    io::{AsyncReadExt, DuplexStream},
    sync::oneshot,
    time::timeout,
};

use super::{Plan, Protocol, Sniffed, Sniffer};
use cheese_sniff::{MAX_PREFIX, Probe, inspect_stream};

pub(in crate::service) struct StreamSniffer {
    pub stream: DuplexStream,
    pub prefix: Vec<u8>,
    pub ready: Option<oneshot::Sender<Result<Option<Session>, ConnectError>>>,
}

impl Sniffer for StreamSniffer {
    async fn sniff(&mut self, plan: Plan) -> Option<Sniffed> {
        if let Some(ready) = self.ready.take() {
            ready.send(Ok(None)).ok()?;
        }
        match timeout(plan.timeout, self.inspect(&plan.protocols)).await {
            Ok(result) => result,
            Err(_) => {
                tracing::trace!(timeout = ?plan.timeout, "TCP sniff timed out");
                None
            }
        }
    }
}

impl StreamSniffer {
    async fn inspect(&mut self, protocols: &[Protocol]) -> Option<Sniffed> {
        let mut buffer = [0; 4096];
        loop {
            match inspect_stream(&self.prefix, protocols) {
                Probe::Hit(found) => return Some(found),
                Probe::Miss => return None,
                Probe::More => {}
            }
            let size = buffer.len().min(MAX_PREFIX - self.prefix.len());
            let len = self.stream.read(&mut buffer[..size]).await.ok()?;
            if len == 0 {
                return None;
            }
            self.prefix.extend_from_slice(&buffer[..len]);
        }
    }
}
