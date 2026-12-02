use tokio::{sync::mpsc, time::timeout};

use super::{Plan, Protocol, Sniffed, Sniffer};
use cheese_sniff::{Initials, Probe, inspect_datagram};

const MAX_DATAGRAMS: usize = 8;

pub(in crate::service) struct DatagramSniffer {
    pub pending: Vec<Vec<u8>>,
    pub queue: mpsc::Receiver<Vec<u8>>,
}

impl Sniffer for DatagramSniffer {
    async fn sniff(&mut self, plan: Plan) -> Option<Sniffed> {
        let mut quic = Initials::default();
        let mut result = inspect_datagram(&self.pending[0], &plan.protocols, &mut quic);
        if matches!(result, Probe::More) {
            tracing::debug!("sniff waiting for more QUIC ClientHello fragments");
            let completed = timeout(plan.timeout, async {
                let mut index = 1;
                while matches!(result, Probe::More) && index < MAX_DATAGRAMS {
                    if index == self.pending.len() {
                        let Some(packet) = self.queue.recv().await else {
                            break;
                        };
                        self.pending.push(packet);
                    }
                    result = quic.inspect(&self.pending[index]);
                    index += 1;
                }
            })
            .await;
            if completed.is_err() {
                tracing::trace!(timeout = ?plan.timeout, "UDP sniff timed out");
            }
        }
        match result {
            Probe::Hit(found) => Some(found),
            Probe::More => Some(Protocol::Quic.into()),
            Probe::Miss => None,
        }
    }
}
