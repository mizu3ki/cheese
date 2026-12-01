use tokio::{sync::mpsc, time::timeout};

use super::{Plan, Probe, Protocol, Sniffed, Sniffer, is_dns, quic::Initials};

const MAX_DATAGRAMS: usize = 8;

pub(in crate::service) struct DatagramSniffer {
    pub pending: Vec<Vec<u8>>,
    pub queue: mpsc::Receiver<Vec<u8>>,
}

impl Sniffer for DatagramSniffer {
    async fn sniff(&mut self, plan: Plan) -> Option<Sniffed> {
        let mut quic = Initials::default();
        let mut result = inspect(&self.pending[0], &plan.protocols, &mut quic);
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

fn inspect(packet: &[u8], protocols: &[Protocol], quic: &mut Initials) -> Probe {
    let mut more = false;
    for &protocol in protocols {
        let matched = match protocol {
            Protocol::Quic => match quic.inspect(packet) {
                hit @ Probe::Hit(_) => return hit,
                Probe::More => {
                    more = true;
                    false
                }
                Probe::Miss => false,
            },
            Protocol::Dns => is_dns(packet),
            Protocol::Stun => stun(packet),
            Protocol::Bittorrent => utp(packet) || tracker(packet),
            Protocol::Dtls => dtls(packet),
            Protocol::Ntp => ntp(packet),
            _ => false,
        };
        if matched {
            return Probe::Hit(protocol.into());
        }
    }
    if more { Probe::More } else { Probe::Miss }
}

fn stun(packet: &[u8]) -> bool {
    packet.len() >= 20
        && packet[4..8] == [0x21, 0x12, 0xa4, 0x42]
        && packet.len() >= 20 + usize::from(u16::from_be_bytes([packet[2], packet[3]]))
}

fn utp(packet: &[u8]) -> bool {
    let Some((header, mut payload)) = packet.split_at_checked(20) else {
        return false;
    };
    if header[0] & 0x0f != 1 || header[0] >> 4 > 4 {
        return false;
    }
    let mut extension = header[1];
    while extension != 0 {
        let Some([next, len]) = payload.first_chunk() else {
            return false;
        };
        if *next > 4 {
            return false;
        }
        extension = *next;
        let Some(rest) = payload.get(2 + usize::from(*len)..) else {
            return false;
        };
        payload = rest;
    }
    true
}

fn tracker(packet: &[u8]) -> bool {
    packet.len() >= 16 && packet[..12] == [0, 0, 4, 0x17, 0x27, 0x10, 0x19, 0x80, 0, 0, 0, 0]
}

fn dtls(packet: &[u8]) -> bool {
    packet.len() >= 13 && matches!(packet[..3], [20..=23 | 25, 0xfe, 0xff | 0xfd])
}

fn ntp(packet: &[u8]) -> bool {
    const LIMIT: u32 = 16 << 16;
    let Some(header) = packet.first_chunk::<48>() else {
        return false;
    };
    matches!(header[0] & 0x3f, 0x1b | 0x23)
        && u32::from_be_bytes([header[4], header[5], header[6], header[7]]) <= LIMIT
        && u32::from_be_bytes([header[8], header[9], header[10], header[11]]) <= LIMIT
}
