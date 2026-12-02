use super::{Probe, Protocol, is_dns, quic::Initials};

/// Inspects a datagram using the supplied protocol order and QUIC state.
pub fn inspect_datagram(packet: &[u8], protocols: &[Protocol], quic: &mut Initials) -> Probe {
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
