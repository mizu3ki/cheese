use quic_parser::{
    CryptoFrame, decrypt_initial, parse_initial, read_varint, reassemble_crypto_stream,
};

use super::{MAX_PREFIX, Probe, Protocol, Sniffed, hello::ClientHello};

#[derive(Default)]
/// CRYPTO fragments accumulated for a QUIC ClientHello.
pub struct Initials {
    connection: Option<(u32, Vec<u8>)>,
    crypto: Vec<CryptoFrame>,
}

impl Initials {
    /// Processes a datagram on the same flow and attempts to identify its ClientHello.
    pub fn inspect(&mut self, mut datagram: &[u8]) -> Probe {
        // Initials may share a datagram with more Initials or other packet types.
        while let Ok(header) = parse_initial(datagram) {
            if self
                .connection
                .as_ref()
                .is_some_and(|(version, dcid)| *version != header.version || dcid != header.dcid)
            {
                break;
            }
            let Some((types, fragments)) = decrypt_initial(&header)
                .ok()
                .and_then(|payload| frames(&payload))
            else {
                break;
            };
            self.connection
                .get_or_insert_with(|| (header.version, header.dcid.to_vec()));
            self.crypto.extend(fragments);
            let stream = reassemble_crypto_stream(&self.crypto);
            match ClientHello::parse(&stream) {
                Probe::Hit(hello) => {
                    return Probe::Hit(Sniffed {
                        domain: hello.server_name.map(str::to_owned),
                        client: Some(client(&types, &hello).into()),
                        ..Protocol::Quic.into()
                    });
                }
                Probe::Miss => return Probe::Miss,
                Probe::More => {}
            }
            datagram = &datagram[header.header_bytes.len() + header.payload.len()..];
        }
        if self.connection.is_some() {
            Probe::More
        } else {
            Probe::Miss
        }
    }
}

fn frames(mut payload: &[u8]) -> Option<(Vec<u64>, Vec<CryptoFrame>)> {
    let mut types = Vec::new();
    let mut crypto = Vec::new();
    while !payload.is_empty() {
        let kind = varint(&mut payload)?;
        match kind {
            0 | 1 => {}
            2 | 3 => skip_ack(&mut payload, kind == 3)?,
            6 => {
                let offset = varint(&mut payload)?;
                let len = usize::try_from(varint(&mut payload)?).ok()?;
                let (data, rest) = payload.split_at_checked(len)?;
                payload = rest;
                if !data.is_empty() && offset.checked_add(len as u64)? <= MAX_PREFIX as u64 {
                    crypto.push(CryptoFrame {
                        offset,
                        data: data.to_vec(),
                    });
                }
            }
            0x1c => {
                varint(&mut payload)?; // error code
                varint(&mut payload)?; // triggering frame
                let len = usize::try_from(varint(&mut payload)?).ok()?;
                payload = payload.get(len..)?;
            }
            _ => return None,
        }
        types.push(kind);
    }
    Some((types, crypto))
}

fn varint(bytes: &mut &[u8]) -> Option<u64> {
    let (value, len) = read_varint(bytes).ok()?;
    *bytes = &bytes[len..];
    Some(value)
}

fn skip_ack(bytes: &mut &[u8], ecn: bool) -> Option<()> {
    varint(bytes)?; // largest acknowledged
    varint(bytes)?; // ACK delay
    let ranges = usize::try_from(varint(bytes)?).ok()?;
    varint(bytes)?; // first ACK range
    let fields = ranges
        .checked_mul(2)?
        .checked_add(if ecn { 3 } else { 0 })?;
    if fields > bytes.len() {
        return None;
    }
    for _ in 0..fields {
        varint(bytes)?;
    }
    Some(())
}

fn client(types: &[u64], hello: &ClientHello<'_>) -> &'static str {
    const CRYPTO: u64 = 6;
    if types == [CRYPTO] {
        "firefox"
    } else if types.first() == Some(&CRYPTO) && padding(&types[1..]) && safari(hello) {
        "safari"
    } else if types.last() == Some(&CRYPTO) && padding(&types[..types.len() - 1]) {
        "quic-go"
    } else if types.contains(&1) || types.iter().filter(|&&kind| kind == CRYPTO).count() > 1 {
        if hello.renegotiation_info || hello.groups.as_chunks::<2>().0.contains(&[0x11, 0xec]) {
            "quic-go"
        } else {
            "chromium"
        }
    } else {
        "unknown"
    }
}

fn padding(types: &[u64]) -> bool {
    types.iter().all(|&kind| kind == 0)
}

fn safari(hello: &ClientHello<'_>) -> bool {
    fn grease(bytes: &[u8], len: usize) -> bool {
        bytes.len() == len && u16::from_be_bytes([bytes[0], bytes[1]]) & 0x0f0f == 0x0a0a
    }
    (grease(hello.versions, 4) && grease(hello.groups, 10))
        || (hello.ciphers == [0x13, 2] && hello.groups == [0, 0x1d] && hello.signatures == [4, 3])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_firefox_and_safari_initial_shapes() {
        let firefox = ClientHello::default();
        assert_eq!(client(&[6], &firefox), "firefox");
        let safari = ClientHello {
            ciphers: &[0x13, 2],
            groups: &[0, 0x1d],
            signatures: &[4, 3],
            ..ClientHello::default()
        };
        assert_eq!(client(&[6, 0, 0], &safari), "safari");
        assert_eq!(client(&[6, 0, 0], &firefox), "unknown");
    }
}
