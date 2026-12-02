use std::{
    io,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use base64::Engine;
use bytes::{Buf, BytesMut};

use crate::{
    stream::{DialOptions, Open, StreamDialer},
    tcp::Destination,
};

use super::{
    super::{invalid, random_array},
    framing::{self, Decoded, Framing, frame_payload},
};

/// The two modes of the built-in simple-obfs client.
#[derive(Clone, Copy, Debug)]
pub enum ObfsMode {
    /// HTTP upgrade header followed by an unframed byte stream.
    Http,
    /// TLS-style records with the first request inside a ClientHello ticket.
    Tls,
}

/// SIP003 `obfs-local` carrier for outbound Shadowsocks streams.
pub struct Obfs {
    /// Dialer used to reach the remote plugin peer over TCP.
    pub lower: Arc<dyn StreamDialer>,
    /// Configured obfuscation host.
    pub host: String,
    /// Selected simple-obfs wire format.
    pub mode: ObfsMode,
    /// Retain a native socket handle when the outbound uses TCP Brutal.
    pub retain_tcp_control: bool,
}

impl StreamDialer for Obfs {
    fn open_stream<'a>(&'a self, target: &'a Destination, options: DialOptions) -> Open<'a> {
        Box::pin(async move {
            let mut socket = self.lower.open_stream(target, options).await?;
            if self.retain_tcp_control {
                socket.retain_tcp_control()?;
            }
            let port = match target {
                Destination::Ip(address) => address.port(),
                Destination::Domain(_, port) => *port,
            };
            let codec = ObfsFraming {
                host: self.host.clone(),
                port,
                mode: self.mode,
                first_request: true,
                first_response: true,
            };
            Ok(framing::wrap(socket, codec))
        })
    }
}

struct ObfsFraming {
    host: String,
    port: u16,
    mode: ObfsMode,
    first_request: bool,
    first_response: bool,
}

impl Framing for ObfsFraming {
    fn encode(&mut self, data: &[u8], wire: &mut Vec<u8>) -> io::Result<()> {
        match (self.mode, self.first_request) {
            (ObfsMode::Http, true) => {
                let key = base64::engine::general_purpose::URL_SAFE.encode(random_array::<16>()?);
                let host = if self.port == 80 {
                    self.host.clone()
                } else {
                    format!("{}:{}", self.host, self.port)
                };
                let header = format!(
                    "GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: curl/7.52.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: {key}\r\nContent-Length: {}\r\n\r\n",
                    data.len()
                );
                wire.extend_from_slice(header.as_bytes());
                wire.extend_from_slice(data);
            }
            (ObfsMode::Http, false) => wire.extend_from_slice(data),
            (ObfsMode::Tls, true) => client_hello(&self.host, data, wire)?,
            (ObfsMode::Tls, false) => {
                wire.extend_from_slice(&[0x17, 3, 3]);
                length(wire, data.len());
                wire.extend_from_slice(data);
            }
        }
        self.first_request = false;
        Ok(())
    }

    fn decode(&mut self, wire: &mut BytesMut) -> io::Result<Decoded> {
        let plaintext = match self.mode {
            ObfsMode::Http => {
                if self.first_response {
                    let Some(end) = wire.windows(4).position(|bytes| bytes == b"\r\n\r\n") else {
                        if wire.len() > 16 * 1024 {
                            return Err(invalid("simple-obfs HTTP response header is too large"));
                        }
                        return Ok(Decoded::NeedInput);
                    };
                    wire.advance(end + 4);
                    self.first_response = false;
                }
                if wire.is_empty() {
                    Decoded::NeedInput
                } else {
                    Decoded::Data(wire.split().freeze())
                }
            }
            ObfsMode::Tls => {
                // The peer prefixes the first application record with its
                // synthetic ServerHello and ChangeCipherSpec records.
                let header = if self.first_response { 107 } else { 5 };
                if wire.len() < header {
                    return Ok(Decoded::NeedInput);
                }
                let record_len = usize::from(u16::from_be_bytes(
                    wire[header - 2..header].try_into().unwrap(),
                ));
                let plaintext = frame_payload(wire, header, record_len);
                if matches!(plaintext, Decoded::Data(_)) {
                    self.first_response = false;
                }
                plaintext
            }
        };
        Ok(plaintext)
    }
}

fn length(wire: &mut Vec<u8>, length: usize) {
    wire.extend_from_slice(&(length as u16).to_be_bytes());
}

fn extension(wire: &mut Vec<u8>, name: u16, payload: &[u8]) {
    wire.extend_from_slice(&name.to_be_bytes());
    length(wire, payload.len());
    wire.extend_from_slice(payload);
}

fn client_hello(host: &str, data: &[u8], wire: &mut Vec<u8>) -> io::Result<()> {
    let mut extensions = Vec::new();
    extension(&mut extensions, 35, data); // obfs-server extracts the session ticket.
    let mut name = Vec::new();
    length(&mut name, host.len() + 3);
    name.push(0); // host_name
    length(&mut name, host.len());
    name.extend_from_slice(host.as_bytes());
    extension(&mut extensions, 0, &name);
    // Receivers such as Mihomo skip the fixed 66-byte simple-obfs extension block after SNI.
    extension(&mut extensions, 11, &[3, 1, 0, 2]); // EC point formats.
    extension(&mut extensions, 10, &[0, 8, 0, 29, 0, 23, 0, 25, 0, 24]);
    extension(
        &mut extensions,
        13,
        &[
            0, 30, 6, 1, 6, 2, 6, 3, 5, 1, 5, 2, 5, 3, 4, 1, 4, 2, 4, 3, 3, 1, 3, 2, 3, 3, 2, 1, 2,
            2, 2, 3,
        ],
    );
    extension(&mut extensions, 22, &[]);
    extension(&mut extensions, 23, &[]);

    let mut hello = Vec::new();
    hello.extend([3, 3]); // TLS 1.2
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?;
    hello.extend((now.as_secs() as u32).to_be_bytes());
    hello.extend(random_array::<28>()?);
    hello.push(32);
    hello.extend(random_array::<32>()?);
    // simple-obfs 0.0.5 locates the ticket after a fixed 56-byte suite list.
    let suites: [u16; 28] = [
        0xc02c, 0xc030, 0x009f, 0xcca9, 0xcca8, 0xccaa, 0xc02b, 0xc02f, 0x009e, 0xc024, 0xc028,
        0x006b, 0xc023, 0xc027, 0x0067, 0xc00a, 0xc014, 0x0039, 0xc009, 0xc013, 0x0033, 0x009d,
        0x009c, 0x003d, 0x003c, 0x0035, 0x002f, 0x00ff,
    ];
    length(&mut hello, suites.len() * 2);
    for suite in suites {
        hello.extend(suite.to_be_bytes());
    }
    hello.extend([1, 0]); // Null compression.
    length(&mut hello, extensions.len());
    hello.extend(extensions);
    wire.extend([0x16, 3, 1]);
    length(wire, hello.len() + 4);
    wire.extend([1, 0]); // ClientHello with a 24-bit length.
    length(wire, hello.len());
    wire.extend(hello);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::client_hello;

    #[test]
    fn tls_client_hello_uses_the_simple_obfs_extension_layout() {
        let host = "example.test";
        let payload = b"payload";
        let mut record = Vec::new();
        client_hello(host, payload, &mut record).unwrap();

        let ticket = &record[138..];
        assert_eq!(&ticket[..4], &[0, 35, 0, payload.len() as u8]);
        assert_eq!(&ticket[4..4 + payload.len()], payload);

        let sni = &ticket[4 + payload.len()..];
        let sni_len = u16::from_be_bytes([sni[2], sni[3]]) as usize;
        let remaining = &sni[4 + sni_len..];
        assert_eq!(remaining.len(), 66);
    }
}
