use std::net::IpAddr;

use cheeze_transport::tcp::{ConnectError, Session};
use http::Uri;
use tokio::{
    io::{AsyncReadExt, DuplexStream},
    sync::oneshot,
    time::timeout,
};

use super::{
    MAX_PREFIX, Plan, Probe, Protocol, Sniffed, Sniffer, dns_header, hello::ClientHello, is_dns,
    signature,
};

const MAX_TLS_RECORD: usize = 1 << 14;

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
            match probe(&self.prefix, protocols) {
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

fn probe(bytes: &[u8], protocols: &[Protocol]) -> Probe {
    let mut incomplete = false;
    for &protocol in protocols {
        let result = match protocol {
            Protocol::Http => http(bytes),
            Protocol::Tls => tls(bytes),
            Protocol::Dns => dns(bytes),
            Protocol::Bittorrent => simple(signature(bytes, b"\x13BitTorrent protocol"), protocol),
            Protocol::Ssh => ssh(bytes),
            Protocol::Rdp => rdp(bytes),
            _ => Probe::Miss,
        };
        match result {
            Probe::Hit(_) => return result,
            Probe::More => incomplete = true,
            Probe::Miss => {}
        }
    }
    if incomplete { Probe::More } else { Probe::Miss }
}

fn simple(result: Probe<()>, protocol: Protocol) -> Probe {
    match result {
        Probe::Hit(()) => Probe::Hit(protocol.into()),
        Probe::More => Probe::More,
        Probe::Miss => Probe::Miss,
    }
}

fn rdp(bytes: &[u8]) -> Probe {
    let header = signature(bytes, &[3, 0, 0, 19, 14, 0xe0]);
    if !matches!(header, Probe::Hit(())) {
        return simple(header, Protocol::Rdp);
    }
    match (bytes.get(11), bytes.get(13)) {
        (Some(1), Some(8)) => Probe::Hit(Protocol::Rdp.into()),
        (Some(1) | None, None) => Probe::More,
        _ => Probe::Miss,
    }
}

fn ssh(bytes: &[u8]) -> Probe {
    const PREFIX: &[u8] = b"SSH-2.0-";
    let result = signature(bytes, PREFIX);
    if !matches!(result, Probe::Hit(())) {
        return simple(result, Protocol::Ssh);
    }
    let client = &bytes[PREFIX.len()..];
    let Some(end) = client.iter().position(|&byte| byte == b'\n') else {
        return Probe::More;
    };
    let client = &client[..end];
    let client = client.strip_suffix(b"\r").unwrap_or(client);
    Probe::Hit(Sniffed {
        client: Some(String::from_utf8_lossy(client).into_owned()),
        ..Protocol::Ssh.into()
    })
}

fn http(bytes: &[u8]) -> Probe {
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut request = httparse::Request::new(&mut headers);
    match request.parse(bytes) {
        Ok(httparse::Status::Complete(_)) => {
            let target = request.path.unwrap_or_default();
            let authority = if request.method == Some("CONNECT") {
                target.parse::<http::uri::Authority>().ok()
            } else {
                target
                    .parse::<Uri>()
                    .ok()
                    .and_then(|uri| uri.authority().cloned())
            };
            let host = request
                .headers
                .iter()
                .find(|header| header.name.eq_ignore_ascii_case("host"))
                .and_then(|header| std::str::from_utf8(header.value).ok())
                .and_then(|host| host.parse::<http::uri::Authority>().ok());
            let domain = authority.or(host).and_then(|authority| {
                let host = authority.host();
                let ip = host.trim_start_matches('[').trim_end_matches(']');
                (!host.is_empty() && ip.parse::<IpAddr>().is_err()).then(|| host.to_owned())
            });
            Probe::Hit(Sniffed {
                domain,
                ..Protocol::Http.into()
            })
        }
        Ok(httparse::Status::Partial) => Probe::More,
        Err(_) => Probe::Miss,
    }
}

fn dns(bytes: &[u8]) -> Probe {
    let Some(len) = bytes.first_chunk::<2>() else {
        return Probe::More;
    };
    let len = usize::from(u16::from_be_bytes(*len));
    let bytes = &bytes[2..];
    if len < 12 || !dns_header(&bytes[..bytes.len().min(12)]) {
        return Probe::Miss;
    }
    match bytes.get(..len) {
        Some(packet) if is_dns(packet) => Probe::Hit(Protocol::Dns.into()),
        Some(_) => Probe::Miss,
        None => Probe::More,
    }
}

fn tls(mut bytes: &[u8]) -> Probe {
    let mut handshake = Vec::new();
    loop {
        let header = signature(bytes, &[0x16, 0x03]);
        if !matches!(header, Probe::Hit(())) {
            return simple(header, Protocol::Tls);
        }
        let Some([_, _, minor, high, low]) = bytes.first_chunk::<5>() else {
            return Probe::More;
        };
        let len = usize::from(u16::from_be_bytes([*high, *low]));
        if *minor > 3 || !(1..=MAX_TLS_RECORD).contains(&len) {
            return Probe::Miss;
        }
        let (record, rest) = bytes[5..].split_at(len.min(bytes.len() - 5));
        handshake.extend_from_slice(record);
        match ClientHello::parse(&handshake) {
            Probe::Hit(hello) => {
                return Probe::Hit(Sniffed {
                    domain: hello.server_name.map(str::to_owned),
                    ..Protocol::Tls.into()
                });
            }
            Probe::More if record.len() == len => bytes = rest,
            Probe::More => return Probe::More,
            Probe::Miss => return Probe::Miss,
        }
    }
}
