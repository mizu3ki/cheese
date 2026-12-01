use std::{borrow::Cow, collections::HashMap, io, time::Duration};

use cheeze_tls::Client;
use cheeze_transport::{
    http, socks5,
    tcp::{Destination, Dialer, Session},
    udp,
};
use tokio::time::timeout;

use crate::config::{OutboundConfig, OutboundKind, Socks5Network};

use super::invalid;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const FETCH_SOCKET_TIMEOUT: Duration = Duration::from_secs(5);
const FETCH_PROXY_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

pub(super) struct Outbounds(Vec<Outbound>);

struct Outbound {
    tag: String,
    kind: OutboundKind,
    detour: Option<usize>,
    tls: Option<Client>,
}

impl Outbound {
    fn prepare(config: OutboundConfig, detour: Option<usize>) -> io::Result<Self> {
        let tls = config
            .tls
            .map(|tls| {
                let OutboundKind::Http { server, .. } = &config.kind else {
                    return Err(invalid("TLS is only supported on HTTP outbounds"));
                };
                let name = match tls.server_name.as_deref() {
                    Some(name) => Cow::Borrowed(name),
                    None => match server {
                        Destination::Ip(address) => Cow::Owned(address.ip().to_string()),
                        Destination::Domain(host, _) => Cow::Borrowed(host.as_str()),
                    },
                };
                http::client_tls(&name, tls.certificate_path.as_deref())
                    .map_err(|error| hop_error(error, &config.tag, "TLS"))
            })
            .transpose()?;
        Ok(Self {
            tag: config.tag,
            kind: config.kind,
            detour,
            tls,
        })
    }

    async fn handshake(&self, session: Session, destination: &Destination) -> io::Result<Session> {
        match &self.kind {
            OutboundKind::Direct => Ok(session),
            OutboundKind::Socks5 { credentials, .. } => {
                socks5::connect_over_with_auth(session, destination, credentials.as_ref()).await
            }
            OutboundKind::Http { credentials, .. } => match &self.tls {
                Some(tls) => {
                    http::connect_over_tls(session, destination, credentials.as_ref(), tls).await
                }
                None => {
                    http::connect_over_with_auth(session, destination, credentials.as_ref()).await
                }
            },
        }
    }
}

impl Outbounds {
    pub fn new(mut configs: Vec<OutboundConfig>) -> io::Result<Self> {
        if configs.is_empty() {
            configs.push(OutboundConfig {
                tag: "direct".into(),
                kind: OutboundKind::Direct,
                detour: None,
                tls: None,
            });
        }
        let mut tags = HashMap::new();
        for (index, outbound) in configs.iter().enumerate() {
            if tags.insert(outbound.tag.as_str(), index).is_some() {
                return Err(invalid(format!(
                    "outbounds[{index}].tag: duplicate outbound tag {:?}",
                    outbound.tag
                )));
            }
        }
        let detours = configs
            .iter()
            .enumerate()
            .map(|(index, outbound)| {
                let Some(tag) = outbound.detour.as_deref() else {
                    return Ok(None);
                };
                if matches!(outbound.kind, OutboundKind::Direct) {
                    return Err(invalid(format!(
                        "outbounds[{index}].detour: direct cannot use a detour"
                    )));
                }
                tags.get(tag).copied().map(Some).ok_or_else(|| {
                    invalid(format!(
                        "outbounds[{index}].detour: outbound {tag:?} not found"
                    ))
                })
            })
            .collect::<io::Result<Vec<_>>>()?;
        validate_detours(&configs, &detours)?;
        let entries = configs
            .into_iter()
            .zip(detours)
            .map(|(config, detour)| Outbound::prepare(config, detour))
            .collect::<io::Result<Vec<_>>>()?;
        Ok(Self(entries))
    }

    pub fn index(&self, tag: Option<&str>) -> Option<usize> {
        match tag {
            Some(tag) => self.0.iter().position(|outbound| outbound.tag == tag),
            None => (!self.0.is_empty()).then_some(0),
        }
    }

    pub async fn open_udp(&self, dialer: &impl Dialer, index: usize) -> io::Result<udp::Outbound> {
        let outbound = &self.0[index];
        match &outbound.kind {
            OutboundKind::Direct => Ok(udp::Outbound::Direct),
            OutboundKind::Socks5 {
                server,
                credentials,
                network,
            } if *network != Socks5Network::Tcp
                && outbound
                    .detour
                    .is_none_or(|index| matches!(self.0[index].kind, OutboundKind::Direct)) =>
            {
                tracing::debug!(outbound = outbound.tag, "opening SOCKS5 UDP association");
                let control = timeout(FETCH_SOCKET_TIMEOUT, dialer.connect(server))
                    .await?
                    .map_err(|error| hop_error(error, &outbound.tag, "dial"))?;
                let association = timeout(
                    FETCH_PROXY_HANDSHAKE_TIMEOUT,
                    socks5::udp_associate(control, credentials.as_ref()),
                )
                .await?
                .map_err(|error| hop_error(error, &outbound.tag, "UDP association"))?;
                Ok(udp::Outbound::Socks5(association))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "outbound {:?} does not support UDP on this path",
                    outbound.tag
                ),
            )),
        }
    }

    pub async fn connect_tcp(
        &self,
        dialer: &impl Dialer,
        index: usize,
        target: &Destination,
    ) -> io::Result<Session> {
        timeout(
            CONNECT_TIMEOUT,
            self.connect_chain(dialer, index, target, CONNECT_TIMEOUT, CONNECT_TIMEOUT),
        )
        .await?
    }

    pub async fn connect_tcp_for_fetch(
        &self,
        dialer: &impl Dialer,
        index: usize,
        target: &Destination,
    ) -> io::Result<Session> {
        self.connect_chain(
            dialer,
            index,
            target,
            FETCH_SOCKET_TIMEOUT,
            FETCH_PROXY_HANDSHAKE_TIMEOUT,
        )
        .await
    }

    async fn connect_chain(
        &self,
        dialer: &impl Dialer,
        index: usize,
        target: &Destination,
        socket_timeout: Duration,
        handshake_timeout: Duration,
    ) -> io::Result<Session> {
        // Walk from the selected outbound back to the socket dial, then apply
        // handshakes in wire order on that same connection.
        let mut hops = Vec::new();
        let mut outbound = &self.0[index];
        let mut destination = target;
        loop {
            if matches!(
                outbound.kind,
                OutboundKind::Socks5 {
                    network: Socks5Network::Udp,
                    ..
                }
            ) {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("outbound {:?} does not support TCP", outbound.tag),
                ));
            }
            if let OutboundKind::Socks5 { server, .. } | OutboundKind::Http { server, .. } =
                &outbound.kind
            {
                hops.push((outbound, destination));
                destination = server;
            }
            let Some(detour) = outbound.detour else {
                break;
            };
            outbound = &self.0[detour];
        }
        tracing::debug!(outbound = outbound.tag, "dialing outbound socket");
        let mut session = timeout(socket_timeout, dialer.connect(destination))
            .await?
            .map_err(|error| hop_error(error, &outbound.tag, "dial"))?;
        for (hop, destination) in hops.into_iter().rev() {
            tracing::debug!(outbound = hop.tag, "establishing outbound tunnel");
            session = timeout(handshake_timeout, hop.handshake(session, destination))
                .await?
                .map_err(|error| hop_error(error, &hop.tag, "handshake"))?;
        }
        Ok(session)
    }
}

fn hop_error(error: io::Error, tag: &str, operation: &str) -> io::Error {
    io::Error::new(
        error.kind(),
        format!("outbound {tag:?} {operation}: {error}"),
    )
}

#[derive(Clone, Copy)]
enum Visit {
    New,
    InPath,
    Done,
}

fn validate_detours(configs: &[OutboundConfig], detours: &[Option<usize>]) -> io::Result<()> {
    let mut visited = vec![Visit::New; detours.len()];
    let mut path = Vec::new();
    for start in 0..detours.len() {
        let mut current = Some(start);
        while let Some(index) = current {
            match visited[index] {
                Visit::Done => break,
                Visit::InPath => {
                    let tags = path
                        .iter()
                        .copied()
                        .skip_while(|member| *member != index)
                        .chain([index])
                        .map(|member| configs[member].tag.as_str())
                        .collect::<Vec<_>>();
                    return Err(invalid(format!(
                        "circular outbound detour: {}",
                        tags.join(" -> ")
                    )));
                }
                Visit::New => {
                    visited[index] = Visit::InPath;
                    path.push(index);
                    current = detours[index];
                }
            }
        }
        for index in path.drain(..) {
            visited[index] = Visit::Done;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::SocketAddr, sync::Mutex};

    #[derive(Default)]
    struct RecordingDialer(Mutex<Vec<SocketAddr>>);

    impl Dialer for RecordingDialer {
        async fn connect(&self, destination: &Destination) -> io::Result<Session> {
            let Destination::Ip(address) = destination else {
                panic!("expected a socket address");
            };
            self.0.lock().unwrap().push(*address);
            Err(io::ErrorKind::ConnectionRefused.into())
        }
    }

    fn proxy(tag: &str, detour: Option<&str>) -> OutboundConfig {
        OutboundConfig {
            tag: tag.into(),
            kind: OutboundKind::Http {
                server: Destination::Domain("proxy.example".into(), 8080),
                credentials: None,
            },
            detour: detour.map(str::to_owned),
            tls: None,
        }
    }

    #[test]
    fn rejects_missing_or_cyclic_detours_before_dialing() {
        for (configs, expected) in [
            (
                vec![proxy("exit", Some("missing"))],
                "outbound \"missing\" not found",
            ),
            (vec![proxy("exit", Some("exit"))], "exit -> exit"),
            (
                vec![
                    proxy("exit", Some("b")),
                    proxy("b", Some("c")),
                    proxy("c", Some("b")),
                ],
                "b -> c -> b",
            ),
        ] {
            let Err(error) = Outbounds::new(configs) else {
                panic!("expected an invalid detour");
            };
            assert!(error.to_string().contains(expected), "{error}");
        }
    }

    #[test]
    fn resolves_forward_references_and_allows_a_shared_detour() {
        let outbounds = Outbounds::new(vec![
            proxy("one", Some("entry")),
            proxy("two", Some("entry")),
            proxy("entry", None),
        ])
        .unwrap();
        assert_eq!(outbounds.index(None), Some(0));
        assert_eq!(outbounds.0[0].detour, Some(2));
        assert_eq!(outbounds.0[1].detour, Some(2));
    }

    #[tokio::test]
    async fn dials_the_chain_entry_or_the_direct_target() {
        let entry = SocketAddr::from(([127, 0, 0, 1], 4567));
        let target = SocketAddr::from(([127, 0, 0, 1], 9876));
        let outbounds = Outbounds::new(vec![
            proxy("exit", Some("middle")),
            proxy("middle", Some("entry")),
            OutboundConfig {
                tag: "entry".into(),
                kind: OutboundKind::Socks5 {
                    server: Destination::Ip(entry),
                    credentials: None,
                    network: Socks5Network::Both,
                },
                detour: None,
                tls: None,
            },
            OutboundConfig {
                tag: "direct".into(),
                kind: OutboundKind::Direct,
                detour: None,
                tls: None,
            },
        ])
        .unwrap();
        let dialer = RecordingDialer::default();
        for (tag, failed_outbound) in [("exit", "entry"), ("direct", "direct")] {
            let index = outbounds.index(Some(tag)).unwrap();
            let Err(error) = outbounds
                .connect_tcp(&dialer, index, &Destination::Ip(target))
                .await
            else {
                panic!("expected the injected dialer error");
            };
            assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
            assert!(
                error
                    .to_string()
                    .contains(&format!("outbound {failed_outbound:?} dial"))
            );
        }
        assert_eq!(*dialer.0.lock().unwrap(), [entry, target]);
    }
}
