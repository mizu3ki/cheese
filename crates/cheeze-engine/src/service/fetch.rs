use std::{collections::HashMap, io, sync::Arc};

use cheeze_rules::{Network, RuleKind, RuleProgram};
use cheeze_transport::{
    http::{self, FetchProtocol},
    tcp::{Destination, Dialer, Session, SystemDialer},
    udp,
};
use tokio::{io::AsyncWrite, sync::Mutex};

use super::{
    invalid,
    outbound::Outbounds,
    router::{RouteDecision, RouteError, Router, Selection},
};
use crate::config::{Config, decode_outbounds, route_final};

type HttpClient = http::FetchClient<OutboundDialer>;

/// Fetches URLs without binding proxy listeners.
pub struct FetchClient {
    mode: Mode,
}

enum Mode {
    Fixed(Box<HttpClient>),
    Routed(Routed),
}

struct Routed {
    router: Router,
    clients: Mutex<HashMap<Selection, Arc<HttpClient>>>,
}

#[derive(Clone)]
struct OutboundDialer {
    outbounds: Arc<Outbounds>,
    outbound: usize,
    targets: Vec<Destination>,
}

impl Dialer for OutboundDialer {
    async fn connect(&self, destination: &Destination) -> io::Result<Session> {
        let targets = if self.targets.is_empty() {
            std::slice::from_ref(destination)
        } else {
            &self.targets
        };
        let mut error = io::Error::new(io::ErrorKind::NotFound, "no route target");
        for target in targets {
            match self
                .outbounds
                .connect_tcp_for_fetch(&SystemDialer, self.outbound, target)
                .await
            {
                Ok(session) => return Ok(session),
                Err(failed) => error = failed,
            }
        }
        Err(error)
    }
}

impl udp::Dialer for OutboundDialer {
    async fn open_udp(&self, target: &Destination) -> io::Result<udp::Outbound> {
        let selected = self.targets.first().unwrap_or(target);
        let path = self
            .outbounds
            .open_udp(&SystemDialer, self.outbound, selected)
            .await?;
        Ok(match path {
            udp::Outbound::Direct(_) if self.targets.len() > 1 => udp::Outbound::Direct(
                self.targets
                    .iter()
                    .filter_map(|target| match target {
                        Destination::Ip(address) => Some(*address),
                        _ => None,
                    })
                    .collect(),
            ),
            path => path,
        })
    }
}

impl FetchClient {
    /// Uses an explicit tag, or the default outbound selected by the configuration.
    pub fn new(config: &Config, outbound: Option<&str>) -> io::Result<Self> {
        let outbounds = build_outbounds(config)?;
        let tag = outbound
            .filter(|tag| !tag.is_empty())
            .or(route_final(config.document()).map_err(invalid)?);
        let outbound = outbounds
            .index(tag)
            .ok_or_else(|| invalid(format!("outbound not found: {}", tag.unwrap_or_default())))?;
        tracing::debug!(
            outbound = outbounds.tag(outbound),
            "fetch selected outbound"
        );
        let client = http::FetchClient::new(OutboundDialer {
            outbounds,
            outbound,
            targets: Vec::new(),
        });
        Ok(Self {
            mode: Mode::Fixed(Box::new(client)),
        })
    }

    /// Evaluates Route rules for each request and every redirected URL.
    pub fn routed(config: &Config) -> io::Result<Self> {
        let rules = RuleProgram::from_config(config, RuleKind::Route).map_err(invalid)?;
        let router = Router {
            rules,
            outbounds: build_outbounds(config)?,
        };
        Ok(Self {
            mode: Mode::Routed(Routed {
                router,
                clients: Mutex::new(HashMap::new()),
            }),
        })
    }

    /// Streams the final response body into the supplied writer.
    pub async fn fetch(&self, url: &str, output: &mut (impl AsyncWrite + Unpin)) -> io::Result<()> {
        match &self.mode {
            Mode::Fixed(client) if http::is_http3(url) => client.fetch_http3(url, output).await,
            Mode::Fixed(client) => client.fetch(url, output).await,
            Mode::Routed(routed) => {
                http::fetch_routed(url, output, async |protocol, target| {
                    routed.client(protocol, target).await
                })
                .await
            }
        }
    }
}

impl Routed {
    async fn client(
        &self,
        protocol: FetchProtocol,
        target: &Destination,
    ) -> io::Result<Arc<HttpClient>> {
        let (network, sniffed) = match protocol {
            FetchProtocol::Http => (Network::Tcp, super::sniff::Protocol::Http),
            FetchProtocol::Https => (Network::Tcp, super::sniff::Protocol::Tls),
            FetchProtocol::Http3 => (Network::Udp, super::sniff::Protocol::Quic),
        };
        let decision = self
            .router
            .select(None, target, None, network, &mut Some(sniffed))
            .await
            .map_err(|error| match error {
                RouteError::Rejected => io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "fetch rejected by route rule",
                ),
                RouteError::Unavailable => io::Error::new(
                    io::ErrorKind::Unsupported,
                    "fetch route action or outbound unavailable",
                ),
                RouteError::Resolve(error) => error,
            })?;
        let RouteDecision::Dial(selection) = decision else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "HTTP fetch cannot hijack DNS",
            ));
        };
        let mut clients = self.clients.lock().await;
        let client = clients.entry(selection.clone()).or_insert_with(|| {
            Arc::new(http::FetchClient::new(OutboundDialer {
                outbounds: Arc::clone(&self.router.outbounds),
                outbound: selection.outbound,
                targets: selection.targets,
            }))
        });
        Ok(Arc::clone(client))
    }
}

fn build_outbounds(config: &Config) -> io::Result<Arc<Outbounds>> {
    Ok(Arc::new(Outbounds::new(
        decode_outbounds(config.document()).map_err(invalid)?,
        Some(config),
    )?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn http3_rejects_tcp_only_outbounds_before_connecting() {
        let config = Config::parse(
            r#"{
                "outbounds": [
                    {"type":"http","tag":"web","server":"invalid.example","server_port":8080},
                    {"type":"socks","tag":"socks","server":"invalid.example","server_port":1080,"network":"tcp"},
                    {"type":"socks","tag":"chain","server":"invalid.example","server_port":1080,"detour":"web"}
                ],
                "route": {"final":"web"}
            }"#,
        )
        .unwrap();
        for (selected, rejected_tag) in [
            (None, "web"),
            (Some("socks"), "socks"),
            (Some("chain"), "chain"),
        ] {
            let fetch = FetchClient::new(&config, selected).unwrap();
            let mut output = Vec::new();
            let error = fetch
                .fetch("http3://invalid.example/", &mut output)
                .await
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Unsupported);
            assert!(error.to_string().contains(rejected_tag));
            assert!(output.is_empty());
        }
    }
}
