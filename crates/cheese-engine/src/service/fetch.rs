use cheese_router::{RouteDecision, RouteError, Router, Selection};
use std::{collections::HashMap, io, sync::Arc};

use cheese_rules::{Network, RuleKind};
use cheese_transport::{
    http::{self, FetchProtocol},
    stream::{DialOptions, Open, StreamDialer},
    tcp::Destination,
    udp,
};
use tokio::{io::AsyncWrite, sync::Mutex};

use super::{invalid, outbound::Outbounds};
use crate::config::Config;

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
    outbounds: Arc<Outbounds>,
    clients: Mutex<HashMap<Selection, Arc<HttpClient>>>,
}

struct OutboundDialer {
    outbounds: Arc<Outbounds>,
    outbound: usize,
    targets: Vec<Destination>,
}

impl StreamDialer for OutboundDialer {
    fn open_stream<'a>(&'a self, destination: &'a Destination, opts: DialOptions) -> Open<'a> {
        Box::pin(async move {
            let targets = if self.targets.is_empty() {
                std::slice::from_ref(destination)
            } else {
                &self.targets
            };
            let mut error = io::Error::new(io::ErrorKind::NotFound, "no route target");
            for target in targets {
                match self
                    .outbounds
                    .open_stream(self.outbound, target, opts)
                    .await
                {
                    Ok(session) => return Ok(session),
                    Err(failed) => error = failed,
                }
            }
            Err(error)
        })
    }
}

impl udp::DatagramDialer for OutboundDialer {
    fn targets<'a>(&'a self, target: &'a Destination) -> Open<'a, Vec<Destination>> {
        Box::pin(async move {
            Ok(if self.targets.is_empty() {
                vec![target.clone()]
            } else {
                self.targets.clone()
            })
        })
    }

    fn open_datagram<'a>(
        &'a self,
        target: &'a Destination,
        opts: DialOptions,
    ) -> Open<'a, udp::DatagramPath> {
        Box::pin(self.outbounds.open_datagram(self.outbound, target, opts))
    }
}

impl FetchClient {
    /// Loads external rule-set resources before configuring a fixed outbound fetch.
    pub async fn prepare(config: &Config, outbound: Option<&str>) -> io::Result<Self> {
        super::rule_sources::prepare(config).await?;
        Self::new(config, outbound)
    }

    /// Loads external rule-set resources before configuring routed fetch.
    pub async fn prepare_routed(config: &Config) -> io::Result<Self> {
        super::rule_sources::prepare(config).await?;
        Self::routed(config)
    }

    /// Uses an explicit tag, or the default outbound selected by the configuration.
    pub fn new(config: &Config, outbound: Option<&str>) -> io::Result<Self> {
        let outbounds = build_outbounds(config)?;
        let tag = outbound
            .filter(|tag| !tag.is_empty())
            .or(config.route_final());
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
        let rules = config.compile_rules(RuleKind::Route).map_err(invalid)?;
        let router = Router::new(rules);
        Ok(Self {
            mode: Mode::Routed(Routed {
                router,
                outbounds: build_outbounds(config)?,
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
            .select(
                self.outbounds.as_ref(),
                None,
                target,
                None,
                network,
                &mut Some(sniffed),
            )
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
        let outbound = self
            .outbounds
            .index(Some(&selection.outbound))
            .ok_or_else(|| invalid("route outbound disappeared"))?;
        let mut clients = self.clients.lock().await;
        let client = clients.entry(selection.clone()).or_insert_with(|| {
            Arc::new(http::FetchClient::new(OutboundDialer {
                outbounds: Arc::clone(&self.outbounds),
                outbound,
                targets: selection.targets,
            }))
        });
        Ok(Arc::clone(client))
    }
}

pub(super) async fn probe(outbounds: Outbounds, outbound: usize, url: &str) -> io::Result<()> {
    http::FetchClient::new(OutboundDialer {
        outbounds: Arc::new(outbounds),
        outbound,
        targets: Vec::new(),
    })
    .probe(url)
    .await
}

pub(super) async fn download(
    outbounds: Arc<Outbounds>,
    outbound: usize,
    url: &str,
    output: &mut (impl AsyncWrite + Unpin),
) -> io::Result<()> {
    let client = http::FetchClient::new(OutboundDialer {
        outbounds,
        outbound,
        targets: Vec::new(),
    });
    tokio::time::timeout(
        std::time::Duration::from_secs(30),
        client.fetch(url, output),
    )
    .await?
}

pub(super) async fn download_rule_set(
    outbounds: Arc<Outbounds>,
    tag: Option<String>,
    url: String,
) -> io::Result<Vec<u8>> {
    let outbound = outbounds
        .index(tag.as_deref())
        .ok_or_else(|| invalid(format!("rule-set download outbound {tag:?} not found")))?;
    let mut payload = Vec::new();
    download(outbounds, outbound, &url, &mut payload).await?;
    Ok(payload)
}

fn build_outbounds(config: &Config) -> io::Result<Arc<Outbounds>> {
    Ok(Arc::new(Outbounds::new(
        config.outbounds().to_vec(),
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
