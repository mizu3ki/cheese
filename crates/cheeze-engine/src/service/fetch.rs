use std::{io, sync::Arc};

use cheeze_transport::{
    http,
    tcp::{Destination, Dialer, Session, SystemDialer},
    udp,
};
use tokio::io::AsyncWrite;

use super::{invalid, outbound::Outbounds};
use crate::config::{Config, decode_outbounds, route_final};

/// Fetches URLs through a configured outbound without binding proxy listeners.
pub struct FetchClient {
    client: http::FetchClient<OutboundDialer>,
}

#[derive(Clone)]
struct OutboundDialer {
    outbounds: Arc<Outbounds>,
    outbound: usize,
}

impl Dialer for OutboundDialer {
    async fn connect(&self, destination: &Destination) -> io::Result<Session> {
        self.outbounds
            .connect_tcp_for_fetch(&SystemDialer, self.outbound, destination)
            .await
    }
}

impl udp::Dialer for OutboundDialer {
    async fn open_udp(&self, target: &Destination) -> io::Result<udp::Outbound> {
        self.outbounds
            .open_udp(&SystemDialer, self.outbound, target)
            .await
    }
}

impl FetchClient {
    /// Uses an explicit tag, or the default outbound selected by the configuration.
    pub fn new(config: &Config, outbound: Option<&str>) -> io::Result<Self> {
        let document = config.document();
        let outbounds = Outbounds::new(decode_outbounds(document).map_err(invalid)?, Some(config))?;
        let tag = outbound
            .filter(|tag| !tag.is_empty())
            .or(route_final(document).map_err(invalid)?);
        let outbound = outbounds
            .index(tag)
            .ok_or_else(|| invalid(format!("outbound not found: {}", tag.unwrap_or_default())))?;
        let dialer = OutboundDialer {
            outbounds: Arc::new(outbounds),
            outbound,
        };
        let client = http::FetchClient::new(dialer);
        Ok(Self { client })
    }

    /// Streams the final response body into the supplied writer.
    pub async fn fetch(&self, url: &str, output: &mut (impl AsyncWrite + Unpin)) -> io::Result<()> {
        if url
            .split_once(':')
            .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("http3"))
        {
            return self.client.fetch_http3(url, output).await;
        }
        self.client.fetch(url, output).await
    }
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
