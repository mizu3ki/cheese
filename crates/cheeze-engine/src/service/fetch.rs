use std::io;

use cheeze_transport::{http, tcp::SystemDialer};
use tokio::io::AsyncWrite;

use super::{invalid, outbound::Outbounds};
use crate::config::{Config, decode_outbounds, route_final};

/// Fetches URLs through a configured TCP outbound without binding listeners.
pub struct FetchClient {
    outbounds: Outbounds,
    outbound: usize,
}

impl FetchClient {
    /// Uses an explicit tag, or the default outbound selected by the configuration.
    pub fn new(config: &Config, outbound: Option<&str>) -> io::Result<Self> {
        let document = config.document();
        let outbounds = Outbounds::new(decode_outbounds(document).map_err(invalid)?)?;
        let tag = outbound
            .filter(|tag| !tag.is_empty())
            .or(route_final(document).map_err(invalid)?);
        let outbound = outbounds
            .index(tag)
            .ok_or_else(|| invalid(format!("outbound not found: {}", tag.unwrap_or_default())))?;
        Ok(Self {
            outbounds,
            outbound,
        })
    }

    /// Streams the final response body into the supplied writer.
    pub async fn fetch(&self, url: &str, output: &mut (impl AsyncWrite + Unpin)) -> io::Result<()> {
        http::fetch(url, output, |destination| async move {
            self.outbounds
                .connect_tcp(&SystemDialer, self.outbound, &destination)
                .await
        })
        .await
    }
}
