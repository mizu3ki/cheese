use std::{io, net::IpAddr, sync::Arc};

use cheese_rules::{MatchContext, Network};
use cheese_tls::TimeProvider;
use cheese_transport::{tcp::Destination, udp::DatagramPath};

use super::{invalid, outbound::Outbounds};
use crate::config::NtpConfig;

pub(super) struct Service {
    options: NtpConfig,
    outbound: Option<usize>,
    inner: cheese_ntp::Service,
}

impl Service {
    pub fn new(options: NtpConfig) -> Self {
        let inner = cheese_ntp::Service::new(options.server.clone(), options.interval);
        Self {
            options,
            outbound: None,
            inner,
        }
    }

    pub fn time_provider(&self) -> Arc<dyn TimeProvider> {
        self.inner.time_provider()
    }

    pub fn bind(&mut self, outbounds: &Outbounds) -> io::Result<()> {
        if let Some(resolver) = &self.options.resolver {
            outbounds
                .validate_resolver(resolver)
                .map_err(|e| invalid(format!("ntp.domain_resolver: {e}")))?;
        }
        self.outbound = self
            .options
            .detour
            .as_deref()
            .map(|tag| {
                outbounds
                    .index(Some(tag))
                    .ok_or_else(|| invalid(format!("ntp.detour: outbound {tag:?} not found")))
            })
            .transpose()?;
        if let Some(index) = self.outbound {
            outbounds
                .require_network(index, Network::Udp)
                .map_err(|e| invalid(format!("ntp.detour: {e}")))?;
        }
        Ok(())
    }

    pub async fn refresh(&self, outbounds: &Outbounds) {
        self.inner
            .refresh(&Path {
                service: self,
                outbounds,
            })
            .await;
    }

    pub async fn run(&self, outbounds: &Outbounds) {
        self.inner
            .run(&Path {
                service: self,
                outbounds,
            })
            .await;
    }
}

struct Path<'a> {
    service: &'a Service,
    outbounds: &'a Outbounds,
}

impl cheese_ntp::Network for Path<'_> {
    fn detour(&self) -> Option<&str> {
        self.service.options.detour.as_deref()
    }

    fn resolve_before_detour(&self) -> bool {
        self.service.options.resolver.is_some()
    }

    async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<IpAddr>> {
        self.outbounds
            .lookup_dial(
                host,
                self.service.options.resolver.as_ref(),
                &MatchContext {
                    network: Some(Network::Udp),
                    destination_domain: Some(host),
                    destination_port: port,
                    ..Default::default()
                },
            )
            .await
    }

    async fn open(&self, target: &Destination) -> io::Result<DatagramPath> {
        let index = self
            .service
            .outbound
            .ok_or_else(|| invalid("ntp.detour is unbound"))?;
        self.outbounds.open_udp(index, target).await
    }
}

#[cfg(test)]
mod tests {
    use crate::config::Config;

    #[tokio::test]
    async fn bind_rejects_unknown_ntp_resolver() {
        let config = Config::parse(
            r#"{
            "inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":1080}],
            "ntp":{"enabled":true,"server":"time.test","domain_resolver":"missing"}
        }"#,
        )
        .unwrap();
        let error = super::super::Service::bind(&config)
            .await
            .err()
            .expect("bind should reject missing resolver");
        assert!(error.to_string().contains("ntp.domain_resolver"), "{error}");
        assert!(error.to_string().contains("missing"), "{error}");
    }
}
