use std::{io, net::IpAddr};

use cheese_dns::{ExchangeOptions, Strategy};
use cheese_router::NetworkContext;
use cheese_rules::MatchContext;
use cheese_transport::tcp::Destination;

use super::{invalid, outbound::Outbounds};

impl NetworkContext for Outbounds {
    fn clash_mode(&self) -> Option<std::sync::Arc<str>> {
        self.mode().map(super::control_mode::Mode::current)
    }

    fn outbound_tag(&self, requested: Option<&str>) -> Option<&str> {
        self.index(requested).map(|index| self.tag(index))
    }

    fn fake_domain(&self, address: IpAddr) -> io::Result<Option<String>> {
        self.fake_domain(address)
    }

    fn reverse_domain(&self, address: IpAddr) -> Option<String> {
        self.reverse_domain(address)
    }

    async fn resolve(
        &self,
        host: &str,
        server: Option<&str>,
        strategy: Option<Strategy>,
        context: &MatchContext<'_>,
        options: ExchangeOptions,
    ) -> io::Result<Vec<IpAddr>> {
        self.resolve(host, server, strategy, context, options).await
    }

    async fn resolve_direct(
        &self,
        outbound: &str,
        target: &Destination,
        context: &MatchContext<'_>,
    ) -> io::Result<Vec<IpAddr>> {
        let index = self
            .index(Some(outbound))
            .ok_or_else(|| invalid("route outbound disappeared"))?;
        self.resolve_direct(index, target, context).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::config::{OutboundConfig, OutboundKind};
    use cheese_router::{RouteDecision, Router};
    use cheese_rules::{Network, RuleKind, RuleProgram};
    use cheese_transport::tcp::Destination;
    use std::net::SocketAddr;

    #[tokio::test]
    async fn matches_later_rules_against_the_overridden_destination() {
        let config = Config::parse(r#"{"route":{"rules":[
            {"inbound":"socks","action":"route-options","override_address":"127.0.0.1","override_port":4321},
            {"ip_cidr":"127.0.0.0/8","port":4321,"outbound":"matched"}
        ]}}"#).unwrap();
        let router = Router::new(RuleProgram::from_config(&config, RuleKind::Route).unwrap());
        let outbounds = Outbounds::new(
            ["default", "matched"]
                .map(|tag| OutboundConfig {
                    tag: tag.into(),
                    kind: OutboundKind::Direct,
                    detour: None,
                    domain_resolver: None,
                    socket: Default::default(),
                    connect_timeout: None,
                })
                .into(),
            None,
        )
        .unwrap();
        let Ok(RouteDecision::Dial(selection)) = router
            .select(
                &outbounds,
                Some(("socks", "127.0.0.1:12345".parse().unwrap())),
                &Destination::Domain("example.invalid".into(), 80),
                None,
                Network::Tcp,
                &mut None,
            )
            .await
        else {
            panic!("expected a route to the overridden IP address");
        };
        assert_eq!(selection.outbound, "matched");
        assert_eq!(
            selection.targets,
            [Destination::Ip(SocketAddr::from(([127, 0, 0, 1], 4321)))]
        );
    }
}
