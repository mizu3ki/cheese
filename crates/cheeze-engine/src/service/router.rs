use std::net::SocketAddr;

use cheeze_rules::{Action, ActionKind, MatchContext, Network, RuleProgram, Step};
use cheeze_transport::tcp::Destination;
use serde_json::Value;

use super::outbound::Outbounds;

pub(super) struct Router {
    pub rules: RuleProgram,
    pub outbounds: Outbounds,
}

pub(super) enum RouteError {
    Rejected,
    Unavailable,
}

impl Router {
    pub fn select(
        &self,
        inbound: &str,
        peer: SocketAddr,
        destination: &Destination,
        auth_user: Option<&str>,
    ) -> Result<(usize, Destination), RouteError> {
        let (destination_ip, destination_domain, destination_port) = match destination {
            Destination::Ip(address) => (Some(address.ip()), None, address.port()),
            Destination::Domain(host, port) => (None, Some(host.as_str()), *port),
        };
        let mut context = MatchContext {
            inbound: Some(inbound),
            auth_user,
            source_ip: Some(peer.ip()),
            source_port: peer.port(),
            network: Some(Network::Tcp),
            destination_ip,
            destination_domain,
            destination_port,
            ..Default::default()
        };
        let mut cursor = self.rules.cursor();
        let tag = loop {
            match cursor.advance(&context) {
                Some(Step::Match { action, .. }) => match action.kind() {
                    ActionKind::RouteOptions => apply_options(action, &mut context)?,
                    ActionKind::Route => {
                        apply_options(action, &mut context)?;
                        break action.parameters().get("outbound").and_then(Value::as_str);
                    }
                    ActionKind::Reject => return Err(RouteError::Rejected),
                    kind => {
                        tracing::debug!(?kind, "unsupported TCP route action");
                        return Err(RouteError::Unavailable);
                    }
                },
                Some(Step::Final(tag)) => break tag,
                _ => return Err(RouteError::Unavailable),
            }
        };
        let outbound = self.outbounds.index(tag).ok_or_else(|| {
            tracing::debug!(tag, "outbound is not configured");
            RouteError::Unavailable
        })?;
        let port = context.destination_port;
        let target = match (context.destination_ip, context.destination_domain) {
            (Some(ip), _) => Destination::Ip(SocketAddr::new(ip, port)),
            (None, Some(host)) => Destination::Domain(host.to_owned(), port),
            _ => return Err(RouteError::Unavailable),
        };
        Ok((outbound, target))
    }
}

fn apply_options<'a>(action: &'a Action, context: &mut MatchContext<'a>) -> Result<(), RouteError> {
    for (key, value) in action.parameters() {
        let supported = match key.as_str() {
            "outbound" => true,
            "override_address" => {
                value.is_null() || value.as_str().is_some_and(|host| !host.contains('\0'))
            }
            "override_port" => {
                value.is_null()
                    || value
                        .as_u64()
                        .is_some_and(|port| u16::try_from(port).is_ok())
            }
            _ => false,
        };
        if !supported {
            tracing::debug!(key, "invalid or unsupported TCP route option");
            return Err(RouteError::Unavailable);
        }
    }
    action.apply_route_options(context);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::config::{OutboundConfig, OutboundKind};
    use cheeze_rules::RuleKind;

    #[test]
    fn matches_later_rules_against_the_overridden_destination() {
        let config = Config::parse(r#"{"route":{"rules":[
            {"inbound":"socks","action":"route-options","override_address":"127.0.0.1","override_port":4321},
            {"ip_cidr":"127.0.0.0/8","port":4321,"outbound":"matched"}
        ]}}"#).unwrap();
        let router = Router {
            rules: RuleProgram::from_config(&config, RuleKind::Route).unwrap(),
            outbounds: Outbounds::new(
                ["default", "matched"]
                    .map(|tag| OutboundConfig {
                        tag: tag.into(),
                        kind: OutboundKind::Direct,
                        detour: None,
                        tls: None,
                    })
                    .into(),
            )
            .unwrap(),
        };
        let Ok((outbound, Destination::Ip(destination))) = router.select(
            "socks",
            "127.0.0.1:12345".parse().unwrap(),
            &Destination::Domain("example.invalid".into(), 80),
            None,
        ) else {
            panic!("expected a route to the overridden IP address");
        };
        assert_eq!(Some(outbound), router.outbounds.index(Some("matched")));
        assert_eq!(destination, SocketAddr::from(([127, 0, 0, 1], 4321)));
    }
}
