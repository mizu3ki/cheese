use cheese_transport::{
    shadowsocks::{ClientKeys, Inbound, Method, Relay, RelayDestination, Server},
    uot::Version,
};
use serde::Deserialize;

use super::{
    DecodeResult, NetworkInput, OneOrMany, OutboundKind, ServerInput, ShadowsocksPlugin,
    Socks5Network, UdpOverTcpInput, Unsupported, invalid, multiplex::MultiplexInput, network_value,
    reject_extra,
};

/// Shadowsocks listener credentials and enabled traffic types.
#[derive(Clone, Debug)]
pub struct ShadowsocksInbound {
    /// Endpoint or SIP023 relay shared by the TCP and UDP listeners.
    pub mode: Inbound,
    /// Networks enabled on the listener.
    pub network: Socks5Network,
    /// Optional sing-mux server settings.
    pub multiplex: Option<cheese_multiplex::Options>,
}

/// Shadowsocks client credentials and carrier options.
#[derive(Clone, Debug)]
pub struct ShadowsocksOutbound {
    /// Validated classic password or Shadowsocks 2022 key chain.
    pub keys: ClientKeys,
    /// Networks offered to routing.
    pub network: Socks5Network,
    /// Optional SIP003 carrier for the server's byte streams.
    pub plugin: Option<ShadowsocksPlugin>,
    /// Use UDP-over-TCP instead of native UDP when present.
    pub udp_over_tcp: Option<Version>,
    /// Optional sing-mux settings for TCP and UDP over a shared stream pool.
    pub multiplex: Option<cheese_multiplex::Options>,
}

#[derive(Deserialize)]
struct User {
    name: String,
    password: String,
}

#[derive(Deserialize)]
pub(super) struct InboundInput {
    method: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    users: Vec<User>,
    #[serde(default)]
    destinations: Vec<RelayDestinationInput>,
    #[serde(default)]
    managed: bool,
    network: Option<OneOrMany<NetworkInput>>,
    multiplex: Option<MultiplexInput>,
    #[serde(flatten)]
    extra: Unsupported,
}

impl InboundInput {
    pub(super) fn build(self, path: &str) -> DecodeResult<ShadowsocksInbound> {
        reject_extra(self.extra, path)?;
        if self.managed {
            return Err(invalid(format!("{path}.managed: SSM API is unavailable")));
        }
        let method = method(&self.method, path)?;
        let mode = if self.destinations.is_empty() {
            let users = self
                .users
                .into_iter()
                .map(|user| (user.name, user.password))
                .collect();
            Server::new(method, &self.password, users).map(Inbound::Server)
        } else {
            if !self.users.is_empty() {
                return Err(invalid(format!(
                    "{path}: users and destinations cannot both be configured"
                )));
            }
            let destinations = self
                .destinations
                .into_iter()
                .enumerate()
                .map(|(index, input)| input.build(&format!("{path}.destinations[{index}]")))
                .collect::<DecodeResult<_>>()?;
            Relay::new(method, &self.password, destinations).map(Inbound::Relay)
        }
        .map_err(|error| invalid(format!("{path}: {error}")))?;
        Ok(ShadowsocksInbound {
            mode,
            network: network_value(self.network),
            multiplex: multiplex(self.multiplex, path)?,
        })
    }
}

#[derive(Deserialize)]
struct RelayDestinationInput {
    name: Option<String>,
    #[serde(flatten)]
    server: ServerInput,
    password: String,
    #[serde(flatten)]
    extra: Unsupported,
}

impl RelayDestinationInput {
    fn build(self, path: &str) -> DecodeResult<RelayDestination> {
        reject_extra(self.extra, path)?;
        Ok(RelayDestination {
            name: self.name.filter(|name| !name.is_empty()),
            target: self.server.destination(path, None)?,
            password: self.password,
        })
    }
}

#[derive(Deserialize)]
pub(super) struct OutboundInput {
    #[serde(flatten)]
    server: ServerInput,
    method: String,
    #[serde(default)]
    password: String,
    network: Option<OneOrMany<NetworkInput>>,
    plugin: Option<String>,
    plugin_opts: Option<String>,
    udp_over_tcp: Option<UdpOverTcpInput>,
    multiplex: Option<MultiplexInput>,
    #[serde(flatten)]
    extra: Unsupported,
}

impl OutboundInput {
    pub(super) fn build(self, path: &str) -> DecodeResult<OutboundKind> {
        reject_extra(self.extra, path)?;
        let method = method(&self.method, path)?;
        let keys = ClientKeys::new(method, &self.password)
            .map_err(|error| invalid(format!("{path}.password: {error}")))?;
        let plugin = self
            .plugin
            .filter(|plugin| !plugin.is_empty())
            .map(|plugin| {
                ShadowsocksPlugin::parse(
                    &plugin,
                    self.plugin_opts.as_deref().unwrap_or_default(),
                    path,
                )
            })
            .transpose()?;
        let udp_over_tcp = self
            .udp_over_tcp
            .map(|options| options.build(path))
            .transpose()?
            .flatten();
        let multiplex = multiplex(self.multiplex, path)?;
        if udp_over_tcp.is_some() && multiplex.is_some() {
            return Err(invalid(format!(
                "{path}: multiplex and udp_over_tcp cannot both be enabled"
            )));
        }
        Ok(OutboundKind::Shadowsocks {
            server: self.server.destination(path, None)?,
            options: Box::new(ShadowsocksOutbound {
                keys,
                plugin,
                network: network_value(self.network),
                udp_over_tcp,
                multiplex,
            }),
        })
    }
}

fn method(value: &str, path: &str) -> DecodeResult<Method> {
    value
        .parse()
        .map_err(|error| invalid(format!("{path}.method: {error}")))
}

fn multiplex(
    options: Option<MultiplexInput>,
    path: &str,
) -> DecodeResult<Option<cheese_multiplex::Options>> {
    Ok(options
        .map(|options| options.build(path))
        .transpose()?
        .flatten())
}
