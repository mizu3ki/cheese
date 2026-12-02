use std::{
    net::{Ipv4Addr, Ipv6Addr},
    path::PathBuf,
    time::Duration,
};

use cheese_transport::socket::Options;
use serde::Deserialize;

use super::{DecodeResult, invalid};

#[derive(Default, Deserialize)]
pub(in crate::config) struct SocketInput {
    bind_interface: Option<String>,
    routing_mark: Option<Mark>,
    reuse_addr: Option<bool>,
    netns: Option<PathBuf>,
    disable_tcp_keep_alive: Option<bool>,
    tcp_keep_alive: Option<String>,
    tcp_keep_alive_interval: Option<String>,
    tcp_fast_open: Option<bool>,
    tcp_multi_path: Option<bool>,
    udp_fragment: Option<bool>,
}

#[derive(Deserialize)]
#[serde(untagged)]
pub(in crate::config) enum Mark {
    Number(u32),
    Text(String),
}

impl Mark {
    pub(in crate::config) fn build(self, field: &str) -> DecodeResult<Option<u32>> {
        let mark = match self {
            Self::Number(mark) => mark,
            Self::Text(text) => {
                let result = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
                    Some(hex) => u32::from_str_radix(hex, 16),
                    None => text.parse(),
                };
                result.map_err(|_| invalid(format!("{field}: expected a 32-bit mark")))?
            }
        };
        Ok((mark != 0).then_some(mark))
    }
}

impl SocketInput {
    pub(in crate::config) fn build(self, path: &str) -> DecodeResult<Options> {
        let mark = self
            .routing_mark
            .map(|mark| mark.build(&format!("{path}.routing_mark")))
            .transpose()?
            .flatten();
        Ok(Options {
            interface: crate::config::input::present(self.bind_interface),
            routing_mark: mark,
            reuse_address: self.reuse_addr.unwrap_or(false),
            namespace: self.netns.filter(|path| !path.as_os_str().is_empty()),
            disable_tcp_keep_alive: self.disable_tcp_keep_alive.unwrap_or(false),
            tcp_keep_alive: duration(self.tcp_keep_alive.as_deref(), path, "tcp_keep_alive")?,
            tcp_keep_alive_interval: duration(
                self.tcp_keep_alive_interval.as_deref(),
                path,
                "tcp_keep_alive_interval",
            )?,
            tcp_fast_open: self.tcp_fast_open.unwrap_or(false),
            tcp_multi_path: self.tcp_multi_path.unwrap_or(false),
            udp_fragment: self.udp_fragment,
            ..Options::default()
        })
    }
}

#[derive(Default, Deserialize)]
pub(in crate::config) struct DialInput {
    inet4_bind_address: Option<Ipv4Addr>,
    inet6_bind_address: Option<Ipv6Addr>,
    bind_address_no_port: Option<bool>,
    connect_timeout: Option<String>,
    protect_path: Option<PathBuf>,
    network_strategy: Option<NetworkStrategy>,
    network_type: Option<crate::config::input::OneOrMany<NetworkType>>,
    fallback_network_type: Option<crate::config::input::OneOrMany<NetworkType>>,
    fallback_delay: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
pub(in crate::config) enum NetworkStrategy {
    Default,
    Hybrid,
    Fallback,
}

impl From<NetworkStrategy> for cheese_transport::socket::Strategy {
    fn from(value: NetworkStrategy) -> Self {
        match value {
            NetworkStrategy::Default => Self::Default,
            NetworkStrategy::Hybrid => Self::Hybrid,
            NetworkStrategy::Fallback => Self::Fallback,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
pub(in crate::config) enum NetworkType {
    Wifi,
    Ethernet,
    Cellular,
    Other,
}

impl From<NetworkType> for cheese_transport::socket::InterfaceType {
    fn from(value: NetworkType) -> Self {
        match value {
            NetworkType::Wifi => Self::Wifi,
            NetworkType::Ethernet => Self::Ethernet,
            NetworkType::Cellular => Self::Cellular,
            NetworkType::Other => Self::Other,
        }
    }
}

impl DialInput {
    pub(in crate::config) fn build(
        self,
        common: SocketInput,
        path: &str,
    ) -> DecodeResult<(Options, Option<Duration>)> {
        let mut socket = common.build(path)?;
        socket.inet4_bind_address = self.inet4_bind_address;
        socket.inet6_bind_address = self.inet6_bind_address;
        socket.protect_path = self
            .protect_path
            .filter(|path| !path.as_os_str().is_empty());
        socket.bind_address_no_port = self.bind_address_no_port.unwrap_or(false);
        use crate::config::input::OneOrMany;
        socket.fallback_delay = duration(self.fallback_delay.as_deref(), path, "fallback_delay")?;
        let primary = OneOrMany::into_vec(self.network_type);
        let fallback = OneOrMany::into_vec(self.fallback_network_type);
        if self.network_strategy.is_some() || !primary.is_empty() || !fallback.is_empty() {
            if socket.interface.is_some()
                || socket.inet4_bind_address.is_some()
                || socket.inet6_bind_address.is_some()
                || socket.tcp_fast_open
                || socket.namespace.is_some()
            {
                return Err(invalid(format!(
                    "{path}.network_strategy: conflicts with explicit socket binding"
                )));
            }
            let strategy = match self.network_strategy {
                Some(strategy) => strategy.into(),
                None if !fallback.is_empty() => cheese_transport::socket::Strategy::Fallback,
                None => cheese_transport::socket::Strategy::Default,
            };
            socket.network = Some(cheese_transport::socket::Selection {
                strategy,
                primary: primary.into_iter().map(Into::into).collect(),
                fallback: fallback.into_iter().map(Into::into).collect(),
                delay: socket.fallback_delay,
            });
        }
        Ok((
            socket,
            duration(self.connect_timeout.as_deref(), path, "connect_timeout")?,
        ))
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum UdpTimeout {
    Seconds(u64),
    Text(String),
}

impl UdpTimeout {
    pub(super) fn build(self, path: &str) -> DecodeResult<Option<Duration>> {
        match self {
            Self::Seconds(seconds) => Ok((seconds != 0).then(|| Duration::from_secs(seconds))),
            Self::Text(text) => duration(Some(&text), path, "udp_timeout"),
        }
    }
}

pub(in crate::config) fn duration(
    value: Option<&str>,
    path: &str,
    field: &str,
) -> DecodeResult<Option<Duration>> {
    value
        .filter(|value| !value.is_empty())
        .map(|value| {
            crate::config::parse_duration(value)
                .ok_or_else(|| invalid(format!("{path}.{field}: invalid duration")))
        })
        .transpose()
        .map(|value| value.filter(|duration| !duration.is_zero()))
}
