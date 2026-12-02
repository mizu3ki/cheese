use std::{io, net::SocketAddr, time::Duration};

/// Interface selection policy for outbounds that may use multiple networks.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Strategy {
    /// Use the default interface, or explicitly selected network types.
    #[default]
    Default,
    /// Race usable interfaces.
    Hybrid,
    /// Prefer configured interfaces before trying the remaining networks.
    Fallback,
}

pub use cheese_platform::network::InterfaceType;

/// Runtime interface selection and delayed fallback configuration.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Selection {
    /// Policy for ordering and racing interfaces.
    pub strategy: Strategy,
    /// Eligible primary network types. An empty list selects by the strategy.
    pub primary: Vec<InterfaceType>,
    /// Eligible secondary network types for the fallback strategy.
    pub fallback: Vec<InterfaceType>,
    /// Time to wait before racing fallback interfaces.
    pub delay: Option<Duration>,
}

impl Selection {
    pub(super) fn candidates(
        &self,
        peer: SocketAddr,
        egress: Option<&cheese_platform::Egress>,
    ) -> io::Result<Vec<(String, Duration)>> {
        let snapshot = cheese_platform::network::Snapshot::read(false)?;
        let mut available = snapshot
            .interfaces
            .iter()
            .filter(|interface| interface.up && interface.loopback == peer.ip().is_loopback())
            .filter(|interface| {
                egress.is_none_or(|egress| !egress.is_capture_interface(interface.index))
            })
            .filter(|interface| {
                interface
                    .addresses
                    .iter()
                    .any(|address| address.addr().is_ipv4() == peer.is_ipv4())
            })
            .map(|interface| (interface.name.clone(), interface.kind))
            .collect::<Vec<_>>();
        available.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        let primary: Vec<_> = if !self.primary.is_empty() {
            available
                .iter()
                .filter(|(_, kind)| self.primary.contains(kind))
                .map(|(name, _)| name.clone())
                .collect()
        } else if self.strategy == Strategy::Hybrid || peer.ip().is_loopback() {
            available.iter().map(|(name, _)| name.clone()).collect()
        } else {
            let default = snapshot
                .default_interface(peer.is_ipv6())
                .map(|interface| &interface.name);
            available
                .iter()
                .filter(|(name, _)| default.is_none_or(|default| name == default))
                .map(|(name, _)| name.clone())
                .collect()
        };
        let fallback_delay = if primary.is_empty() {
            Duration::ZERO
        } else {
            self.delay.unwrap_or(Duration::from_millis(300))
        };
        let mut candidates = Vec::new();
        available.retain(|(name, _)| !primary.contains(name));
        candidates.extend(primary.into_iter().map(|name| (name, Duration::ZERO)));
        if self.strategy == Strategy::Fallback {
            candidates.extend(
                available
                    .into_iter()
                    .filter(|(_, kind)| self.fallback.is_empty() || self.fallback.contains(kind))
                    .map(|(name, _)| (name, fallback_delay)),
            );
        }
        if candidates.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no interface matches the outbound network selection",
            ));
        }
        Ok(candidates)
    }
}
