use std::{io, net::IpAddr, time::Duration};

use hickory_proto::{
    op::Edns,
    rr::rdata::opt::{ClientSubnet, EdnsCode, EdnsOption},
};
use ipnet::IpNet;

use crate::{Message, Strategy};

/// How an exchange changes the outgoing EDNS client subnet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Subnet {
    /// Replace the subnet with this prefix.
    Set(IpNet),
    /// Remove any subnet from the outgoing query.
    Remove,
}

impl Subnet {
    /// Parses an address or prefix as an EDNS client subnet.
    pub fn parse(text: &str) -> io::Result<Self> {
        text.parse::<IpNet>()
            .or_else(|_| text.parse::<IpAddr>().map(IpNet::from))
            .map(|prefix| Self::Set(prefix.trunc()))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid client_subnet"))
    }
}

/// Query policy applied after picking an upstream.
#[derive(Clone, Copy, Debug, Default)]
pub struct ExchangeOptions {
    /// Selects the address family for DNS queries and HTTPS address hints.
    pub strategy: Option<Strategy>,
    /// Bypasses cached responses and request coalescing.
    pub disable_cache: bool,
    /// Requires a fresh result even if optimistic caching is enabled.
    pub disable_optimistic_cache: bool,
    /// Overrides record TTLs in the response, in seconds.
    pub rewrite_ttl: Option<u32>,
    /// Overrides the timeout for one exchange.
    pub timeout: Option<Duration>,
    /// Overrides the EDNS client subnet policy.
    pub client_subnet: Option<Subnet>,
}

impl ExchangeOptions {
    /// Applies supplied options over inherited defaults.
    pub fn overlay(self, options: Self) -> Self {
        Self {
            strategy: options.strategy.or(self.strategy),
            disable_cache: self.disable_cache || options.disable_cache,
            disable_optimistic_cache: self.disable_optimistic_cache
                || options.disable_optimistic_cache,
            rewrite_ttl: options.rewrite_ttl.or(self.rewrite_ttl),
            timeout: options.timeout.or(self.timeout),
            client_subnet: options.client_subnet.or(self.client_subnet),
        }
    }

    pub(crate) fn prepare(self, query: &Message) -> Message {
        let mut query = query.clone();
        if let Some(subnet) = self.client_subnet {
            if let Some(edns) = &mut query.edns {
                edns.options_mut().remove(EdnsCode::Subnet);
            }
            if let Subnet::Set(prefix) = subnet {
                query
                    .edns
                    .get_or_insert_with(Edns::new)
                    .options_mut()
                    .insert(EdnsOption::Subnet(ClientSubnet::new(
                        prefix.addr(),
                        prefix.prefix_len(),
                        0,
                    )));
            }
        }
        query
    }
}

pub(crate) fn client_subnet(query: &Message) -> Option<IpNet> {
    let edns = query.edns.as_ref()?;
    let (_, option) = edns
        .options()
        .options
        .iter()
        .find(|(key, _)| *key == EdnsCode::Subnet)?;
    let EdnsOption::Subnet(subnet) = option else {
        return None;
    };
    IpNet::new(subnet.addr(), subnet.source_prefix()).ok()
}
