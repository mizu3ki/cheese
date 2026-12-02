use std::{collections::HashMap, io, net::IpAddr, path::PathBuf, sync::Arc};

use cheese_transport::{
    dns::{Protocol, SecureOptions},
    tcp::Destination,
};

use crate::{CachePolicy, ExchangeOptions, Strategy};

/// Builds the TLS settings of one secure upstream with the supplied clock.
pub type SecureFactory = Arc<
    dyn Fn(Option<Arc<dyn cheese_tls::TimeProvider>>) -> io::Result<SecureOptions> + Send + Sync,
>;

/// DNS settings supplied by the application after decoding its configuration.
pub struct Settings<'a> {
    /// Named DNS upstreams in configured order.
    pub servers: &'a [(String, DnsServer)],
    /// Default IP address-family strategy.
    pub strategy: Strategy,
    /// Tag selected when policy delegates to the default server.
    pub final_server: Option<&'a str>,
    /// Explicit resolver for outbound hostname lookups.
    pub default_resolver: Option<&'a DomainResolverConfig>,
    /// Whether to retain DNS answer names for later routing by address.
    pub reverse_mapping: bool,
    /// Whether to bypass response caching.
    pub disable_cache: bool,
    /// Maximum number of responses in the in-memory cache.
    pub cache_capacity: u64,
    /// TTL and expiration policy for cached responses.
    pub cache_policy: CachePolicy,
    /// Defaults for individual DNS exchanges.
    pub exchange: ExchangeOptions,
    /// Optional persistent storage settings.
    pub cache_file: Option<&'a CacheFile>,
    /// Lease files used to associate local peer addresses with names.
    pub dhcp_lease_files: &'a [PathBuf],
    /// Configured Linux stub DNS services.
    pub services: &'a [ResolvedConfig],
}

/// Settings shared by the persistent DNS, FakeIP and rejected-response caches.
pub struct CacheFile {
    /// Database path. The runtime uses its standard path if omitted.
    pub path: Option<PathBuf>,
    /// Namespace applied to stored cache entries.
    pub namespace: Vec<u8>,
    /// Configured cache identifier.
    pub id: String,
    /// Whether to persist DNS responses.
    pub store_dns: bool,
    /// Lifetime of a rejected response, when persistence is enabled.
    pub rdrc_timeout: Option<std::time::Duration>,
    /// Namespace for persisted FakeIP mappings, when enabled.
    pub fakeip_namespace: Option<String>,
}

/// Configuration for one named DNS upstream.
pub enum DnsServer {
    /// Platform or system DNS resolution with optional neighbor discovery.
    Local {
        /// Use the configured nameservers directly for address lookups.
        prefer_go: bool,
        /// Domains resolved from the local network neighbor table.
        neighbor_domain: Vec<String>,
        /// Optional outbound tag for queries.
        detour: Option<String>,
    },
    /// Synthetic address allocation backed by address pools.
    FakeIp {
        /// IPv4 address range.
        v4: Option<ipnet::IpNet>,
        /// IPv6 address range.
        v6: Option<ipnet::IpNet>,
    },
    /// DNS queries to a network endpoint.
    Remote(Box<RemoteDns>),
    /// File and inline address overrides.
    Hosts {
        /// Paths of hosts files.
        paths: Vec<PathBuf>,
        /// Inline host-to-address entries.
        predefined: HashMap<String, Vec<IpAddr>>,
    },
    /// DNS servers learned from a DHCP lease.
    Dhcp {
        /// Network interface used for DHCP discovery.
        interface: Option<String>,
        /// Optional outbound tag for queries.
        detour: Option<String>,
    },
    /// Multicast DNS.
    Mdns {
        /// Network interfaces used for multicast.
        interfaces: Vec<String>,
    },
    /// Forwarding to the servers learned through a resolved service.
    Resolved {
        /// Tag of the associated resolved service.
        service: String,
        /// Include resolvers configured for default routes.
        accept_default: bool,
    },
}

/// Address, socket options and protocol for a remote DNS upstream.
pub struct RemoteDns {
    /// DNS transport protocol.
    pub protocol: Protocol,
    /// Server address before bootstrap resolution.
    pub target: Destination,
    /// Optional outbound tag for DNS queries.
    pub detour: Option<String>,
    /// Resolver used for a hostname in the server address.
    pub bootstrap: Option<DomainResolverConfig>,
    /// Factory for TLS settings using the runtime clock.
    pub secure: Option<SecureFactory>,
    /// Socket settings for a direct connection.
    pub socket: cheese_transport::socket::Options,
    /// Timeout for opening a direct DNS connection.
    pub connect_timeout: Option<std::time::Duration>,
}

#[derive(Clone)]
/// Settings for a Linux systemd-resolved-compatible service.
pub struct ResolvedConfig {
    /// Service tag used in matching DNS queries.
    pub tag: String,
    /// Address serving the local DNS stub.
    pub address: std::net::SocketAddr,
}

/// Selects a configured DNS upstream and query options for a domain lookup.
#[derive(Clone, Debug)]
pub struct DomainResolverConfig {
    /// Tag of the DNS upstream to query.
    pub server: String,
    /// Optional IP address-family policy for host lookups.
    pub strategy: Option<Strategy>,
    /// Cache and TTL settings applied to the DNS exchange.
    pub exchange: crate::ExchangeOptions,
}
