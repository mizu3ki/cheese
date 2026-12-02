/// Network reported by the connection or DNS request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Network {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
    /// ICMP.
    Icmp,
    /// Another network name, preserved as provided.
    Other(String),
}

impl Network {
    /// Returns the configuration name for this network.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Icmp => "icmp",
            Self::Other(name) => name,
        }
    }
}

impl From<&str> for Network {
    fn from(name: &str) -> Self {
        match name {
            "tcp" => Self::Tcp,
            "udp" => Self::Udp,
            "icmp" => Self::Icmp,
            name => Self::Other(name.to_owned()),
        }
    }
}

/// DNS question type with named variants for commonly used codes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DnsQueryType {
    /// IPv4 address record.
    A,
    /// Authoritative name server record.
    Ns,
    /// Canonical name alias record.
    Cname,
    /// Start of authority record.
    Soa,
    /// Domain name pointer record.
    Ptr,
    /// Mail exchanger record.
    Mx,
    /// Text record.
    Txt,
    /// IPv6 address record.
    Aaaa,
    /// Service location record.
    Srv,
    /// Service binding record.
    Svcb,
    /// HTTPS service binding record.
    Https,
    /// Wildcard query type.
    Any,
    /// A numeric type without a dedicated variant.
    Other(u16),
}

impl DnsQueryType {
    const NAMED: &[(Self, &str)] = &[
        (Self::A, "A"),
        (Self::Ns, "NS"),
        (Self::Cname, "CNAME"),
        (Self::Soa, "SOA"),
        (Self::Ptr, "PTR"),
        (Self::Mx, "MX"),
        (Self::Txt, "TXT"),
        (Self::Aaaa, "AAAA"),
        (Self::Srv, "SRV"),
        (Self::Svcb, "SVCB"),
        (Self::Https, "HTTPS"),
        (Self::Any, "ANY"),
    ];

    /// Looks up a case-sensitive DNS record type mnemonic.
    /// Known numeric types without a dedicated variant become [`Self::Other`].
    pub fn from_name(name: &str) -> Option<Self> {
        let names = super::dns_types::RECORD_TYPES;
        names
            .binary_search_by_key(&name, |(name, _)| *name)
            .ok()
            .map(|index| Self::from(names[index].1))
    }

    /// Returns the numeric DNS wire code.
    pub const fn code(self) -> u16 {
        match self {
            Self::A => 1,
            Self::Ns => 2,
            Self::Cname => 5,
            Self::Soa => 6,
            Self::Ptr => 12,
            Self::Mx => 15,
            Self::Txt => 16,
            Self::Aaaa => 28,
            Self::Srv => 33,
            Self::Svcb => 64,
            Self::Https => 65,
            Self::Any => 255,
            Self::Other(code) => code,
        }
    }
}

impl From<u16> for DnsQueryType {
    fn from(code: u16) -> Self {
        Self::NAMED
            .iter()
            .map(|(kind, _)| *kind)
            .find(|kind| kind.code() == code)
            .unwrap_or(Self::Other(code))
    }
}
