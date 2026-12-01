/// Network reported by the connection or DNS request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Network {
    Tcp,
    Udp,
    Icmp,
    Other(String),
}

impl Network {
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
    A,
    Ns,
    Cname,
    Soa,
    Ptr,
    Mx,
    Txt,
    Aaaa,
    Srv,
    Svcb,
    Https,
    Any,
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

    pub fn from_name(name: &str) -> Option<Self> {
        let names = super::dns_types::RECORD_TYPES;
        names
            .binary_search_by_key(&name, |(name, _)| *name)
            .ok()
            .map(|index| Self::from(names[index].1))
    }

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
