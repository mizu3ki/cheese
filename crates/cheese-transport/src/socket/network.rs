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

/// Type of physical network interface available to a dialer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InterfaceType {
    /// Wireless local network.
    Wifi,
    /// Mobile network.
    Cellular,
    /// Wired local network.
    Ethernet,
    /// Any other interface, including loopback when dialing loopback.
    Other,
}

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
    pub(super) fn candidates(&self, peer: SocketAddr) -> io::Result<Vec<(String, Duration)>> {
        let mut available = interfaces(peer)?;
        let primary: Vec<_> = if !self.primary.is_empty() {
            available
                .iter()
                .filter(|(_, kind)| self.primary.contains(kind))
                .map(|(name, _)| name.clone())
                .collect()
        } else if self.strategy == Strategy::Hybrid || peer.ip().is_loopback() {
            available.iter().map(|(name, _)| name.clone()).collect()
        } else {
            let default = default_interface(peer);
            available
                .iter()
                .filter(|(name, _)| default.as_ref().is_none_or(|default| name == default))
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

#[cfg(unix)]
fn interfaces(peer: SocketAddr) -> io::Result<Vec<(String, InterfaceType)>> {
    use nix::net::if_::InterfaceFlags;
    let mut candidates = Vec::new();
    for entry in nix::ifaddrs::getifaddrs()? {
        if !entry.flags.contains(InterfaceFlags::IFF_UP)
            || entry.flags.contains(InterfaceFlags::IFF_LOOPBACK) != peer.ip().is_loopback()
        {
            continue;
        }
        let Some(address) = entry.address else {
            continue;
        };
        if (peer.is_ipv4() && address.as_sockaddr_in().is_none())
            || (peer.is_ipv6() && address.as_sockaddr_in6().is_none())
            || candidates
                .iter()
                .any(|(name, _)| *name == entry.interface_name)
        {
            continue;
        }
        let kind = classify(&entry.interface_name);
        candidates.push((entry.interface_name, kind));
    }
    candidates.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    Ok(candidates)
}

#[cfg(not(unix))]
fn interfaces(_: SocketAddr) -> io::Result<Vec<(String, InterfaceType)>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "interface selection is unavailable on this platform",
    ))
}

#[cfg(target_os = "linux")]
fn classify(name: &str) -> InterfaceType {
    let path = std::path::Path::new("/sys/class/net").join(name);
    if path.join("wireless").exists() || path.join("phy80211").exists() || name.starts_with("wl") {
        InterfaceType::Wifi
    } else if ["wwan", "rmnet", "ccmni"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
    {
        InterfaceType::Cellular
    } else if path.join("device").exists()
        && std::fs::read_to_string(path.join("type")).is_ok_and(|kind| kind.trim() == "1")
        || name.starts_with("eth")
        || name.starts_with("en")
    {
        InterfaceType::Ethernet
    } else {
        InterfaceType::Other
    }
}

#[cfg(target_os = "macos")]
fn classify(name: &str) -> InterfaceType {
    let ports = std::process::Command::new("/usr/sbin/networksetup")
        .arg("-listallhardwareports")
        .output()
        .ok();
    let mut label = "";
    if let Some(ports) = ports {
        let output = String::from_utf8_lossy(&ports.stdout);
        for line in output.lines() {
            if let Some(port) = line.strip_prefix("Hardware Port: ") {
                label = port;
            }
            if line.strip_prefix("Device: ") == Some(name) {
                return match label {
                    "Wi-Fi" | "AirPort" => InterfaceType::Wifi,
                    "iPhone USB" => InterfaceType::Cellular,
                    label if label.contains("Ethernet") || label.contains("LAN") => {
                        InterfaceType::Ethernet
                    }
                    _ => InterfaceType::Other,
                };
            }
        }
    }
    InterfaceType::Other
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn classify(_: &str) -> InterfaceType {
    InterfaceType::Other
}

#[cfg(target_os = "linux")]
fn default_interface(peer: SocketAddr) -> Option<String> {
    if peer.is_ipv4() {
        std::fs::read_to_string("/proc/net/route")
            .ok()?
            .lines()
            .skip(1)
            .filter_map(|line| {
                let mut fields = line.split_whitespace();
                let device = fields.next()?;
                let destination = fields.next()?;
                let metric = fields.nth(4)?.parse::<u32>().ok()?;
                (destination == "00000000").then_some((device.to_owned(), metric))
            })
            .min_by_key(|(_, metric)| *metric)
            .map(|(device, _)| device)
    } else {
        std::fs::read_to_string("/proc/net/ipv6_route")
            .ok()?
            .lines()
            .filter_map(|line| {
                let fields: Vec<_> = line.split_whitespace().collect();
                (fields.len() == 10
                    && fields[0] == "00000000000000000000000000000000"
                    && fields[1] == "00"
                    && fields[9] != "lo")
                    .then(|| {
                        (
                            fields[9].to_owned(),
                            u32::from_str_radix(fields[5], 16).unwrap_or(u32::MAX),
                        )
                    })
            })
            .min_by_key(|(_, metric)| *metric)
            .map(|(device, _)| device)
    }
}

#[cfg(target_os = "macos")]
fn default_interface(peer: SocketAddr) -> Option<String> {
    let family = if peer.is_ipv4() { "-inet" } else { "-inet6" };
    let route = std::process::Command::new("/sbin/route")
        .args(["-n", "get", family, "default"])
        .output()
        .ok()?;
    String::from_utf8_lossy(&route.stdout)
        .lines()
        .find_map(|line| line.trim().strip_prefix("interface: ").map(str::to_owned))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn default_interface(_: SocketAddr) -> Option<String> {
    None
}
