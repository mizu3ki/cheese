//! Network interface and wireless connection snapshots.

use std::{
    collections::BTreeMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use getifaddrs::{InterfaceFlags, getifaddrs};
use ipnet::IpNet;

use super::default_route;

/// General category of a platform network interface.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InterfaceType {
    /// Wireless local network.
    Wifi,
    /// Mobile network.
    Cellular,
    /// Wired local network.
    Ethernet,
    /// A loopback, virtual, or unclassified interface.
    Other,
}

/// A currently available network interface.
pub struct Interface {
    /// System name or Windows friendly name.
    pub name: String,
    /// Index used for socket binding and routing.
    pub index: u32,
    /// General interface category.
    pub kind: InterfaceType,
    /// Configured host addresses and prefix lengths.
    pub addresses: Vec<IpNet>,
    /// Whether the interface is currently up.
    pub up: bool,
    /// Whether this is a system loopback link.
    pub loopback: bool,
    /// Whether the interface advertises multicast support.
    pub multicast: bool,
    /// Link-layer address, when available.
    pub mac: Option<[u8; 6]>,
}

/// Wireless network identity as reported by the operating system.
#[derive(Default)]
pub struct Wifi {
    /// Service set identifier.
    pub ssid: Option<String>,
    /// Wireless access point address in canonical form.
    pub bssid: Option<String>,
}

/// Current host interfaces, routes, and connection identity.
#[derive(Default)]
pub struct Snapshot {
    /// Current network interfaces.
    pub interfaces: Vec<Interface>,
    /// Default interface indexes by IPv4 and IPv6.
    pub default_indexes: [Option<u32>; 2],
    /// Active wireless network identity.
    pub wifi: Wifi,
}

impl Snapshot {
    /// Reads the interfaces and default routes visible to the calling thread.
    pub fn read(read_wifi: bool) -> io::Result<Self> {
        let mut interfaces = BTreeMap::new();
        #[cfg(target_os = "macos")]
        let hardware_ports = macos_ports();
        for entry in getifaddrs()? {
            let Some(index) = entry.index else { continue };
            let interface = interfaces.entry(index).or_insert_with(|| Interface {
                #[cfg(target_os = "macos")]
                kind: hardware_ports
                    .get(&entry.name)
                    .copied()
                    .unwrap_or(InterfaceType::Other),
                #[cfg(target_os = "linux")]
                kind: classify(&entry.name),
                #[cfg(windows)]
                kind: windows::classify(index),
                #[cfg(not(windows))]
                name: entry.name,
                #[cfg(windows)]
                name: if entry.description.is_empty() {
                    entry.name
                } else {
                    entry.description
                },
                index,
                addresses: Vec::new(),
                up: entry.flags.contains(InterfaceFlags::UP),
                loopback: entry.flags.contains(InterfaceFlags::LOOPBACK),
                multicast: entry.flags.contains(InterfaceFlags::MULTICAST),
                mac: None,
            });
            interface.mac = interface.mac.or_else(|| entry.address.mac_addr());
            if let Some(ip) = entry.address.ip_addr() {
                let net = entry
                    .address
                    .netmask()
                    .and_then(|mask| IpNet::with_netmask(ip, mask).ok())
                    .unwrap_or_else(|| IpNet::from(ip));
                interface.addresses.push(net);
            }
        }
        let mut route = routex::RouteSock::new()?;
        let default_indexes =
            [Ipv4Addr::UNSPECIFIED.into(), Ipv6Addr::UNSPECIFIED.into()].map(|ip| {
                default_route(&mut route, ip)
                    .ok()
                    .flatten()
                    .and_then(|route| route.ifindex)
            });
        let wifi = if read_wifi {
            interfaces
                .values()
                .find(|interface| interface.up && interface.kind == InterfaceType::Wifi)
                .and_then(|interface| wifi(&interface.name))
                .unwrap_or_default()
        } else {
            Wifi::default()
        };
        Ok(Self {
            interfaces: interfaces.into_values().collect(),
            default_indexes,
            wifi,
        })
    }

    /// Returns the active default interface for this address family.
    pub fn default_interface(&self, ipv6: bool) -> Option<&Interface> {
        let index = self.default_indexes[usize::from(ipv6)]?;
        self.interfaces
            .iter()
            .find(|interface| interface.index == index)
    }

    /// Reports whether the address belongs to an active local interface.
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.interfaces.iter().any(|interface| {
            interface.up
                && interface
                    .addresses
                    .iter()
                    .any(|address| address.addr() == ip)
        })
    }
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

#[cfg(target_os = "linux")]
fn wifi(interface: &str) -> Option<Wifi> {
    let output = std::process::Command::new("iw")
        .args(["dev", interface, "link"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let output = String::from_utf8_lossy(&output.stdout);
    let mut wifi = Wifi::default();
    for line in output.lines().map(str::trim_start) {
        if let Some(name) = line.strip_prefix("SSID: ") {
            wifi.ssid = Some(name.to_owned());
        }
        if let Some(mac) = line
            .strip_prefix("Connected to ")
            .and_then(|rest| rest.split_whitespace().next())
        {
            wifi.bssid = Some(mac.to_ascii_lowercase());
        }
    }
    wifi.ssid.as_ref()?;
    Some(wifi)
}

#[cfg(target_os = "macos")]
fn macos_ports() -> BTreeMap<String, InterfaceType> {
    let mut interfaces = BTreeMap::new();
    if let Ok(output) = std::process::Command::new("/usr/sbin/networksetup")
        .arg("-listallhardwareports")
        .output()
    {
        let output = String::from_utf8_lossy(&output.stdout);
        let mut kind = InterfaceType::Other;
        for line in output.lines() {
            if let Some(port) = line.strip_prefix("Hardware Port: ") {
                kind = match port {
                    "Wi-Fi" | "AirPort" => InterfaceType::Wifi,
                    "iPhone USB" => InterfaceType::Cellular,
                    port if port.contains("Ethernet") || port.contains("LAN") => {
                        InterfaceType::Ethernet
                    }
                    _ => InterfaceType::Other,
                };
            }
            if let Some(name) = line.strip_prefix("Device: ") {
                interfaces.insert(name.to_owned(), kind);
            }
        }
    }
    interfaces
}

#[cfg(target_os = "macos")]
fn wifi(_: &str) -> Option<Wifi> {
    let output = std::process::Command::new("/usr/bin/wdutil")
        .arg("info")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let output = String::from_utf8_lossy(&output.stdout);
    let field = |key: &str| {
        output
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find_map(|(label, value)| (label.trim() == key).then(|| value.trim()))
            .filter(|value| !value.is_empty() && !value.starts_with('<'))
            .map(str::to_owned)
    };
    Some(Wifi {
        ssid: field("SSID"),
        bssid: field("BSSID").map(|address| address.to_ascii_lowercase()),
    })
}

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::wifi;
