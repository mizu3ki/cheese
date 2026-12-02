use std::{
    io,
    net::{IpAddr, SocketAddr},
};

use ipnet::IpNet;

/// DNS integration for a TUN interface.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DnsMode {
    /// Leave native DNS and traffic unchanged.
    #[default]
    Disabled,
    /// Register the TUN's DNS servers with the operating system.
    Native,
    /// Register the DNS servers and intercept DNS sent to routed destinations.
    Hijack,
}

/// Native DNS configuration and inbound DNS classification.
#[derive(Clone, Debug, Default)]
pub struct Dns {
    /// How the interface handles DNS.
    pub mode: DnsMode,
    /// Explicit DNS server addresses. Empty derives an address per interface family.
    pub addresses: Vec<IpAddr>,
}

impl Dns {
    /// Selects one synthetic DNS server address per configured address family.
    pub fn servers(&self, addresses: &[IpNet]) -> Vec<IpAddr> {
        if self.mode == DnsMode::Disabled {
            return Vec::new();
        }
        if !self.addresses.is_empty() {
            return self.addresses.clone();
        }
        [true, false]
            .into_iter()
            .filter_map(|ipv4| {
                let address = addresses
                    .iter()
                    .find(|address| address.addr().is_ipv4() == ipv4)?;
                let next = match address.addr() {
                    IpAddr::V4(ip) => IpAddr::V4(ip.to_bits().checked_add(1)?.into()),
                    IpAddr::V6(ip) => IpAddr::V6(ip.to_bits().checked_add(1)?.into()),
                };
                address.contains(&next).then_some(next)
            })
            .collect()
    }

    /// Reports whether DNS for this original destination should be sent to the engine.
    pub fn intercepts(&self, interface_addresses: &[IpNet], destination: SocketAddr) -> bool {
        if destination.port() != 53 || self.mode == DnsMode::Disabled || !self.addresses.is_empty()
        {
            return false;
        }
        self.mode == DnsMode::Hijack
            || self
                .servers(interface_addresses)
                .contains(&destination.ip())
    }
}

pub(super) struct NativeDns {
    #[cfg(not(windows))]
    interface: String,
    #[cfg(target_os = "linux")]
    active: bool,
}

impl NativeDns {
    pub(super) fn install(
        interface: &str,
        device: &tun_rs::AsyncDevice,
        servers: &[IpAddr],
        namespaced: bool,
    ) -> io::Result<Option<Self>> {
        if namespaced || servers.is_empty() {
            return Ok(None);
        }
        Self::configure(interface, device, servers).map(Some)
    }

    #[cfg(target_os = "linux")]
    fn configure(interface: &str, _: &tun_rs::AsyncDevice, servers: &[IpAddr]) -> io::Result<Self> {
        let mut guard = Self {
            interface: interface.into(),
            active: false,
        };
        if !std::process::Command::new("resolvectl")
            .arg("status")
            .output()
            .is_ok_and(|output| output.status.success())
        {
            return Ok(guard);
        }
        let mut command = std::process::Command::new("resolvectl");
        command
            .args(["dns", interface])
            .args(servers.iter().map(ToString::to_string));
        match command.output() {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(guard),
            result => command_result(result?)?,
        }
        guard.active = true;
        command_result(
            std::process::Command::new("resolvectl")
                .args(["domain", interface, "~."])
                .output()?,
        )?;
        Ok(guard)
    }

    #[cfg(target_os = "macos")]
    fn configure(interface: &str, _: &tun_rs::AsyncDevice, servers: &[IpAddr]) -> io::Result<Self> {
        let addresses = servers
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        let interface = format!("State:/Network/Service/cheese-{interface}/DNS");
        scutil(&format!(
            "d.init\nd.add ServerAddresses * {addresses}\nd.add SupplementalMatchDomains * \"\"\nd.add SearchOrder # 1\nset {interface}\n"
        ))?;
        Ok(Self { interface })
    }

    #[cfg(windows)]
    fn configure(_: &str, device: &tun_rs::AsyncDevice, servers: &[IpAddr]) -> io::Result<Self> {
        for ipv4 in [true, false] {
            let addresses: Vec<_> = servers
                .iter()
                .copied()
                .filter(|address| address.is_ipv4() == ipv4)
                .collect();
            if !addresses.is_empty() {
                device.set_dns_servers(&addresses)?;
            }
        }
        Ok(Self {})
    }
}

#[cfg(target_os = "linux")]
impl Drop for NativeDns {
    fn drop(&mut self) {
        if self.active
            && let Err(error) = std::process::Command::new("resolvectl")
                .args(["revert", &self.interface])
                .output()
                .and_then(command_result)
        {
            tracing::warn!(%error, "restore systemd-resolved configuration");
        }
    }
}

#[cfg(target_os = "macos")]
impl Drop for NativeDns {
    fn drop(&mut self) {
        if let Err(error) = scutil(&format!("remove {}\n", self.interface)) {
            tracing::warn!(%error, "remove system DNS configuration");
        }
    }
}

#[cfg(target_os = "macos")]
fn scutil(input: &str) -> io::Result<()> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut child = Command::new("/usr/sbin/scutil")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child.stdin.take().unwrap().write_all(input.as_bytes())?;
    command_result(child.wait_with_output()?)
}

#[cfg(not(windows))]
fn command_result(output: std::process::Output) -> io::Result<()> {
    if output.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(
            String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        ))
    }
}
