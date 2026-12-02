use std::{io, net::SocketAddr, process::Command};

pub(super) struct SystemProxy {
    changes: Vec<Change>,
}

struct Change {
    tool: &'static str,
    undo: Vec<String>,
}

impl SystemProxy {
    pub fn enable(mut address: SocketAddr, socks: bool) -> io::Result<Self> {
        if address.ip().is_unspecified() {
            address.set_ip(if address.is_ipv4() {
                std::net::Ipv4Addr::LOCALHOST.into()
            } else {
                std::net::Ipv6Addr::LOCALHOST.into()
            });
        }
        let mut proxy = Self {
            changes: Vec::new(),
        };
        proxy.configure(address, socks)?;
        Ok(proxy)
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn change(&mut self, tool: &'static str, args: &[&str], undo: &[&str]) -> io::Result<()> {
        self.changes.push(Change {
            tool,
            undo: undo.iter().map(|arg| (*arg).to_owned()).collect(),
        });
        command(tool, args)?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn configure(&mut self, address: SocketAddr, socks: bool) -> io::Result<()> {
        let host = format!("'{}'", address.ip());
        let port = address.port().to_string();
        for scheme in ["http", "https"]
            .into_iter()
            .chain(socks.then_some("socks"))
        {
            let schema = format!("org.gnome.system.proxy.{scheme}");
            self.gsetting(&schema, "host", &host)?;
            self.gsetting(&schema, "port", &port)?;
        }
        self.gsetting("org.gnome.system.proxy.http", "enabled", "true")?;
        self.gsetting("org.gnome.system.proxy", "use-same-proxy", "false")?;
        self.gsetting("org.gnome.system.proxy", "mode", "'manual'")
    }

    #[cfg(target_os = "linux")]
    fn gsetting(&mut self, schema: &str, key: &str, value: &str) -> io::Result<()> {
        let previous = command("gsettings", &["get", schema, key])?;
        self.change(
            "gsettings",
            &["set", schema, key, value],
            &["set", schema, key, previous.trim()],
        )
    }

    #[cfg(target_os = "macos")]
    fn configure(&mut self, address: SocketAddr, socks: bool) -> io::Result<()> {
        let interface = command("/sbin/route", &["-n", "get", "default"])?;
        let interface = interface
            .lines()
            .find_map(|line| line.trim().strip_prefix("interface: "))
            .ok_or_else(|| io::Error::other("default interface unavailable"))?;
        let services = command("/usr/sbin/networksetup", &["-listnetworkserviceorder"])?;
        let mut service = None;
        let service = services
            .lines()
            .find_map(|line| {
                if line.starts_with("(Hardware Port: ") {
                    let device = line.rsplit_once(", Device: ")?.1.strip_suffix(')')?;
                    return (device == interface).then_some(service).flatten();
                }
                if let Some((index, name)) = line.split_once(") ")
                    && index
                        .strip_prefix('(')
                        .is_some_and(|index| index.parse::<u32>().is_ok())
                {
                    service = Some(name);
                }
                None
            })
            .ok_or_else(|| io::Error::other("default interface has no system proxy service"))?;
        let host = address.ip().to_string();
        let port = address.port().to_string();
        for scheme in ["webproxy", "securewebproxy"]
            .into_iter()
            .chain(socks.then_some("socksfirewallproxy"))
        {
            let tool = "/usr/sbin/networksetup";
            let get = format!("-get{scheme}");
            let set = format!("-set{scheme}");
            let toggle = format!("-set{scheme}state");
            let saved = command(tool, &[&get, service])?;
            let field = |label: &str| saved.lines().find_map(|line| line.strip_prefix(label));
            if field("Authenticated Proxy Enabled: ").is_some_and(|value| value != "0") {
                return Err(io::Error::other(
                    "existing system proxy requires authentication",
                ));
            }
            let state = if field("Enabled: ") == Some("Yes") {
                "on"
            } else {
                "off"
            };
            let old_host = field("Server: ").unwrap_or_default();
            let old_port = field("Port: ").unwrap_or("0");
            self.changes.push(Change {
                tool,
                undo: vec![toggle.clone(), service.into(), state.into()],
            });
            self.change(
                tool,
                &[&set, service, &host, &port],
                &[&set, service, old_host, old_port],
            )?;
            command(tool, &[&toggle, service, "on"])?;
        }
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn configure(&mut self, _: SocketAddr, _: bool) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "set_system_proxy is unavailable on this platform",
        ))
    }
}

impl Drop for SystemProxy {
    fn drop(&mut self) {
        for change in self.changes.drain(..).rev() {
            let args: Vec<_> = change.undo.iter().map(String::as_str).collect();
            if let Err(error) = command(change.tool, &args) {
                tracing::warn!(%error, "could not restore system proxy settings");
            }
        }
    }
}

fn command(tool: &str, args: &[&str]) -> io::Result<String> {
    let output = Command::new(tool).args(args).output()?;
    if output.status.success() {
        String::from_utf8(output.stdout).map_err(io::Error::other)
    } else {
        Err(io::Error::other(format!(
            "{tool}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}
