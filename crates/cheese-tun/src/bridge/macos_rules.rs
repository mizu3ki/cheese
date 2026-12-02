use std::{
    fmt::Write as _,
    io::{self, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    process::{Command, Stdio},
    sync::Mutex,
};

use cheese_platform::{InstalledRoutes, network::Snapshot};
use ipnet::IpNet;
use routex::{Route, RouteSock};

use super::Options;

pub(super) struct Kernel {
    anchor: String,
    token: Option<u64>,
    _forwarding: Forwarding,
    _routes: InstalledRoutes,
}

impl Kernel {
    pub(super) fn install(
        config: &Options,
        instance: u32,
        name: &str,
        guest: [IpAddr; 2],
    ) -> io::Result<Self> {
        let rules = rules(config, name, guest)?;
        let routes = InstalledRoutes::install(name, guest.into_iter().map(IpNet::from))?;
        let mut guard = Self {
            anchor: format!("com.apple/cheese-{}-{instance}", std::process::id()),
            token: None,
            _forwarding: Forwarding::enable()?,
            _routes: routes,
        };
        let output = pfctl(&["-E"], None)?;
        let token = output
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find_map(|(label, token)| {
                (label.trim() == "Token")
                    .then(|| token.trim().parse().ok())
                    .flatten()
            })
            .ok_or_else(|| io::Error::other("PF did not return an enable token"))?;
        guard.token = Some(token);
        pfctl(&["-a", &guard.anchor, "-f", "-"], Some(&rules))?;
        Ok(guard)
    }
}

impl Drop for Kernel {
    fn drop(&mut self) {
        if let Some(token) = self.token {
            if let Err(error) = pfctl(&["-a", &self.anchor, "-f", "-"], Some("")) {
                tracing::warn!(%error, "remove bridge PF anchor");
            }
            if let Err(error) = pfctl(&["-X", &token.to_string()], None) {
                tracing::warn!(%error, "release bridge PF reference");
            }
        }
    }
}

fn rules(config: &Options, tun: &str, guest: [IpAddr; 2]) -> io::Result<String> {
    let snapshot = Snapshot::read(false)?;
    let mut routes = RouteSock::new()?;
    let mut translations = String::new();
    let mut filters = String::new();
    let tun = interface_name(tun)?;
    for port in guest {
        let ipv6 = port.is_ipv6();
        let interface = if let Some(name) = &config.interface {
            snapshot
                .interfaces
                .iter()
                .find(|interface| interface.name == *name)
        } else {
            snapshot.default_interface(ipv6)
        };
        let Some(interface) = interface else { continue };
        let name = interface_name(&interface.name)?;
        let family = if ipv6 { "inet6" } else { "inet" };
        let ip = if ipv6 {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        };
        let query = Route::new(ip, 0).ifscope(interface.index);
        let gw = routes
            .get(&query)
            .ok()
            .or_else(|| {
                routes
                    .get(&Route::new(ip, 0))
                    .ok()
                    .filter(|route| route.ifindex == Some(interface.index))
            })
            .and_then(|route| route.gateway);
        let route = gw.map_or_else(|| name.to_owned(), |gateway| format!("({name} {gateway})"));
        let tag = format!("cheese-{tun}");
        writeln!(
            translations,
            "nat on {name} {family} from {port} to any -> ({name})"
        )
        .unwrap();
        writeln!(
            filters,
            "pass in on {tun} route-to {route} {family} from {port} to any tag {tag} no state"
        )
        .unwrap();
        writeln!(
            filters,
            "pass out on {name} reply-to ({tun} {port}) {family} tagged {tag} keep state"
        )
        .unwrap();
    }
    if filters.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NetworkUnreachable,
            "no bridge egress interface",
        ));
    }
    translations.push_str(&filters);
    Ok(translations)
}

fn interface_name(name: &str) -> io::Result<&str> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid PF interface name",
        ));
    }
    Ok(name)
}

fn pfctl(args: &[&str], rules: Option<&str>) -> io::Result<String> {
    let mut child = Command::new("/sbin/pfctl")
        .args(args)
        .stdin(if rules.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(rules) = rules {
        child.stdin.take().unwrap().write_all(rules.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(io::Error::other(
            String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        ));
    }
    Ok(format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    ))
}

type Previous = Vec<(&'static str, String)>;
static FORWARDING: Mutex<(usize, Previous)> = Mutex::new((0, Vec::new()));

struct Forwarding;
impl Forwarding {
    fn enable() -> io::Result<Self> {
        let mut state = FORWARDING.lock().unwrap();
        if state.0 == 0 {
            for key in ["net.inet.ip.forwarding", "net.inet6.ip6.forwarding"] {
                let previous = Command::new("/usr/sbin/sysctl").args(["-n", key]).output();
                let result = previous.and_then(|previous| {
                    if !previous.status.success() {
                        return Err(io::Error::other(format!("read {key}")));
                    }
                    let previous = String::from_utf8_lossy(&previous.stdout).trim().to_owned();
                    if previous != "1" {
                        write_sysctl(key, "1")?;
                        state.1.push((key, previous));
                    }
                    Ok(())
                });
                if let Err(error) = result {
                    restore(&mut state.1);
                    return Err(error);
                }
            }
        }
        state.0 += 1;
        Ok(Self)
    }
}

impl Drop for Forwarding {
    fn drop(&mut self) {
        let mut state = FORWARDING.lock().unwrap();
        state.0 -= 1;
        if state.0 == 0 {
            restore(&mut state.1);
        }
    }
}

fn restore(previous: &mut Previous) {
    for (key, value) in previous.drain(..).rev() {
        if let Err(error) = write_sysctl(key, &value) {
            tracing::warn!(%error, key, "restore macOS packet forwarding");
        }
    }
}

fn write_sysctl(key: &str, value: &str) -> io::Result<()> {
    let output = Command::new("/usr/sbin/sysctl")
        .args(["-w", &format!("{key}={value}")])
        .output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(
            String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        ))
    }
}
