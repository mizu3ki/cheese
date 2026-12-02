use std::{io, net::IpAddr, sync::Mutex};

use cheese_platform::network::{Interface, Snapshot};

use super::{Options, runtime::command};

pub(super) struct Kernel {
    cleanup: Vec<Vec<String>>,
    nft_table: Option<String>,
    _forwarding: Forwarding,
}

impl Kernel {
    pub(super) fn install(
        config: &Options,
        instance: u32,
        name: &str,
        _: [IpAddr; 2],
    ) -> io::Result<Self> {
        let mut kernel = Self {
            cleanup: Vec::new(),
            nft_table: None,
            _forwarding: Forwarding::enable()?,
        };
        let snapshot = Snapshot::read(false)?;
        let table = config.table.unwrap_or(2200 + instance).to_string();
        let priority = config.priority.unwrap_or(100 + instance).to_string();
        let mut route = routex::RouteSock::new()?;
        for ipv6 in [false, true] {
            let Some(interface) = (match config.interface.as_deref() {
                Some(name) => snapshot
                    .interfaces
                    .iter()
                    .find(|interface| interface.name == name),
                None => snapshot.default_interface(ipv6),
            }) else {
                continue;
            };
            let option = if ipv6 { "-6" } else { "-4" };
            kernel.add_uplink_routes(&mut route, interface, ipv6, &table)?;
            kernel.add(&[
                option, "rule", "add", "pref", &priority, "iif", name, "lookup", &table,
            ])?;
            kernel.add(&[
                option,
                "rule",
                "add",
                "pref",
                &priority,
                "iif",
                name,
                "unreachable",
            ])?;
        }
        let table = format!("cheese_bridge_{}_{instance}", std::process::id());
        let name = crate::redirect::quoted(name)?;
        crate::redirect::emit_nft(&format!(
            "add table inet {table}\nadd chain inet {table} nat {{ type nat hook postrouting priority srcnat; policy accept; }}\nadd rule inet {table} nat iifname {name} oifname != {name} masquerade\n"
        ))?;
        kernel.nft_table = Some(table);
        Ok(kernel)
    }

    fn add_uplink_routes(
        &mut self,
        route: &mut routex::RouteSock,
        interface: &Interface,
        ipv6: bool,
        table: &str,
    ) -> io::Result<()> {
        let option = if ipv6 { "-6" } else { "-4" };
        let default = "default";
        let query = routex::Route::new(
            if ipv6 {
                IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
            } else {
                IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
            },
            0,
        )
        .ifindex(interface.index);
        for address in interface
            .addresses
            .iter()
            .filter(|address| address.addr().is_ipv6() == ipv6)
        {
            let prefix = address.trunc().to_string();
            self.add(&[
                option,
                "route",
                "add",
                &prefix,
                "dev",
                &interface.name,
                "table",
                table,
            ])?;
        }
        if let Ok(default_route) = route.get(&query) {
            if let Some(gateway) = default_route.gateway {
                self.add(&[
                    option,
                    "route",
                    "add",
                    default,
                    "via",
                    &gateway.to_string(),
                    "dev",
                    &interface.name,
                    "onlink",
                    "table",
                    table,
                ])?;
            } else {
                self.add(&[
                    option,
                    "route",
                    "add",
                    default,
                    "dev",
                    &interface.name,
                    "table",
                    table,
                ])?;
            }
        }
        Ok(())
    }

    fn add(&mut self, args: &[&str]) -> io::Result<()> {
        command("ip", args)?;
        let mut undo = args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
        undo[2] = "del".into();
        self.cleanup.push(undo);
        Ok(())
    }
}

impl Drop for Kernel {
    fn drop(&mut self) {
        if let Some(table) = &self.nft_table
            && let Err(error) = command("nft", &["delete", "table", "inet", table])
        {
            tracing::warn!(%error, "remove bridge NAT");
        }
        for args in self.cleanup.iter().rev() {
            let args = args.iter().map(String::as_str).collect::<Vec<_>>();
            if let Err(error) = command("ip", &args) {
                tracing::warn!(%error, "remove bridge policy route");
            }
        }
    }
}

struct Forwarding;

static FORWARDING: Mutex<(usize, Vec<(&'static str, String)>)> = Mutex::new((0, Vec::new()));

impl Forwarding {
    fn enable() -> io::Result<Self> {
        let mut state = FORWARDING.lock().unwrap();
        if state.0 != 0 {
            state.0 += 1;
            return Ok(Self);
        }
        for path in [
            "/proc/sys/net/ipv4/ip_forward",
            "/proc/sys/net/ipv6/conf/all/forwarding",
        ] {
            let result = (|| {
                let previous = std::fs::read_to_string(path)?;
                if previous.trim() != "1" {
                    std::fs::write(path, "1\n")?;
                    state.1.push((path, previous));
                }
                Ok(())
            })();
            if let Err(error) = result {
                restore(&mut state.1);
                return Err(error);
            }
        }
        state.0 = 1;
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

fn restore(saved: &mut Vec<(&'static str, String)>) {
    for (path, previous) in saved.drain(..).rev() {
        if let Err(error) = std::fs::write(path, previous) {
            tracing::warn!(%error, %path, "restore host forwarding");
        }
    }
}
