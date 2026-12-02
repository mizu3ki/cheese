//! Linux TUN capture through policy routing and nftables.

use std::{
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU32, Ordering},
};

use ipnet::IpNet;

use crate::{Options, RedirectOptions};

pub(super) struct Rules {
    cleanup: Vec<Vec<String>>,
    table: Option<String>,
    namespace: Option<PathBuf>,
    prefixes: Vec<IpNet>,
}

static NEXT_TABLE: AtomicU32 = AtomicU32::new(0);

impl Rules {
    pub(super) fn install(
        name: &str,
        options: &Options,
        prefixes: &[IpNet],
        namespace: Option<&Path>,
    ) -> io::Result<Self> {
        let mut guard = match namespace {
            Some(namespace) => cheese_platform::namespace::enter(namespace, || {
                Self::configure(name, options, prefixes)
            })?,
            None => Self::configure(name, options, prefixes)?,
        };
        guard.namespace = namespace.map(Path::to_owned);
        Ok(guard)
    }

    fn configure(name: &str, options: &Options, prefixes: &[IpNet]) -> io::Result<Self> {
        let mut guard = Self {
            cleanup: Vec::new(),
            table: None,
            namespace: None,
            prefixes: prefixes.to_vec(),
        };
        for ipv4 in [true, false] {
            guard.configure_family(name, options, prefixes, ipv4)?;
        }
        let table = format!(
            "cheese_{}_{}",
            std::process::id(),
            NEXT_TABLE.fetch_add(1, Ordering::Relaxed)
        );
        let script = ruleset(&table, name, options, prefixes)?;
        emit_nft(&script)?;
        guard.table = Some(table);
        Ok(guard)
    }

    fn configure_family(
        &mut self,
        name: &str,
        options: &Options,
        prefixes: &[IpNet],
        ipv4: bool,
    ) -> io::Result<()> {
        let settings = &options.redirect;
        let family = if ipv4 { "-4" } else { "-6" };
        let route_table = settings.table_index.to_string();
        let priority = settings.rule_index.to_string();
        let fallback = settings.fallback_index.min(settings.rule_index).to_string();
        let input = format!("{:#x}/0xffffffff", settings.input_mark);
        let has_family = options
            .addresses
            .iter()
            .chain(prefixes)
            .any(|prefix| prefix.addr().is_ipv4() == ipv4);
        if settings.strict && !has_family {
            let output = format!("{:#x}/0xffffffff", settings.output_mark);
            self.add_rule(&[
                family,
                "rule",
                "add",
                "pref",
                &fallback,
                "not",
                "fwmark",
                &output,
                "unreachable",
            ])?;
            return Ok(());
        }
        if !has_family {
            return Ok(());
        }
        for prefix in prefixes
            .iter()
            .filter(|prefix| prefix.addr().is_ipv4() == ipv4)
        {
            self.add_route(&[
                family,
                "route",
                "add",
                &prefix.to_string(),
                "dev",
                name,
                "table",
                &route_table,
            ])?;
        }
        for ip in options
            .dns
            .servers(&options.addresses)
            .into_iter()
            .filter(|ip| ip.is_ipv4() == ipv4)
        {
            let host = IpNet::from(ip).to_string();
            let dns_rule = settings
                .rule_index
                .checked_add(1)
                .ok_or_else(|| io::Error::other("route priority overflow"))?
                .to_string();
            self.add_rule(&[
                family,
                "rule",
                "add",
                "pref",
                &dns_rule,
                "to",
                &host,
                "lookup",
                &route_table,
            ])?;
        }
        self.add_rule(&[
            family,
            "rule",
            "add",
            "pref",
            &priority,
            "fwmark",
            &input,
            "lookup",
            &route_table,
        ])?;
        Ok(())
    }

    pub(super) fn replace(
        &mut self,
        name: &str,
        options: &Options,
        prefixes: &[IpNet],
    ) -> io::Result<()> {
        let namespace = self.namespace.clone();
        match namespace {
            Some(namespace) => cheese_platform::namespace::enter(&namespace, || {
                self.update(name, options, prefixes)
            }),
            None => self.update(name, options, prefixes),
        }
    }

    fn update(&mut self, name: &str, options: &Options, prefixes: &[IpNet]) -> io::Result<()> {
        let table = self
            .table
            .as_deref()
            .expect("active nftables table")
            .to_owned();
        let script = format!(
            "delete table inet {table}\n{}",
            ruleset(&table, name, options, prefixes)?
        );
        let previous = self.cleanup.len();
        for prefix in prefixes
            .iter()
            .filter(|prefix| !self.prefixes.contains(prefix))
            .copied()
            .collect::<Vec<_>>()
        {
            let family = if prefix.addr().is_ipv4() { "-4" } else { "-6" };
            let table = options.redirect.table_index.to_string();
            if let Err(error) = self.add_route(&[
                family,
                "route",
                "add",
                &prefix.to_string(),
                "dev",
                name,
                "table",
                &table,
            ]) {
                self.rollback_routes(previous);
                return Err(error);
            }
        }
        if let Err(error) = emit_nft(&script) {
            self.rollback_routes(previous);
            return Err(error);
        }
        self.cleanup.retain(|undo| {
            if undo.get(1).map(String::as_str) != Some("route")
                || undo
                    .get(3)
                    .and_then(|route| route.parse().ok())
                    .is_none_or(|route: IpNet| prefixes.contains(&route))
            {
                return true;
            }
            if let Err(error) = Command::new("ip").args(undo).output().and_then(checked) {
                tracing::warn!(%error, "remove obsolete TUN policy route");
                return true;
            }
            false
        });
        self.prefixes = prefixes.to_vec();
        Ok(())
    }

    fn rollback_routes(&mut self, from: usize) {
        for args in self.cleanup.drain(from..).rev() {
            if let Err(error) = Command::new("ip").args(args).output().and_then(checked) {
                tracing::warn!(%error, "roll back new TUN policy route");
            }
        }
    }

    fn add_route(&mut self, args: &[&str]) -> io::Result<()> {
        let mut undo: Vec<String> = args.iter().map(|arg| (*arg).into()).collect();
        undo[2] = "del".into();
        self.add(args, undo)
    }

    fn add_rule(&mut self, args: &[&str]) -> io::Result<()> {
        let mut undo: Vec<String> = args.iter().map(|arg| (*arg).into()).collect();
        undo[2] = "del".into();
        self.add(args, undo)
    }

    fn add(&mut self, args: &[&str], undo: Vec<String>) -> io::Result<()> {
        checked(Command::new("ip").args(args).output()?)?;
        self.cleanup.push(undo);
        Ok(())
    }
}

impl Drop for Rules {
    fn drop(&mut self) {
        if let Some(namespace) = &self.namespace {
            if let Err(error) = cheese_platform::namespace::enter(namespace, || {
                self.remove();
                Ok(())
            }) {
                tracing::warn!(%error, "enter TUN namespace for cleanup");
            }
        } else {
            self.remove();
        }
    }
}

impl Rules {
    fn remove(&self) {
        if let Some(table) = &self.table
            && let Err(error) = emit_nft(&format!("delete table inet {table}\n"))
        {
            tracing::warn!(%error, "remove TUN nftables table");
        }
        for args in self.cleanup.iter().rev() {
            if let Err(error) = Command::new("ip").args(args).output().and_then(checked) {
                tracing::warn!(%error, ?args, "remove TUN policy route");
            }
        }
    }
}

fn checked(output: std::process::Output) -> io::Result<()> {
    if output.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(
            String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        ))
    }
}

pub(super) fn emit_nft(script: &str) -> io::Result<()> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let write = child.stdin.take().unwrap().write_all(script.as_bytes());
    checked(child.wait_with_output()?)?;
    write
}

pub(super) fn quoted(name: &str) -> io::Result<String> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.:-".contains(&byte))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid nftables interface name",
        ));
    }
    Ok(format!("\"{name}\""))
}

fn list<T: ToString>(values: impl IntoIterator<Item = T>) -> String {
    let values = values
        .into_iter()
        .map(|value| value.to_string())
        .collect::<Vec<_>>();
    format!("{{ {} }}", values.join(", "))
}

fn filters(settings: &RedirectOptions, local: bool, tun: &str) -> io::Result<String> {
    use std::fmt::Write;
    let mut text = String::new();
    if local {
        writeln!(text, "oifname {tun} return").unwrap();
        for (operation, ranges) in [("!=", &settings.include_uid), ("==", &settings.exclude_uid)] {
            if !ranges.is_empty() {
                let uids = ranges.iter().map(|(lower, upper)| {
                    if lower == upper {
                        lower.to_string()
                    } else {
                        format!("{lower}-{upper}")
                    }
                });
                writeln!(text, "meta skuid {operation} {} return", list(uids)).unwrap();
            }
        }
    } else {
        writeln!(text, "iifname {tun} return").unwrap();
        for (operation, names) in [
            ("!=", &settings.include_interface),
            ("==", &settings.exclude_interface),
        ] {
            if !names.is_empty() {
                let names = names
                    .iter()
                    .map(|name| quoted(name))
                    .collect::<io::Result<Vec<_>>>()?;
                writeln!(text, "iifname {operation} {} return", list(names)).unwrap();
            }
        }
        for (operation, macs) in [("!=", &settings.include_mac), ("==", &settings.exclude_mac)] {
            if !macs.is_empty() {
                let macs = macs.iter().map(|mac| {
                    mac.iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<Vec<_>>()
                        .join(":")
                });
                writeln!(text, "ether saddr {operation} {} return", list(macs)).unwrap();
            }
        }
    }
    Ok(text)
}

fn ruleset(table: &str, tun: &str, options: &Options, prefixes: &[IpNet]) -> io::Result<String> {
    use std::fmt::Write;

    let settings = &options.redirect;
    let tun = quoted(tun)?;
    let mut script = format!("add table inet {table}\ntable inet {table} {{\n");
    for (local, hook, hook_type) in [(false, "prerouting", "filter"), (true, "output", "route")] {
        let guard = filters(settings, local, &tun)?;
        let output = settings.output_mark;
        let input = settings.input_mark;
        let reset = settings.reset_mark;
        writeln!(
            script,
            "chain {hook} {{ type {hook_type} hook {hook} priority mangle; policy accept;"
        )
        .unwrap();
        writeln!(script, "meta mark {reset:#x} ct mark set {reset:#x} return").unwrap();
        writeln!(script, "meta mark {output:#x} return").unwrap();
        writeln!(script, "ct mark {reset:#x} return").unwrap();
        writeln!(
            script,
            "fib daddr type {{ local, broadcast, multicast }} return"
        )
        .unwrap();
        script.push_str(&guard);
        if settings.exclude_mptcp {
            writeln!(
                script,
                "tcp option mptcp exists ct mark set {reset:#x} return"
            )
            .unwrap();
        }
        for (ipv4, family) in [(true, "ip"), (false, "ip6")] {
            let addresses: Vec<_> = prefixes
                .iter()
                .filter(|prefix| prefix.addr().is_ipv4() == ipv4)
                .map(|prefix| format!("{}/{}", prefix.network(), prefix.prefix_len()))
                .collect();
            if !addresses.is_empty() {
                writeln!(
                    script,
                    "{family} daddr {} meta mark set {input:#x}",
                    list(addresses)
                )
                .unwrap();
            }
        }
        writeln!(script, "}}").unwrap();
        if let Some(queue) = settings.queue {
            append_queue_chain(&mut script, hook, &guard, settings, prefixes, queue);
        }
    }
    writeln!(script, "}}").unwrap();
    Ok(script)
}

fn append_queue_chain(
    script: &mut String,
    hook: &str,
    guard: &str,
    settings: &RedirectOptions,
    prefixes: &[IpNet],
    queue: u16,
) {
    use std::fmt::Write;

    let output = settings.output_mark;
    let reset = settings.reset_mark;
    writeln!(
        script,
        "chain {hook}_queue {{ type filter hook {hook} priority mangle - 1; policy accept;"
    )
    .unwrap();
    writeln!(script, "meta mark {{ {output:#x}, {reset:#x} }} return").unwrap();
    writeln!(script, "ct mark {reset:#x} return").unwrap();
    writeln!(
        script,
        "fib daddr type {{ local, broadcast, multicast }} return"
    )
    .unwrap();
    script.push_str(guard);
    if settings.exclude_mptcp {
        writeln!(script, "tcp option mptcp exists return").unwrap();
    }
    for (ipv4, family) in [(true, "ip"), (false, "ip6")] {
        let addresses: Vec<_> = prefixes
            .iter()
            .filter(|prefix| prefix.addr().is_ipv4() == ipv4)
            .map(|prefix| prefix.trunc())
            .collect();
        if !addresses.is_empty() {
            let addresses = list(addresses);
            writeln!(
                script,
                "{family} daddr {addresses} meta l4proto udp queue num {queue} bypass"
            )
            .unwrap();
            writeln!(
                script,
                "{family} daddr {addresses} tcp flags & (syn | ack) == syn queue num {queue} bypass"
            )
            .unwrap();
        }
    }
    writeln!(script, "}}").unwrap();
}
