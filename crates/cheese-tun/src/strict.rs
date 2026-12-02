use std::{
    io,
    process::Command,
    sync::atomic::{AtomicU32, Ordering},
};

pub(super) struct Strict {
    name: String,
}

static NEXT_RULE: AtomicU32 = AtomicU32::new(0);

impl Strict {
    pub(super) fn install(interface: &str, options: &crate::Options) -> io::Result<Option<Self>> {
        if !options.redirect.strict {
            return Ok(None);
        }
        let name = format!(
            "cheese-tun-{}-{}",
            std::process::id(),
            NEXT_RULE.fetch_add(1, Ordering::Relaxed)
        );
        let guard = Self { name };
        let mut commands = String::from("$ErrorActionPreference = 'Stop'; ");
        if options.dns.mode == crate::DnsMode::Hijack {
            commands.push_str(r#"
                $other = @(Get-NetIPInterface | Where-Object { $_.InterfaceAlias -ne $env:CHEESE_TUN_ALIAS } |
                    Select-Object -ExpandProperty InterfaceAlias -Unique);
                if ($other.Count -gt 0) {
                    New-NetFirewallRule -DisplayName "$env:CHEESE_TUN_STRICT-dns" -Group $env:CHEESE_TUN_STRICT -Direction Outbound -Action Block -Service Dnscache -Protocol UDP -RemotePort 53 -InterfaceAlias $other | Out-Null;
                    New-NetFirewallRule -DisplayName "$env:CHEESE_TUN_STRICT-dns-tcp" -Group $env:CHEESE_TUN_STRICT -Direction Outbound -Action Block -Service Dnscache -Protocol TCP -RemotePort 53 -InterfaceAlias $other | Out-Null;
                }
            "#);
        }
        for (ipv4, range) in [(true, "0.0.0.0/1,128.0.0.0/1"), (false, "::/1,8000::/1")] {
            if !options
                .addresses
                .iter()
                .any(|address| address.addr().is_ipv4() == ipv4)
            {
                commands.push_str(&format!(
                    "New-NetFirewallRule -DisplayName \"$env:CHEESE_TUN_STRICT-family\" -Group $env:CHEESE_TUN_STRICT -Direction Outbound -Action Block -RemoteAddress {range} | Out-Null;\n"
                ));
            }
        }
        guard.run(interface, &commands)?;
        Ok(Some(guard))
    }

    fn run(&self, interface: &str, commands: &str) -> io::Result<()> {
        let output = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", commands])
            .env("CHEESE_TUN_ALIAS", interface)
            .env("CHEESE_TUN_STRICT", &self.name)
            .output()?;
        if output.status.success() {
            Ok(())
        } else {
            Err(io::Error::other(
                String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            ))
        }
    }
}

impl Drop for Strict {
    fn drop(&mut self) {
        if let Err(error) = self.run("", "Get-NetFirewallRule -Group $env:CHEESE_TUN_STRICT -ErrorAction SilentlyContinue | Remove-NetFirewallRule") {
            tracing::warn!(%error, "remove strict TUN firewall rules");
        }
    }
}
