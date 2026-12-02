use std::net::IpAddr;

/// Reads the current IPv4 and IPv6 neighbor table.
#[cfg(unix)]
pub fn entries() -> Vec<(IpAddr, [u8; 6])> {
    use std::process::Command;

    #[cfg(target_os = "linux")]
    let commands = [("ip", &["-o", "neigh", "show"][..])];
    #[cfg(target_os = "macos")]
    let commands = [
        ("/usr/sbin/arp", &["-an"][..]),
        ("/usr/sbin/ndp", &["-an"][..]),
    ];

    commands
        .into_iter()
        .filter_map(|(tool, args)| {
            let output = Command::new(tool).args(args).output().ok()?;
            output.status.success().then_some(output.stdout)
        })
        .flat_map(|output| {
            String::from_utf8_lossy(&output)
                .lines()
                .filter_map(|line| {
                    let mut address = None;
                    let mut hardware = None;
                    for field in line.split_whitespace() {
                        let field = field.trim_matches(['(', ')']);
                        let ip = field.split('%').next().unwrap_or(field);
                        address = address.or_else(|| ip.parse::<IpAddr>().ok());
                        hardware = hardware.or_else(|| mac(field));
                    }
                    Some((address?, hardware?))
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

#[cfg(unix)]
fn mac(text: &str) -> Option<[u8; 6]> {
    let mut bytes = [0; 6];
    let mut fields = text.split(':');
    for byte in &mut bytes {
        let field = fields.next()?;
        if field.is_empty() || field.len() > 2 {
            return None;
        }
        *byte = u8::from_str_radix(field, 16).ok()?;
    }
    fields.next().is_none().then_some(bytes)
}

/// Reads the IPv4 and IPv6 neighbor table through Windows IP Helper.
#[cfg(windows)]
pub fn entries() -> Vec<(IpAddr, [u8; 6])> {
    use std::{
        net::{Ipv4Addr, Ipv6Addr},
        ptr::null_mut,
    };
    use windows_sys::Win32::{
        NetworkManagement::IpHelper::{FreeMibTable, GetIpNetTable2, MIB_IPNET_ROW2},
        Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, NlnsIncomplete, NlnsUnreachable},
    };
    let mut table = null_mut();
    // SAFETY: IP Helper initializes the writable table pointer.
    if unsafe { GetIpNetTable2(AF_UNSPEC, &mut table) } != 0 || table.is_null() {
        return Vec::new();
    }
    // SAFETY: The API owns a variable-length array sized by NumEntries, with valid socket families.
    unsafe {
        let rows = std::slice::from_raw_parts(
            (&raw const (*table).Table).cast::<MIB_IPNET_ROW2>(),
            (*table).NumEntries as usize,
        );
        let addresses = rows
            .iter()
            .filter_map(|row| {
                if row.PhysicalAddressLength != 6
                    || row.State == NlnsIncomplete
                    || row.State == NlnsUnreachable
                {
                    return None;
                }
                let ip = match row.Address.si_family {
                    AF_INET => IpAddr::V4(Ipv4Addr::from(
                        row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
                    )),
                    AF_INET6 => IpAddr::V6(Ipv6Addr::from(row.Address.Ipv6.sin6_addr.u.Byte)),
                    _ => return None,
                };
                Some((ip, row.PhysicalAddress[..6].try_into().ok()?))
            })
            .collect();
        FreeMibTable(table.cast());
        addresses
    }
}
