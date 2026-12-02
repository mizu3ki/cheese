use std::{
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::unix::fs::MetadataExt,
    path::PathBuf,
};

use super::{Owner, canonical, score, username};

pub(super) fn find(tcp: bool, local: SocketAddr, remote: Option<SocketAddr>) -> Option<Owner> {
    let tables = if tcp {
        ["/proc/thread-self/net/tcp", "/proc/thread-self/net/tcp6"]
    } else {
        ["/proc/thread-self/net/udp", "/proc/thread-self/net/udp6"]
    };
    let mut best = None;
    for table in tables {
        let Ok(table) = fs::read_to_string(table) else {
            continue;
        };
        for line in table.lines().skip(1) {
            let mut fields = line.split_whitespace().skip(1);
            let parsed = (|| {
                let src = endpoint(fields.next()?)?;
                let dst = endpoint(fields.next()?)?;
                let priority = score(tcp, local, remote, src, dst)?;
                let uid = fields.nth(4)?.parse::<u32>().ok()?;
                let inode = fields.nth(1)?.parse::<u64>().ok()?;
                (inode != 0).then_some((priority, uid, inode))
            })();
            let Some(candidate) = parsed else { continue };
            if best.is_none_or(|best: (u8, u32, u64)| candidate.0 > best.0) {
                best = Some(candidate);
            }
            if best.is_some_and(|best| best.0 == 3) {
                break;
            }
        }
    }
    let (_, uid, inode) = best?;
    Some(Owner {
        path: executable(uid, inode),
        uid: Some(uid),
        user: username(uid),
    })
}

fn endpoint(text: &str) -> Option<SocketAddr> {
    let (ip, port) = text.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let address = if ip.len() == 8 {
        let bits = u32::from_str_radix(ip, 16).ok()?;
        IpAddr::V4(Ipv4Addr::from(bits.to_ne_bytes()))
    } else if ip.len() == 32 {
        let mut bytes = [0; 16];
        for (offset, chunk) in bytes.chunks_exact_mut(4).enumerate() {
            let start = offset * 8;
            let bits = u32::from_str_radix(ip.get(start..start + 8)?, 16).ok()?;
            chunk.copy_from_slice(&bits.to_ne_bytes());
        }
        IpAddr::V6(Ipv6Addr::from(bytes))
    } else {
        return None;
    };
    Some(canonical(SocketAddr::new(address, port)))
}

fn executable(uid: u32, inode: u64) -> Option<PathBuf> {
    let link = PathBuf::from(format!("socket:[{inode}]"));
    fs::read_dir("/proc")
        .ok()?
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.parse::<u32>().is_ok())
        })
        .filter(|entry| entry.metadata().is_ok_and(|metadata| metadata.uid() == uid))
        .find_map(|entry| {
            let process = entry.path();
            let fd = fs::read_dir(process.join("fd")).ok()?;
            fd.flatten()
                .any(|fd| fs::read_link(fd.path()).is_ok_and(|path| path == link))
                .then(|| fs::read_link(process.join("exe")).ok())
                .flatten()
        })
}
