use std::{
    ffi::CStr,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::unix::ffi::OsStrExt,
    path::PathBuf,
    ptr::null_mut,
};

use super::{Owner, canonical, score, username};

pub(super) fn find(tcp: bool, local: SocketAddr, remote: Option<SocketAddr>) -> Option<Owner> {
    let release = sysctl(c"kern.osrelease")?;
    let major: u32 = std::str::from_utf8(&release)
        .ok()?
        .split('.')
        .next()?
        .parse()
        .ok()?;
    let size = (if major >= 22 { 408 } else { 384 }) + if tcp { 208 } else { 0 };
    let data = sysctl(if tcp {
        c"net.inet.tcp.pcblist_n"
    } else {
        c"net.inet.udp.pcblist_n"
    })?;
    let (_, uid, pid) = data
        .get(24..)?
        .chunks_exact(size)
        .filter_map(|record| {
            let (src, dst) = match record[44] & 3 {
                flags if flags & 1 != 0 => {
                    let ip = |start| {
                        IpAddr::V4(Ipv4Addr::from(
                            <[u8; 4]>::try_from(&record[start..start + 4]).unwrap(),
                        ))
                    };
                    (ip(76), ip(60))
                }
                2 => {
                    let ip = |start| {
                        IpAddr::V6(Ipv6Addr::from(
                            <[u8; 16]>::try_from(&record[start..start + 16]).unwrap(),
                        ))
                    };
                    (ip(64), ip(48))
                }
                _ => return None,
            };
            let src = canonical(SocketAddr::new(
                src,
                u16::from_be_bytes([record[18], record[19]]),
            ));
            let dst = canonical(SocketAddr::new(
                dst,
                u16::from_be_bytes([record[16], record[17]]),
            ));
            let rank = score(tcp, local, remote, src, dst)?;
            let uid = u32::from_ne_bytes(record[168..172].try_into().unwrap());
            let pid = i32::from_ne_bytes(record[172..176].try_into().unwrap());
            Some((rank, uid, pid))
        })
        .max_by_key(|row| row.0)?;
    Some(Owner {
        path: executable(pid),
        uid: Some(uid),
        user: username(uid),
    })
}

fn sysctl(name: &CStr) -> Option<Vec<u8>> {
    let mut len = 0;
    // SAFETY: name is terminated and the size pointer is writable.
    if unsafe { libc::sysctlbyname(name.as_ptr(), null_mut(), &mut len, null_mut(), 0) } != 0 {
        return None;
    }
    let mut buffer = vec![0; len];
    // SAFETY: The buffer allows the declared number of output bytes.
    if unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            buffer.as_mut_ptr().cast(),
            &mut len,
            null_mut(),
            0,
        )
    } != 0
    {
        return None;
    }
    buffer.truncate(len);
    Some(buffer)
}

fn executable(pid: i32) -> Option<PathBuf> {
    let mut buffer = [0; 4096];
    // SAFETY: The writable buffer matches the advertised size.
    let size = unsafe { libc::proc_pidpath(pid, buffer.as_mut_ptr().cast(), buffer.len() as u32) };
    (size > 0).then(|| PathBuf::from(std::ffi::OsStr::from_bytes(&buffer[..size as usize])))
}
