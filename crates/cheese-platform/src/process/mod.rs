//! Local TCP and UDP socket ownership on operating systems that expose it.

use std::{net::SocketAddr, path::PathBuf};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as platform;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
use macos as platform;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as platform;

/// Ownership metadata produced by the host's TCP or UDP socket table.
#[derive(Default)]
pub struct Owner {
    /// Path of the owning process executable, when readable.
    pub path: Option<PathBuf>,
    /// Local numeric user ID, where the OS uses one.
    pub uid: Option<u32>,
    /// Account name associated with the owner, when available.
    pub user: Option<String>,
}

/// Finds the owner of a socket with the given local and optional remote endpoint.
///
/// The caller should only supply a source address that is local to this host.
pub fn find(tcp: bool, local: SocketAddr, remote: Option<SocketAddr>) -> Option<Owner> {
    let local = canonical(local);
    let remote = remote.map(canonical);
    platform::find(tcp, local, remote)
}

fn canonical(address: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(address) = address
        && let Some(ip) = address.ip().to_ipv4_mapped()
    {
        return SocketAddr::new(ip.into(), address.port());
    }
    address
}

fn score(
    tcp: bool,
    local: SocketAddr,
    remote: Option<SocketAddr>,
    socket: SocketAddr,
    peer: SocketAddr,
) -> Option<u8> {
    if local.port() != socket.port() || local.is_ipv4() != socket.is_ipv4() {
        return None;
    }
    let exact = local.ip() == socket.ip();
    if exact && remote.is_none_or(|remote| remote.ip() == peer.ip() && remote.port() == peer.port())
    {
        return Some(3);
    }
    let unconnected = peer.port() == 0 && peer.ip().is_unspecified();
    if !tcp && unconnected {
        return if exact {
            Some(2)
        } else if socket.ip().is_unspecified() {
            Some(1)
        } else {
            None
        };
    }
    None
}

#[cfg(unix)]
fn username(uid: u32) -> Option<String> {
    use std::{ffi::CStr, mem::MaybeUninit, ptr};
    let mut result = ptr::null_mut();
    let mut entry = MaybeUninit::<libc::passwd>::uninit();
    let mut buffer = vec![0; 16_384];
    // SAFETY: All writable buffers have their declared sizes and live for the call.
    let status = unsafe {
        libc::getpwuid_r(
            uid,
            entry.as_mut_ptr(),
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut result,
        )
    };
    if status != 0 || result.is_null() {
        return None;
    }
    // SAFETY: A successful getpwuid_r populates result and stores a terminated name in buffer.
    unsafe { CStr::from_ptr((*result).pw_name) }
        .to_str()
        .ok()
        .map(str::to_owned)
}
