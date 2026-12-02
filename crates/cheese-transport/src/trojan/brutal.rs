use std::io;

use crate::tcp::SocketControl;

#[cfg(target_os = "linux")]
pub(super) fn configure(control: Option<&SocketControl>, bytes_per_second: u64) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    let fd = control
        .ok_or_else(|| io::Error::other("TCP Brutal requires a native TCP socket"))?
        .fd
        .as_raw_fd();
    let algorithm = b"brutal\0";
    // The module's ABI is a u64 rate, a u32 congestion window gain and four padding bytes.
    let mut params = [0; 16];
    params[..8].copy_from_slice(&bytes_per_second.to_ne_bytes());
    params[8..12].copy_from_slice(&20u32.to_ne_bytes());
    for (name, value) in [
        (libc::TCP_CONGESTION, algorithm.as_slice()),
        (23301, &params[..]),
    ] {
        // SAFETY: the owned connection keeps the descriptor open and each buffer
        // is initialized and valid for its supplied length.
        if unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                name,
                value.as_ptr().cast(),
                libc::socklen_t::try_from(value.len()).unwrap_or_default(),
            )
        } != 0
        {
            return Err(io::Error::other(format!(
                "enable TCP Brutal (requires the Linux tcp_brutal module): {}",
                io::Error::last_os_error()
            )));
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(super) fn configure(_: Option<&SocketControl>, _: u64) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TCP Brutal requires Linux",
    ))
}
