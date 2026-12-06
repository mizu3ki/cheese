//! Transport settings for the optional ChromeParrot handshake.
//!
//! Selects the Initial UDP payload budget for the IP family and enables
//! ChromeParrot's packet layout and transport parameter encoding in Quinn.
//! The [Hysteria 2 module documentation](super) records how the profile
//! compares to the tested reference.

use std::{io, time::Duration};

use super::QuicOptions;

const INITIAL_PACKET_SIZE_V4: u16 = 1250;
const INITIAL_PACKET_SIZE_V6: u16 = 1230;

pub(super) fn transport(options: &QuicOptions, ipv6: bool) -> io::Result<quinn::TransportConfig> {
    let initial_mtu = if ipv6 {
        INITIAL_PACKET_SIZE_V6
    } else {
        INITIAL_PACKET_SIZE_V4
    };
    let (stream_limit, connection_limit) = options.receive_windows()?;
    let mut options = options.clone();
    options.idle_timeout = Duration::from_secs(30);
    options.stream_receive_window = 6 * 1024 * 1024;
    options.connection_receive_window = 15 * 1024 * 1024;
    options.max_streams = 100;
    options.initial_mtu = initial_mtu;
    let mut transport = options.transport()?;
    transport
        .max_concurrent_uni_streams(103u32.into())
        .min_mtu(initial_mtu)
        .initial_rtt(Duration::from_millis(100))
        .quic_go_receive_window_limits(stream_limit, connection_limit)
        .chrome_parrot(true);
    Ok(transport)
}
