use std::{io, time::Duration};

use super::QuicOptions;

const INITIAL_PACKET_SIZE_V4: u16 = 1250;
const INITIAL_PACKET_SIZE_V6: u16 = 1230;

// Loopback captures against sing-box 1.14.6 (eight handshakes per IP family)
// matched the first two Initial packet number widths. Later Initial ACKs
// still differ in how they are split across packets and in packet number width.
// Both clients led with ACK + RETIRE_CONNECTION_ID in 1-RTT. The ACK delay
// needed an extra byte in 10 of our 16 samples, making those packets 34 bytes
// long. The reference sent 33 bytes in all 16 samples.
pub(super) fn transport(options: &QuicOptions, ipv6: bool) -> io::Result<quinn::TransportConfig> {
    let initial_mtu = if ipv6 {
        INITIAL_PACKET_SIZE_V6
    } else {
        INITIAL_PACKET_SIZE_V4
    };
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
        .chrome_parrot(true);
    Ok(transport)
}
