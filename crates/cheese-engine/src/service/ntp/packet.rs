use std::{
    io,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const NTP_EPOCH_OFFSET: u64 = 2_208_988_800;
const TICKS_PER_SECOND: i128 = 1 << 32;
const NANOS_PER_SECOND: i128 = 1_000_000_000;
pub const HEADER_LEN: usize = 48;

pub fn request(now: SystemTime) -> io::Result<[u8; HEADER_LEN]> {
    let time = now.duration_since(UNIX_EPOCH).map_err(io::Error::other)?;
    let seconds = time.as_secs().wrapping_add(NTP_EPOCH_OFFSET) as u32;
    let fraction = (ticks(Duration::from_nanos(time.subsec_nanos().into()))) as u32;
    let mut packet = [0; HEADER_LEN];
    packet[0] = 0x23; // NTPv4 client
    packet[40..44].copy_from_slice(&seconds.to_be_bytes());
    packet[44..48].copy_from_slice(&fraction.to_be_bytes());
    Ok(packet)
}

pub fn offset(request: &[u8; HEADER_LEN], reply: &[u8], elapsed: Duration) -> io::Result<i64> {
    let reply = reply
        .first_chunk::<HEADER_LEN>()
        .ok_or_else(|| invalid_reply("short NTP response"))?;
    let version = (reply[0] >> 3) & 7;
    if !matches!(version, 3 | 4) || reply[0] & 7 != 4 {
        return Err(invalid_reply("expected an NTP server response"));
    }
    if reply[0] >> 6 == 3 || !(1..=15).contains(&reply[1]) {
        return Err(invalid_reply("NTP server clock is not synchronized"));
    }
    if reply[24..32] != request[40..48] {
        return Err(invalid_reply("NTP response does not match the request"));
    }
    let sent = timestamp(request, 40);
    let received = timestamp(reply, 32);
    let transmitted = timestamp(reply, 40);
    if received == 0 || transmitted == 0 {
        return Err(invalid_reply("missing NTP timestamps"));
    }

    // Subtract in the 64-bit wire format before interpreting the signed difference.
    // This handles era rollover as long as the clocks differ by less than 68 years.
    let to_server = i128::from(received.wrapping_sub(sent) as i64);
    let from_server = i128::from(transmitted.wrapping_sub(sent) as i64);
    if from_server < to_server {
        return Err(invalid_reply("invalid NTP timestamp order"));
    }
    let offset =
        (to_server + from_server - ticks(elapsed)) * NANOS_PER_SECOND / (2 * TICKS_PER_SECOND);
    i64::try_from(offset).map_err(io::Error::other)
}

fn timestamp(packet: &[u8; HEADER_LEN], field: usize) -> u64 {
    u64::from_be_bytes(packet[field..field + 8].try_into().unwrap())
}

fn ticks(duration: Duration) -> i128 {
    i128::from(duration.as_secs()) * TICKS_PER_SECOND
        + i128::from(duration.subsec_nanos()) * TICKS_PER_SECOND / NANOS_PER_SECOND
}

fn invalid_reply(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calculates_offset_across_era_rollover_and_rejects_an_unrelated_reply() {
        let t1 = UNIX_EPOCH + Duration::from_secs((1 << 32) - NTP_EPOCH_OFFSET - 1);
        let request = request(t1).unwrap();
        let t2 = timestamp(&request, 40).wrapping_add(2 << 32);
        let t3 = t2 + (1 << 32);
        let mut reply = [0; HEADER_LEN];
        reply[0] = 0x24;
        reply[1] = 1;
        reply[24..32].copy_from_slice(&request[40..48]);
        reply[32..40].copy_from_slice(&t2.to_be_bytes());
        reply[40..48].copy_from_slice(&t3.to_be_bytes());
        assert_eq!(
            offset(&request, &reply, Duration::from_secs(3)).unwrap(),
            1_000_000_000
        );
        reply[31] ^= 1;
        assert!(offset(&request, &reply, Duration::from_secs(3)).is_err());
        assert!(offset(&request, &reply[..47], Duration::from_secs(3)).is_err());
    }
}
