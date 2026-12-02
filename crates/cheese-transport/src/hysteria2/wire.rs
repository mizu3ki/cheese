use std::io;

use bytes::{Buf, BufMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::tcp::Destination;

use super::invalid;

pub(super) const TCP_REQUEST: u64 = 0x401;
pub(super) const MAX_ADDRESS: usize = 2048;
const MAX_MESSAGE: usize = 2048;
const MAX_PADDING: usize = 4096;

pub(super) fn address(target: &Destination) -> String {
    match target {
        Destination::Ip(ip) => ip.to_string(),
        Destination::Domain(host, port) => format!("{host}:{port}"),
    }
}

pub(super) fn target(bytes: &[u8]) -> io::Result<Destination> {
    let address = std::str::from_utf8(bytes).map_err(invalid)?;
    if let Ok(ip) = address.parse() {
        return Ok(Destination::Ip(ip));
    }
    let (host, port) = address
        .rsplit_once(':')
        .ok_or_else(|| invalid("missing Hysteria 2 target port"))?;
    if host.is_empty()
        || host
            .bytes()
            .any(|byte| byte.is_ascii_control() || b" :/[]@".contains(&byte))
    {
        return Err(invalid("invalid Hysteria 2 target host"));
    }
    Ok(Destination::Domain(
        host.to_owned(),
        port.parse().map_err(invalid)?,
    ))
}

pub(super) async fn write_request(
    stream: &mut (impl AsyncWrite + Unpin),
    target: &Destination,
) -> io::Result<()> {
    let target = address(target);
    if target.len() > MAX_ADDRESS {
        return Err(invalid("Hysteria 2 TCP address too long"));
    }
    let mut request = Vec::new();
    put_varint(&mut request, TCP_REQUEST as usize);
    put_field(&mut request, target.as_bytes());
    put_field(&mut request, &padding(64, 512));
    stream.write_all(&request).await
}

pub(super) async fn read_request(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<Destination> {
    if read_varint(stream).await? != TCP_REQUEST {
        return Err(invalid("invalid Hysteria 2 TCP request type"));
    }
    let destination = target(&read_field(stream, MAX_ADDRESS).await?)?;
    read_field(stream, MAX_PADDING).await?;
    Ok(destination)
}

pub(super) async fn write_response(
    stream: &mut (impl AsyncWrite + Unpin),
    message: Option<&str>,
) -> io::Result<()> {
    let mut response = vec![u8::from(message.is_some())];
    put_field(&mut response, message.unwrap_or_default().as_bytes());
    put_field(&mut response, &padding(128, 1024));
    stream.write_all(&response).await
}

pub(super) async fn read_response(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<()> {
    let status = stream.read_u8().await?;
    let message = read_field(stream, MAX_MESSAGE).await?;
    read_field(stream, MAX_PADDING).await?;
    match status {
        0 => Ok(()),
        1 => Err(io::Error::other(format!(
            "Hysteria 2 TCP request failed: {}",
            String::from_utf8_lossy(&message)
        ))),
        _ => Err(invalid("invalid Hysteria 2 TCP response status")),
    }
}

async fn read_field(stream: &mut (impl AsyncRead + Unpin), max: usize) -> io::Result<Vec<u8>> {
    let len = read_varint(stream).await?;
    if len > max as u64 {
        return Err(invalid("Hysteria 2 field exceeds its length limit"));
    }
    let mut bytes = vec![0; len as usize];
    stream.read_exact(&mut bytes).await?;
    Ok(bytes)
}

async fn read_varint(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<u64> {
    let first = stream.read_u8().await?;
    let size = 1 << (first >> 6);
    let mut bytes = [0; 8];
    bytes[8 - size] = first & 0x3f;
    stream.read_exact(&mut bytes[9 - size..]).await?;
    Ok(u64::from_be_bytes(bytes))
}

pub(super) fn get_varint(bytes: &mut &[u8]) -> Option<usize> {
    let first = *bytes.first()?;
    let (field, tail) = bytes.split_at_checked(1 << (first >> 6))?;
    let mut value = u64::from(first & 0x3f);
    for octet in &field[1..] {
        value = (value << 8) | u64::from(*octet);
    }
    *bytes = tail;
    usize::try_from(value).ok()
}

pub(super) fn put_field(buf: &mut impl BufMut, bytes: &[u8]) {
    put_varint(buf, bytes.len());
    buf.put_slice(bytes);
}

fn put_varint(buf: &mut impl BufMut, value: usize) {
    match value {
        0..64 => buf.put_u8(value as u8),
        64..16384 => buf.put_u16(value as u16 | 0x4000),
        16384..1073741824 => buf.put_u32(value as u32 | 0x8000_0000),
        _ => buf.put_u64(value as u64 | 0xc000_0000_0000_0000),
    }
}

pub(super) fn header_padding() -> String {
    (0..fastrand::usize(256..2048))
        .map(|_| fastrand::alphanumeric())
        .collect()
}

fn padding(min: usize, max: usize) -> Vec<u8> {
    let mut bytes = vec![0; fastrand::usize(min..max)];
    fastrand::fill(&mut bytes);
    bytes
}

pub(super) fn packet_header(
    buf: &mut impl BufMut,
    session: u32,
    packet: u16,
    index: u8,
    count: u8,
) {
    buf.put_u32(session);
    buf.put_u16(packet);
    buf.put_u8(index);
    buf.put_u8(count);
}

pub(super) fn take_packet_header(bytes: &mut &[u8]) -> Option<(u32, u16, u8, u8)> {
    (bytes.len() >= 8).then(|| {
        (
            bytes.get_u32(),
            bytes.get_u16(),
            bytes.get_u8(),
            bytes.get_u8(),
        )
    })
}
