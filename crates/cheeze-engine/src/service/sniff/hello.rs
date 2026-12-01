use super::{MAX_PREFIX, Probe};

#[derive(Default)]
pub(super) struct ClientHello<'a> {
    pub server_name: Option<&'a str>,
    pub ciphers: &'a [u8],
    pub groups: &'a [u8],
    pub versions: &'a [u8],
    pub signatures: &'a [u8],
    pub renegotiation_info: bool,
}

impl<'a> ClientHello<'a> {
    pub fn parse(bytes: &'a [u8]) -> Probe<Self> {
        if bytes.first().is_some_and(|kind| *kind != 1) {
            return Probe::Miss;
        }
        let Some([_, high, middle, low]) = bytes.first_chunk() else {
            return Probe::More;
        };
        let len = u32::from_be_bytes([0, *high, *middle, *low]) as usize;
        if !(41..=MAX_PREFIX - 4).contains(&len) {
            return Probe::Miss;
        }
        match bytes.get(4..4 + len) {
            Some(body) => Self::body(body).map_or(Probe::Miss, Probe::Hit),
            None => Probe::More,
        }
    }

    fn body(mut bytes: &'a [u8]) -> Option<Self> {
        if bytes.first() != Some(&3) {
            return None;
        }
        take(&mut bytes, 34)?; // legacy version and random
        vector8(&mut bytes)?; // legacy session ID
        let ciphers = vector16(&mut bytes)?;
        if ciphers.is_empty() || ciphers.len() % 2 != 0 || vector8(&mut bytes)?.is_empty() {
            return None;
        }
        let mut hello = Self {
            ciphers,
            ..Self::default()
        };
        if bytes.is_empty() {
            return Some(hello);
        }
        let mut extensions = vector16(&mut bytes)?;
        if !bytes.is_empty() {
            return None;
        }
        while !extensions.is_empty() {
            let kind = u16::from_be_bytes(take(&mut extensions, 2)?.try_into().ok()?);
            let mut data = vector16(&mut extensions)?;
            match kind {
                0 => hello.server_name = parse_server_name(data)?,
                10 => hello.groups = vector16(&mut data)?,
                13 => hello.signatures = vector16(&mut data)?,
                43 => hello.versions = vector8(&mut data)?,
                0xff01 => hello.renegotiation_info = true,
                _ => {}
            }
        }
        Some(hello)
    }
}

fn parse_server_name(mut data: &[u8]) -> Option<Option<&str>> {
    let mut names = vector16(&mut data)?;
    while !names.is_empty() {
        let kind = take(&mut names, 1)?[0];
        let name = vector16(&mut names)?;
        if kind == 0 {
            return Some(std::str::from_utf8(name).ok().filter(|name| {
                !name.is_empty() && !name.contains(|c: char| c.is_control() || c.is_whitespace())
            }));
        }
    }
    Some(None)
}

fn take<'a>(bytes: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let (value, rest) = bytes.split_at_checked(len)?;
    *bytes = rest;
    Some(value)
}

fn vector8<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = usize::from(take(bytes, 1)?[0]);
    take(bytes, len)
}

fn vector16<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = u16::from_be_bytes(take(bytes, 2)?.try_into().ok()?);
    take(bytes, usize::from(len))
}
