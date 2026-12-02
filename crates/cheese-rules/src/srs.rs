use std::{
    collections::BTreeMap,
    io::{Read, Take},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ops::Range,
    sync::Arc,
};

use super::options::{Code, Interfaces, List, RuleInput};
use flate2::read::ZlibDecoder;
use ipnet::{Ipv4Subnets, Ipv6Subnets};

pub(super) struct Decoded {
    pub rules: Vec<RuleInput>,
    pub adguard: Vec<Arc<AdGuard>>,
}

pub(super) fn decode(data: &[u8]) -> Result<Decoded, String> {
    let [b'S', b'R', b'S', version @ 1..=5, payload @ ..] = data else {
        return Err("expected a sing-box SRS header with version 1 through 5".into());
    };
    let mut reader = Reader(ZlibDecoder::new(payload), Vec::new());
    let rules = reader.list(|reader| reader.rule(0))?;
    // Read to the end so zlib validates the stream checksum.
    let mut trailing = [0; 1];
    if reader.0.read(&mut trailing).map_err(io_error)? != 0 {
        return Err(format!(
            "trailing decompressed data in SRS version {version}"
        ));
    }
    Ok(Decoded {
        rules,
        adguard: reader.1,
    })
}

struct Reader<R>(R, Vec<Arc<AdGuard>>);

impl<R: Read> Reader<R> {
    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], String> {
        let mut bytes = [0; N];
        self.0.read_exact(&mut bytes).map_err(io_error)?;
        Ok(bytes)
    }

    fn byte(&mut self) -> Result<u8, String> {
        Ok(self.fixed::<1>()?[0])
    }

    fn boolean(&mut self) -> Result<bool, String> {
        self.byte().map(|value| value != 0)
    }

    fn length(&mut self) -> Result<u64, String> {
        let mut value = 0;
        for shift in (0..=63).step_by(7) {
            let byte = self.byte()?;
            if shift == 63 && byte > 1 {
                break;
            }
            value |= u64::from(byte & 127) << shift;
            if byte < 128 {
                return Ok(value);
            }
        }
        Err("invalid SRS length".into())
    }

    fn list<T>(
        &mut self,
        mut read_item: impl FnMut(&mut Self) -> Result<T, String>,
    ) -> Result<Vec<T>, String> {
        let count = self.length()?;
        (0..count)
            .map(|_| read_item(self))
            .try_fold(Vec::new(), |mut values, item| {
                values.push(item?);
                Ok(values)
            })
    }

    fn bytes(&mut self) -> Result<Vec<u8>, String> {
        let length = self.length()?;
        let mut reader: Take<&mut R> = (&mut self.0).take(length);
        let mut value = Vec::new();
        reader.read_to_end(&mut value).map_err(io_error)?;
        if reader.limit() != 0 {
            return Err("truncated SRS byte string".into());
        }
        Ok(value)
    }

    fn strings(&mut self) -> Result<List<String>, String> {
        self.list(|reader| {
            reader
                .bytes()
                .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        })
        .map(List::Many)
    }

    fn integers(&mut self) -> Result<List<u16>, String> {
        self.list(|reader| reader.fixed().map(u16::from_be_bytes))
            .map(List::Many)
    }

    fn prefixes(&mut self) -> Result<Vec<String>, String> {
        self.list(|reader| {
            let address = reader.address()?;
            let bits = reader.byte()?;
            ipnet::IpNet::new(address, bits)
                .map(|network| network.to_string())
                .map_err(|error| error.to_string())
        })
    }

    fn address(&mut self) -> Result<IpAddr, String> {
        match self.length()? {
            4 => self.fixed().map(Ipv4Addr::from).map(IpAddr::V4),
            16 => self.fixed().map(Ipv6Addr::from).map(IpAddr::V6),
            _ => Err("invalid SRS IP address length".into()),
        }
    }

    fn ip_set(&mut self) -> Result<List<String>, String> {
        if self.byte()? != 1 {
            return Err("unsupported SRS IP set version".into());
        }
        let count = u64::from_be_bytes(self.fixed()?);
        let mut prefixes = Vec::new();
        for _ in 0..count {
            let start = self.address()?;
            let end = self.address()?;
            match (start, end) {
                (IpAddr::V4(start), IpAddr::V4(end)) if start <= end => {
                    prefixes
                        .extend(Ipv4Subnets::new(start, end, 0).map(|network| network.to_string()));
                }
                (IpAddr::V6(start), IpAddr::V6(end)) if start <= end => {
                    prefixes
                        .extend(Ipv6Subnets::new(start, end, 0).map(|network| network.to_string()));
                }
                _ => return Err("invalid SRS IP address range".into()),
            }
        }
        Ok(List::Many(prefixes))
    }

    fn rule(&mut self, depth: usize) -> Result<RuleInput, String> {
        if depth > 100 {
            return Err("SRS logical rule nested too deep".into());
        }
        match self.byte()? {
            0 => self.default_rule(),
            1 => {
                let mode = match self.byte()? {
                    0 => "and",
                    1 => "or",
                    _ => return Err("unknown SRS logical rule mode".into()),
                };
                let rules = self.list(|reader| reader.rule(depth + 1))?;
                Ok(RuleInput {
                    shape: Some("logical".into()),
                    mode: Some(mode.into()),
                    rules: Some(rules),
                    invert: Some(self.boolean()?),
                    ..Default::default()
                })
            }
            _ => Err("unknown SRS rule type".into()),
        }
    }

    fn default_rule(&mut self) -> Result<RuleInput, String> {
        let mut rule = RuleInput::default();
        let fields = &mut rule.conditions;
        loop {
            match self.byte()? {
                0 => {
                    fields.query_type =
                        Some(List::Many(self.list(|reader| {
                            reader.fixed().map(u16::from_be_bytes).map(Code::Number)
                        })?))
                }
                1 => fields.network = Some(self.strings()?),
                2 => {
                    let (domains, suffixes) = self.domains()?;
                    fields.domain = Some(List::Many(domains));
                    fields.domain_suffix = Some(List::Many(suffixes));
                }
                3 => fields.domain_keyword = Some(self.strings()?),
                4 => fields.domain_regex = Some(self.strings()?),
                5 => fields.source_ip_cidr = Some(self.ip_set()?),
                6 => fields.ip_cidr = Some(self.ip_set()?),
                7 => fields.source_port = Some(self.integers()?),
                8 => fields.source_port_range = Some(self.strings()?),
                9 => fields.port = Some(self.integers()?),
                10 => fields.port_range = Some(self.strings()?),
                11 => fields.process_name = Some(self.strings()?),
                12 => fields.process_path = Some(self.strings()?),
                13 => fields.package_name = Some(self.strings()?),
                14 => fields.wifi_ssid = Some(self.strings()?),
                15 => fields.wifi_bssid = Some(self.strings()?),
                16 => {
                    let trie = self.trie()?;
                    rule.adguard = Some(self.1.len());
                    self.1.push(Arc::new(trie));
                }
                17 => fields.process_path_regex = Some(self.strings()?),
                18 => {
                    fields.network_type =
                        Some(List::Many(self.list(|reader| {
                            Ok(interface_type(reader.byte()?)?.to_owned())
                        })?))
                }
                19 => fields.network_is_expensive = Some(true),
                20 => fields.network_is_constrained = Some(true),
                21 => fields.network_interface_address = Some(self.interfaces()?),
                22 => fields.default_interface_address = Some(List::Many(self.prefixes()?)),
                23 => fields.package_name_regex = Some(self.strings()?),
                255 => {
                    rule.invert = Some(self.boolean()?);
                    return Ok(rule);
                }
                item => return Err(format!("unknown SRS rule item {item}")),
            }
        }
    }

    fn interfaces(&mut self) -> Result<Interfaces, String> {
        let count = self.length()?;
        let mut interfaces = BTreeMap::new();
        for _ in 0..count {
            let name = interface_type(self.byte()?)?.to_owned();
            interfaces.insert(name, Some(List::Many(self.prefixes()?)));
        }
        Ok(interfaces)
    }

    fn domains(&mut self) -> Result<(Vec<String>, Vec<String>), String> {
        let trie = self.trie()?;
        expand_domains(&trie.nodes, &trie.leaves, &trie.labels)
    }

    fn trie(&mut self) -> Result<AdGuard, String> {
        self.byte()?; // Succinct set format marker.
        let leaves = self.list(|reader| reader.fixed().map(u64::from_be_bytes))?;
        let bitmap = self.list(|reader| reader.fixed().map(u64::from_be_bytes))?;
        let labels = self.bytes()?;
        let nodes = unpack_nodes(&bitmap, labels.len())?;
        Ok(AdGuard {
            nodes,
            leaves,
            labels,
        })
    }
}

const PREFIX: u8 = b'\r';
const ROOT: u8 = b'\n';
const SUFFIX: u8 = b'\x08';
const WILDCARD: u8 = b'*';

#[derive(Debug)]
pub(super) struct AdGuard {
    nodes: Vec<Range<usize>>,
    leaves: Vec<u64>,
    labels: Vec<u8>,
}

impl AdGuard {
    pub(super) fn matches(&self, domain: &str) -> bool {
        let reversed: String = domain.chars().rev().collect();
        if self.contains(reversed.as_bytes(), 0, 0) {
            return true;
        }
        let mut suffix = Vec::with_capacity(reversed.len() + 1);
        let mut remaining = reversed.as_bytes();
        loop {
            suffix.clear();
            suffix.push(SUFFIX);
            suffix.extend_from_slice(remaining);
            if self.contains(&suffix, 0, 0) {
                return true;
            }
            let Some(dot) = remaining.iter().position(|&byte| byte == b'.') else {
                return false;
            };
            remaining = &remaining[dot + 1..];
        }
    }

    fn contains(&self, key: &[u8], mut node: usize, depth: usize) -> bool {
        if depth > 100 {
            return false;
        }
        'key: for (index, &byte) in key.iter().enumerate() {
            for edge in self.nodes[node].clone() {
                let child = edge + 1;
                let label = self.labels[edge];
                if label == PREFIX || label == ROOT && byte == b'.' && get_bit(&self.leaves, child)
                {
                    return true;
                }
                if label == byte {
                    node = child;
                    continue 'key;
                }
                if matches!(label, WILDCARD | SUFFIX)
                    && (index..=key.len()).any(|next| self.contains(&key[next..], child, depth + 1))
                {
                    return true;
                }
            }
            return false;
        }
        if get_bit(&self.leaves, node) {
            return true;
        }
        for edge in self.nodes[node].clone() {
            match self.labels[edge] {
                PREFIX | ROOT | SUFFIX => return true,
                WILDCARD => return self.contains(&[], edge + 1, depth + 1),
                _ => {}
            }
        }
        false
    }
}

fn unpack_nodes(bitmap: &[u64], labels: usize) -> Result<Vec<Range<usize>>, String> {
    let mut nodes = Vec::new();
    let mut start = 0;
    let mut edges = 0;
    let end = bitmap
        .iter()
        .rposition(|word| *word != 0)
        .map_or(0, |index| {
            index * 64 + (64 - bitmap[index].leading_zeros() as usize)
        });
    for index in 0..end {
        if get_bit(bitmap, index) {
            if nodes.len() > start {
                return Err("unreachable SRS domain trie node".into());
            }
            nodes.push(start..edges);
            start = edges;
        } else {
            edges += 1;
        }
    }
    if edges != labels || nodes.len() != labels + 1 {
        return Err("malformed SRS domain trie".into());
    }
    Ok(nodes)
}

fn expand_domains(
    nodes: &[Range<usize>],
    leaves: &[u64],
    labels: &[u8],
) -> Result<(Vec<String>, Vec<String>), String> {
    let mut domains = Vec::new();
    let mut suffixes = Vec::new();
    let mut key = Vec::new();
    let mut stack = vec![nodes[0].clone()];
    while let Some(edges) = stack.last_mut() {
        let Some(edge) = edges.next() else {
            stack.pop();
            key.pop();
            continue;
        };
        let child = edge + 1;
        key.push(labels[edge]);
        if get_bit(leaves, child) {
            let reversed = std::str::from_utf8(&key).map_err(|error| error.to_string())?;
            let domain: String = reversed.chars().rev().collect();
            if let Some(suffix) = domain.strip_prefix(['\r', '\n']) {
                suffixes.push(suffix.to_owned());
            } else {
                domains.push(domain);
            }
        }
        stack.push(nodes[child].clone());
    }
    Ok((domains, suffixes))
}

fn get_bit(words: &[u64], index: usize) -> bool {
    words
        .get(index / 64)
        .is_some_and(|word| word & (1 << (index % 64)) != 0)
}

fn interface_type(code: u8) -> Result<&'static str, String> {
    ["wifi", "cellular", "ethernet", "other"]
        .get(usize::from(code))
        .copied()
        .ok_or_else(|| format!("unknown SRS interface type {code}"))
}

fn io_error(error: std::io::Error) -> String {
    format!("SRS decode: {error}")
}
