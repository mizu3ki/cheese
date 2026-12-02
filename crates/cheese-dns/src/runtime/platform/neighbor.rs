use std::{collections::HashMap, net::IpAddr, path::PathBuf, time::Duration};

use tokio::{sync::Mutex, time::Instant};

#[derive(Clone, Default)]
pub(in crate::runtime) struct Peer {
    pub name: Option<String>,
    pub mac: Option<String>,
}

pub(in crate::runtime) struct Neighbors {
    files: Vec<PathBuf>,
    snapshot: Mutex<Option<(Instant, HashMap<IpAddr, Peer>)>>,
}

impl Neighbors {
    pub fn new(files: &[PathBuf]) -> Self {
        let files = if files.is_empty() {
            [
                "/var/lib/misc/dnsmasq.leases",
                "/var/lib/dnsmasq/dnsmasq.leases",
                "/tmp/dhcp.leases",
                "/var/lib/dhcp/dhcpd.leases",
                "/var/db/dhcpd_leases",
            ]
            .into_iter()
            .map(PathBuf::from)
            .collect()
        } else {
            files.to_vec()
        };
        Self {
            files,
            snapshot: Mutex::new(None),
        }
    }

    pub async fn peer(&self, address: IpAddr) -> Peer {
        if address.is_loopback() {
            return Peer::default();
        }
        self.snapshot(|peers| peers.get(&address).cloned().unwrap_or_default())
            .await
    }

    pub async fn addresses(&self, name: &str) -> Vec<IpAddr> {
        self.snapshot(|peers| {
            peers
                .iter()
                .filter_map(|(ip, peer)| {
                    peer.name
                        .as_deref()
                        .is_some_and(|peer| peer.eq_ignore_ascii_case(name))
                        .then_some(*ip)
                })
                .collect()
        })
        .await
    }

    async fn snapshot<T>(&self, use_peers: impl FnOnce(&HashMap<IpAddr, Peer>) -> T) -> T {
        let mut snapshot = self.snapshot.lock().await;
        if let Some((expires, peers)) = &*snapshot
            && *expires > Instant::now()
        {
            return use_peers(peers);
        }
        let peers = self.read().await;
        let result = use_peers(&peers);
        *snapshot = Some((Instant::now() + Duration::from_secs(5), peers));
        result
    }

    async fn read(&self) -> HashMap<IpAddr, Peer> {
        let mut peers = HashMap::new();
        for file in &self.files {
            if let Ok(content) = tokio::fs::read_to_string(file).await {
                parse_leases(&content, &mut peers);
            }
        }
        #[cfg(target_os = "linux")]
        if let Ok(arp) = tokio::fs::read_to_string("/proc/net/arp").await {
            for line in arp.lines().skip(1) {
                let fields: Vec<_> = line.split_whitespace().collect();
                if let [ip, _, "0x2", mac, ..] = fields.as_slice()
                    && let Ok(ip) = ip.parse()
                {
                    peers.entry(ip).or_default().mac = canonical_mac(mac);
                }
            }
        }
        if let Ok(neighbors) = tokio::task::spawn_blocking(cheese_platform::neighbor::entries).await
        {
            for (ip, mac) in neighbors {
                let mac = mac
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<Vec<_>>()
                    .join(":");
                peers.entry(ip).or_default().mac = Some(mac);
            }
        }
        peers
    }
}

fn parse_leases(content: &str, peers: &mut HashMap<IpAddr, Peer>) {
    let mut current_ip = None;
    let mut current = Peer::default();
    for line in content.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        match fields.as_slice() {
            [expiry, mac, ip, name, ..] if expiry.parse::<u64>().is_ok() => {
                if let Ok(ip) = ip.parse() {
                    peers.insert(
                        ip,
                        Peer {
                            name: hostname(name),
                            mac: canonical_mac(mac),
                        },
                    );
                }
            }
            ["lease", ip, "{"] => {
                current_ip = ip.parse().ok();
                current = Peer::default();
            }
            ["hardware", "ethernet", value] => {
                current.mac = canonical_mac(value.trim_end_matches(';'))
            }
            ["client-hostname", value] => {
                current.name = hostname(value.trim_end_matches(';').trim_matches('"'))
            }
            ["}"] => {
                if let Some(ip) = current_ip.take() {
                    peers.insert(ip, std::mem::take(&mut current));
                }
            }
            [field] if field.starts_with("ip_address=") => {
                current_ip = field["ip_address=".len()..].parse().ok()
            }
            [field] if field.starts_with("name=") => {
                current.name = hostname(&field["name=".len()..])
            }
            [field] if field.starts_with("hw_address=") => {
                current.mac = canonical_mac(field["hw_address=".len()..].trim_start_matches("1,"));
            }
            _ => {}
        }
    }
}

fn hostname(name: &str) -> Option<String> {
    let name = name.trim_end_matches('.');
    (!name.is_empty() && name != "*").then(|| name.to_ascii_lowercase())
}

fn canonical_mac(mac: &str) -> Option<String> {
    let pieces: Vec<_> = mac.split([':', '-']).collect();
    if pieces.len() != 6 {
        return None;
    }
    let bytes: Vec<_> = pieces
        .iter()
        .map(|field| u8::from_str_radix(field, 16))
        .collect::<Result<_, _>>()
        .ok()?;
    (bytes.iter().any(|&byte| byte != 0)).then(|| {
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join(":")
    })
}
