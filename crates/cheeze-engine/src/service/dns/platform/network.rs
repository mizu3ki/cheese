use std::{
    collections::HashSet,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
    time::Duration,
};

use cheeze_dns::{Message, ResponseCode};
use nix::{
    ifaddrs::getifaddrs,
    net::if_::{InterfaceFlags, if_nametoindex},
};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::{
    net::UdpSocket,
    sync::Mutex,
    task::JoinSet,
    time::{Instant, timeout},
};

use super::response;

struct Interface {
    name: String,
    address: IpAddr,
}

fn interfaces() -> io::Result<Vec<Interface>> {
    let mut result = Vec::new();
    for entry in getifaddrs()? {
        if !entry
            .flags
            .contains(InterfaceFlags::IFF_UP | InterfaceFlags::IFF_MULTICAST)
            || entry.flags.contains(InterfaceFlags::IFF_LOOPBACK)
        {
            continue;
        }
        let Some(address) = entry.address else {
            continue;
        };
        let address = address
            .as_sockaddr_in()
            .map(|address| address.ip().into())
            .or_else(|| address.as_sockaddr_in6().map(|address| address.ip().into()));
        if let Some(address) = address {
            result.push(Interface {
                name: entry.interface_name,
                address,
            });
        }
    }
    Ok(result)
}

pub(in crate::service::dns) struct Dhcp {
    interface: Option<String>,
    lease: Mutex<Option<(IpAddr, Instant, Offer)>>,
}

struct Offer {
    servers: Vec<SocketAddr>,
    domains: Vec<String>,
}

impl Dhcp {
    pub fn new(interface: Option<String>) -> Self {
        Self {
            interface,
            lease: Mutex::new(None),
        }
    }

    pub async fn servers(&self) -> io::Result<Vec<SocketAddr>> {
        let interfaces = interfaces()?;
        let default = self.interface.clone().or_else(default_interface);
        let interface = interfaces
            .iter()
            .find(|entry| {
                entry.address.is_ipv4() && default.as_ref().is_none_or(|name| name == &entry.name)
            })
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "DHCP interface has no IPv4 address",
                )
            })?;
        let IpAddr::V4(ip) = interface.address else {
            unreachable!()
        };
        let mut lease = self.lease.lock().await;
        if let Some((address, deadline, servers)) = lease.as_ref()
            && *address == interface.address
            && *deadline > Instant::now()
        {
            return Ok(servers.servers.clone());
        }
        let offer = discover(&interface.name, ip).await?;
        let servers = offer.servers.clone();
        *lease = Some((
            interface.address,
            Instant::now() + Duration::from_secs(60),
            offer,
        ));
        Ok(servers)
    }

    pub async fn refresh(&self, mut shutdown: tokio::sync::watch::Receiver<()>) -> io::Result<()> {
        loop {
            tokio::select! {
                _ = shutdown.changed() => return Ok(()),
                result = self.servers() => {
                    if let Err(error) = result {
                        tracing::debug!(%error, "DHCP DNS refresh did not find a server");
                    }
                }
            }
            tokio::select! {
                _ = shutdown.changed() => return Ok(()),
                () = tokio::time::sleep(Duration::from_secs(60)) => {}
            }
        }
    }

    pub fn prefers(&self, name: &str) -> bool {
        let Ok(lease) = self.lease.try_lock() else {
            return false;
        };
        lease.as_ref().is_some_and(|(_, _, offer)| {
            offer
                .domains
                .iter()
                .any(|domain| super::matches_domain(name, domain))
        })
    }
}

fn default_interface() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let routes = std::fs::read_to_string("/proc/net/route").ok()?;
        routes.lines().skip(1).find_map(|line| {
            let mut words = line.split_whitespace();
            let interface = words.next()?;
            (words.next()? == "00000000").then(|| interface.to_owned())
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

async fn discover(interface: &str, address: Ipv4Addr) -> io::Result<Offer> {
    let mac = getifaddrs()?
        .filter(|entry| entry.interface_name == interface)
        .filter_map(|entry| {
            entry
                .address
                .and_then(|address| address.as_link_addr().and_then(|link| link.addr()))
        })
        .next()
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "DHCP interface has no Ethernet address",
            )
        })?;
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    socket.set_broadcast(true)?;
    socket.set_nonblocking(true)?;
    #[cfg(target_os = "linux")]
    socket.bind_device(Some(interface.as_bytes()))?;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    socket.bind_device_by_index_v4(std::num::NonZeroU32::new(if_nametoindex(interface)?))?;
    let bind_ip = if cfg!(target_os = "linux") {
        Ipv4Addr::BROADCAST
    } else {
        Ipv4Addr::UNSPECIFIED
    };
    socket.bind(&SocketAddr::from((bind_ip, 68)).into())?;
    let socket = UdpSocket::from_std(socket.into())?;
    let remote = (Ipv4Addr::BROADCAST, 67).into();
    let result = discover_servers(&socket, remote, mac).await;
    tracing::trace!(%interface, %address, success = result.is_ok(), "DHCP DNS discovery");
    result
}

async fn discover_servers(
    socket: &UdpSocket,
    remote: SocketAddr,
    mac: [u8; 6],
) -> io::Result<Offer> {
    let id = fastrand::u32(..).to_be_bytes();
    let request = dhcp_discover(mac, id);
    socket.send_to(&request, remote).await?;
    timeout(Duration::from_secs(4), async {
        let mut packet = [0u8; 1500];
        loop {
            let (size, peer) = socket.recv_from(&mut packet).await?;
            if peer.port() == remote.port()
                && let Some(servers) = dhcp_servers(&packet[..size], id)
            {
                return Ok(servers);
            }
        }
    })
    .await?
}

fn dhcp_discover(mac: [u8; 6], id: [u8; 4]) -> Vec<u8> {
    let mut packet = vec![0; 240];
    packet[0] = 1; // BOOTREQUEST
    packet[1] = 1; // Ethernet
    packet[2] = 6;
    packet[4..8].copy_from_slice(&id);
    packet[10] = 0x80; // Ask the server to broadcast the offer.
    packet[28..34].copy_from_slice(&mac);
    packet[236..240].copy_from_slice(&[99, 130, 83, 99]);
    packet.extend_from_slice(&[53, 1, 1, 55, 3, 6, 15, 119, 255]); // DISCOVER, request DNS options.
    packet.resize(300, 0);
    packet
}

fn dhcp_servers(packet: &[u8], id: [u8; 4]) -> Option<Offer> {
    if packet.first()? != &2
        || packet.get(4..8)? != id
        || packet.get(236..240)? != [99, 130, 83, 99]
    {
        return None;
    }
    let mut data = &packet[240..];
    let mut result = Vec::new();
    let mut domains = Vec::new();
    let mut search = Vec::new();
    let mut offered = false;
    while let Some((&option, rest)) = data.split_first() {
        data = rest;
        match option {
            0 => continue,
            255 => break,
            _ => {}
        }
        let (&size, rest) = data.split_first()?;
        let (value, rest) = rest.split_at_checked(usize::from(size))?;
        data = rest;
        if option == 53 && value == [2] {
            offered = true;
        }
        if option == 15
            && let Ok(domain) = std::str::from_utf8(value)
        {
            domains.push(domain.trim_end_matches('.').to_ascii_lowercase());
        }
        if option == 119 {
            search.extend_from_slice(value);
        }
        if option == 6 && value.len() % 4 == 0 {
            result.extend(
                value
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|chunk| SocketAddr::from(([chunk[0], chunk[1], chunk[2], chunk[3]], 53))),
            );
        }
    }
    if let Some(search) = domain_search(&search).filter(|search| !search.is_empty()) {
        domains = search;
    }
    (offered && !result.is_empty()).then_some(Offer {
        servers: result,
        domains,
    })
}

fn domain_search(packet: &[u8]) -> Option<Vec<String>> {
    use hickory_proto::{
        rr::Name,
        serialize::binary::{BinDecodable, BinDecoder},
    };
    let mut decoder = BinDecoder::new(packet);
    let mut domains = Vec::new();
    while !decoder.is_empty() {
        let name = Name::read(&mut decoder).ok()?.to_ascii();
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        if !name.is_empty() {
            domains.push(name);
        }
    }
    Some(domains)
}

pub(super) async fn mdns(query: &Message, names: &[String]) -> io::Result<Message> {
    let mut tasks = JoinSet::new();
    let mut visited = HashSet::new();
    for interface in interfaces()? {
        if !names.is_empty() && !names.contains(&interface.name) {
            continue;
        }
        if !visited.insert((interface.name.clone(), interface.address.is_ipv4())) {
            continue;
        }
        let mut query = query.clone();
        query.metadata.recursion_desired = false;
        query.edns = None;
        tasks.spawn(async move { mdns_on(interface, &query).await });
    }
    let mut answer = response(query, ResponseCode::NXDomain);
    while let Some(result) = tasks.join_next().await {
        if let Ok(Ok(reply)) = result {
            answer.metadata.response_code = ResponseCode::NoError;
            for record in reply.answers {
                if !answer.answers.contains(&record) {
                    answer.answers.push(record);
                }
            }
            for record in reply.additionals {
                if !answer.additionals.contains(&record) {
                    answer.additionals.push(record);
                }
            }
        }
    }
    Ok(answer)
}

async fn mdns_on(interface: Interface, query: &Message) -> io::Result<Message> {
    let (socket, remote) = multicast_socket(&interface)?;
    mdns_query(&socket, remote, query).await
}

async fn mdns_query(
    socket: &UdpSocket,
    remote: SocketAddr,
    query: &Message,
) -> io::Result<Message> {
    let packet = query.to_vec().map_err(io::Error::other)?;
    socket.send_to(&packet, remote).await?;
    let mut buffer = [0; 9000];
    timeout(Duration::from_millis(800), async {
        loop {
            let (size, peer) = socket.recv_from(&mut buffer).await?;
            if peer.port() != remote.port() {
                continue;
            }
            let Ok(answer) = Message::from_vec(&buffer[..size]) else {
                continue;
            };
            if answer.metadata.id == query.metadata.id
                && answer.metadata.message_type == cheeze_dns::MessageType::Response
                && answer.answers.iter().any(|record| {
                    use cheeze_dns::RecordType;
                    let question = &query.queries[0];
                    record.name == *question.name()
                        && (record.record_type() == question.query_type()
                            || record.record_type() == RecordType::CNAME
                            || question.query_type() == RecordType::ANY)
                })
            {
                return Ok(answer);
            }
        }
    })
    .await?
}

fn multicast_socket(interface: &Interface) -> io::Result<(UdpSocket, SocketAddr)> {
    let domain = if interface.address.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    let (local, remote) = match interface.address {
        IpAddr::V4(address) => {
            socket.set_multicast_if_v4(&address)?;
            socket.set_multicast_ttl_v4(255)?;
            ((address, 0).into(), ([224, 0, 0, 251], 5353).into())
        }
        IpAddr::V6(address) => {
            let scope = if_nametoindex(interface.name.as_str())?;
            socket.set_multicast_if_v6(scope)?;
            socket.set_multicast_hops_v6(255)?;
            let group = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);
            (
                SocketAddrV6::new(address, 0, 0, scope).into(),
                SocketAddrV6::new(group, 5353, 0, scope).into(),
            )
        }
    };
    let local: SocketAddr = local;
    socket.bind(&local.into())?;
    socket.set_nonblocking(true)?;
    Ok((UdpSocket::from_std(socket.into())?, remote))
}

pub(super) fn is_mdns(name: &str) -> bool {
    name == "local"
        || name.ends_with(".local")
        || name.ends_with(".254.169.in-addr.arpa")
        || ["8", "9", "a", "b"].iter().any(|prefix| {
            name.strip_suffix(".e.f.ip6.arpa")
                .and_then(|root| root.rsplit('.').next())
                == Some(prefix)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_dns_servers_only_from_matching_dhcp_offers() {
        let mut ack = dhcp_discover([2, 3, 4, 5, 6, 7], [1, 2, 3, 4]);
        ack[0] = 2;
        ack.truncate(240);
        ack.extend_from_slice(&[53, 1, 2, 6, 8, 192, 0, 2, 10, 192, 0, 2, 11, 255]);
        assert_eq!(dhcp_servers(&ack, [1, 2, 3, 4]).unwrap().servers.len(), 2);
        assert!(dhcp_servers(&ack, [4, 3, 2, 1]).is_none());
        assert!(dhcp_servers(&ack[..245], [1, 2, 3, 4]).is_none());
    }

    #[tokio::test]
    async fn discovers_dns_servers_from_a_dhcp_peer() {
        let responder = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let remote = responder.local_addr().unwrap();
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let fixture = tokio::spawn(async move {
            let mut request = [0; 300];
            let (size, peer) = responder.recv_from(&mut request).await.unwrap();
            assert_eq!(size, request.len());
            assert_eq!(request[0], 1);
            assert_eq!(&request[28..34], &[0x02, 3, 4, 5, 6, 7]);
            assert_eq!(&request[240..243], &[53, 1, 1]);
            request[0] = 2;
            request[240..250].copy_from_slice(&[53, 1, 2, 6, 4, 192, 0, 2, 53, 255]);
            responder.send_to(&request[..250], peer).await.unwrap();
        });
        let servers = discover_servers(&client, remote, [0x02, 3, 4, 5, 6, 7])
            .await
            .unwrap();
        assert_eq!(
            servers.servers,
            vec![SocketAddr::from(([192, 0, 2, 53], 53))]
        );
        fixture.await.unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn mdns_queries_a_multicast_peer_on_the_selected_interface() {
        let Some(interface) = interfaces()
            .unwrap()
            .into_iter()
            .find(|interface| interface.address.is_ipv4())
        else {
            eprintln!("skipping mDNS fixture because no multicast-capable IPv4 link is available");
            return;
        };
        let IpAddr::V4(ip) = interface.address else {
            unreachable!()
        };
        let group = Ipv4Addr::new(224, 0, 0, 251);
        let fixture = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        fixture
            .bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)).into())
            .unwrap();
        fixture.join_multicast_v4(&group, &ip).unwrap();
        fixture.set_nonblocking(true).unwrap();
        let fixture = UdpSocket::from_std(fixture.into()).unwrap();
        let port = fixture.local_addr().unwrap().port();
        let (query_socket, mut destination) = multicast_socket(&interface).unwrap();
        destination.set_port(port);

        let responder = tokio::spawn(async move {
            let mut packet = [0; 512];
            let (size, requestor) = fixture.recv_from(&mut packet).await.unwrap();
            let request = Message::from_vec(&packet[..size]).unwrap();
            assert_eq!(
                request.queries[0].name().to_ascii(),
                "cheeze-fixture.local."
            );
            let answer = super::super::host_response(&request, [IpAddr::from([192, 0, 2, 17])], 10);
            fixture
                .send_to(&answer.to_vec().unwrap(), requestor)
                .await
                .unwrap();
        });
        let query =
            cheeze_dns::named_query("cheeze-fixture.local.", cheeze_dns::RecordType::A).unwrap();
        let reply = mdns_query(&query_socket, destination, &query)
            .await
            .unwrap();
        assert_eq!(
            reply.answers[0].data.ip_addr(),
            Some(IpAddr::from([192, 0, 2, 17]))
        );
        responder.await.unwrap();
    }
}
