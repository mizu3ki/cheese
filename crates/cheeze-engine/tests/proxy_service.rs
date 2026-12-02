use std::{
    io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    time::Duration,
};

use cheeze_engine::{config::Config, service::Service};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::oneshot,
    task::{JoinHandle, LocalSet, spawn_local},
    time::{sleep, timeout},
};

const DEADLINE: Duration = Duration::from_secs(5);
const LOOPBACK: (Ipv4Addr, u16) = (Ipv4Addr::LOCALHOST, 0);

struct Proxy {
    listen: SocketAddr,
    stop: oneshot::Sender<()>,
    task: JoinHandle<io::Result<()>>,
}

impl Proxy {
    async fn start() -> Self {
        let config = Config::parse(
            r#"{
                "inbounds": [{"type":"socks","tag":"test-in","listen":"127.0.0.1","listen_port":0}],
                "outbounds": [{"type":"direct","tag":"selected"}],
                "route": {"rules":[
                    {"inbound":"test-in","action":"route","outbound":"selected"},
                    {"action":"reject"}
                ]}
            }"#,
        )
        .unwrap();
        let service = Service::bind(&config).await.unwrap();
        let listen = service.local_addr().unwrap();
        let (stop, shutdown) = oneshot::channel();
        let task = spawn_local(service.run_until(async {
            let _ = shutdown.await;
            Ok(())
        }));
        Self { listen, stop, task }
    }

    async fn stop(self) {
        self.stop.send(()).unwrap();
        timeout(DEADLINE, self.task)
            .await
            .expect("proxy shutdown timed out")
            .unwrap()
            .unwrap();
    }
}

fn ipv4(address: SocketAddr) -> SocketAddrV4 {
    match address {
        SocketAddr::V4(address) => address,
        SocketAddr::V6(_) => panic!("expected IPv4 loopback, got {address}"),
    }
}

async fn socks_command(
    listener: SocketAddr,
    command: u8,
    destination: SocketAddrV4,
) -> (TcpStream, SocketAddrV4) {
    let mut client = TcpStream::connect(listener).await.unwrap();
    client.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0; 2];
    client.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);

    let mut request = vec![5, command, 0, 1];
    request.extend(destination.ip().octets());
    request.extend(destination.port().to_be_bytes());
    client.write_all(&request).await.unwrap();

    let mut reply = [0; 10];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    let ip = Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]);
    let port = u16::from_be_bytes([reply[8], reply[9]]);
    (client, SocketAddrV4::new(ip, port))
}

async fn rebind_udp(address: SocketAddr) -> UdpSocket {
    timeout(Duration::from_secs(1), async {
        loop {
            match UdpSocket::bind(address).await {
                Ok(socket) => return socket,
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
                    sleep(Duration::from_millis(10)).await;
                }
                Err(error) => panic!("could not bind UDP address {address}: {error}"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("UDP address {address} still bound after control closed"))
}

#[tokio::test]
async fn routes_socks5_tcp_and_closes_active_connections_and_listener() {
    LocalSet::new()
        .run_until(timeout(DEADLINE, async {
            let proxy = Proxy::start().await;
            let destination = TcpListener::bind(LOOPBACK).await.unwrap();
            let (mut client, _) =
                socks_command(proxy.listen, 1, ipv4(destination.local_addr().unwrap())).await;
            let (mut origin, _) = destination.accept().await.unwrap();

            origin.write_all(b"hello").await.unwrap();
            let mut greeting = [0; 5];
            client.read_exact(&mut greeting).await.unwrap();
            assert_eq!(&greeting, b"hello");

            client.write_all(b"client payload").await.unwrap();
            let mut payload = [0; 14];
            origin.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"client payload");

            let listen = proxy.listen;
            proxy.stop().await;
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(origin.read(&mut [0]).await.unwrap(), 0);
            TcpListener::bind(listen)
                .await
                .expect("TCP listener still bound after shutdown");
        }))
        .await
        .expect("TCP lifecycle timed out");
}

#[tokio::test]
async fn relays_socks5_udp_to_two_targets_and_releases_the_association() {
    LocalSet::new()
        .run_until(timeout(DEADLINE, async {
            let proxy = Proxy::start().await;
            let socket = UdpSocket::bind(LOOPBACK).await.unwrap();
            let (mut control, relay) =
                socks_command(proxy.listen, 3, ipv4(socket.local_addr().unwrap())).await;
            let first = UdpSocket::bind(LOOPBACK).await.unwrap();
            let second = UdpSocket::bind(LOOPBACK).await.unwrap();

            let mut received = [0; 1024];
            let mut proxy_addresses = vec![SocketAddr::V4(relay)];
            for (target, payload) in [
                (&first, &b"first"[..]),
                (&second, &b"a different datagram"[..]),
            ] {
                let destination = ipv4(target.local_addr().unwrap());
                let mut packet = vec![0, 0, 0, 1];
                packet.extend(destination.ip().octets());
                packet.extend(destination.port().to_be_bytes());
                packet.extend(payload);
                socket.send_to(&packet, relay).await.unwrap();

                let (length, forwarder) = target.recv_from(&mut received).await.unwrap();
                assert_eq!(&received[..length], payload);
                proxy_addresses.push(forwarder);
                target.send_to(payload, forwarder).await.unwrap();

                let (length, sender) = socket.recv_from(&mut received).await.unwrap();
                assert_eq!(sender, SocketAddr::V4(relay));
                assert_eq!(&received[..length], packet);
            }

            control.shutdown().await.unwrap();
            assert_eq!(control.read(&mut [0]).await.unwrap(), 0);
            let mut released = Vec::new();
            for address in proxy_addresses {
                released.push(rebind_udp(address).await);
            }
            proxy.stop().await;
        }))
        .await
        .expect("UDP lifecycle timed out");
}
