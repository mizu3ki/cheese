#[allow(dead_code)]
mod support;

use std::{io::Write, net::SocketAddr, path::Path, time::Duration};

use serde_json::{Value, json};
use support::{
    CHEESE_BOX, DEADLINE, LOOPBACK, Server,
    clash::{SECRET, frame, request, websocket, wire},
    socks_command,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinHandle,
    time::{sleep, timeout},
};

fn config(outbounds: Value) -> Value {
    json!({
        "inbounds":[{"type":"socks","tag":"entry","listen":"127.0.0.1","listen_port":0}],
        "outbounds":outbounds,
        "experimental":{"clash_api":{"external_controller":"127.0.0.1:0","secret":SECRET}}
    })
}

fn direct(tag: &str) -> Value {
    json!({"type":"direct","tag":tag})
}

async fn wait_connections(address: SocketAddr, count: usize) -> Value {
    timeout(DEADLINE, async {
        loop {
            let (status, value) = request(address, "GET", "/connections", "").await;
            assert_eq!(status, 200);
            if value["connections"].as_array().unwrap().len() == count {
                return value;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("connections did not reach expected count")
}

async fn assert_closed(stream: &mut TcpStream) {
    let result = timeout(DEADLINE, stream.read(&mut [0]))
        .await
        .expect("client stream was not closed");
    match result {
        Ok(n) => assert_eq!(n, 0),
        Err(error) => assert!(matches!(
            error.kind(),
            std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
        )),
    }
}

async fn socks_hop(work: &Path, tag: &str, port: u16) -> Server {
    Server::start_config(CHEESE_BOX, work, tag, &json!({
        "inbounds":[{"type":"socks","tag":"hop","listen":"127.0.0.1","listen_port":0}],
        "route":{"rules":[{"inbound":"hop","action":"route","outbound":"local","override_address":"127.0.0.1","override_port":port}]},
        "outbounds":[direct("local")]
    })).await
}

fn hop_outbound(tag: &str, peer: SocketAddr) -> Value {
    json!({"type":"socks","tag":tag,"server":peer.ip(),"server_port":peer.port()})
}

async fn echo_tcp(listener: &TcpListener, client: &mut TcpStream, payload: &[u8]) {
    let (mut origin, _) = timeout(DEADLINE, listener.accept())
        .await
        .expect("selected origin did not receive TCP connection")
        .unwrap();
    roundtrip(client, &mut origin, payload).await;
    // Keep the origin connected so interruption is driven by the selector.
    tokio::spawn(async move {
        let _ = origin.read_to_end(&mut Vec::new()).await;
    });
}

#[tokio::test]
async fn clash_switches_proxy_closes_live_tcp_and_udp_and_restores_selection() {
    timeout(DEADLINE * 3, async {
        let work = tempfile::tempdir().unwrap();
        let first = TcpListener::bind(LOOPBACK).await.unwrap();
        let second = TcpListener::bind(LOOPBACK).await.unwrap();
        let a = socks_hop(work.path(), "hop-a", first.local_addr().unwrap().port()).await;
        let b = socks_hop(work.path(), "hop-b", second.local_addr().unwrap().port()).await;
        let mut config = config(json!([
            {"type":"selector","tag":"pick","outbounds":["a","b"],"interrupt_exist_connections":true},
            hop_outbound("a", a.address("hop")), hop_outbound("b", b.address("hop")), direct("plain"),
        ]));
        config["experimental"]["cache_file"] = json!({"enabled":true,"path":work.path().join("state.redb")});
        config["route"] = json!({"final":"pick","rules":[{"network":"udp","action":"route","outbound":"plain"}]});
        let proxy = Server::start_config(CHEESE_BOX, work.path(), "proxy", &config).await;
        let address = proxy.clash_address().await;
        let (mut tcp, _) = socks_command(proxy.address("entry"), 1, first.local_addr().unwrap()).await;
        echo_tcp(&first, &mut tcp, b"before").await;
        let (udp_control, relay, udp) = udp_flow(&proxy).await;
        let mut connections = websocket(address, "/connections?interval=50").await;
        let snapshot = frame(&mut connections).await;
        assert_eq!(snapshot["connections"].as_array().unwrap().len(), 2);
        assert_eq!(snapshot["uploadTotal"], 9);
        assert_eq!(snapshot["downloadTotal"], 9);
        let id = snapshot["connections"].as_array().unwrap().iter()
            .find(|entry| entry["metadata"]["network"] == "udp").unwrap()["id"].as_str().unwrap();
        assert_eq!(request(address, "DELETE", &format!("/connections/{id}"), "").await.0, 204);
        wait_connections(address, 1).await;
        assert_eq!(request(address, "PUT", "/proxies/pick", r#"{"name":"b"}"#).await.0, 204);
        assert_closed(&mut tcp).await;
        wait_connections(address, 0).await;
        drop((connections, udp_control, relay, udp));

        let (mut tcp, _) = socks_command(proxy.address("entry"), 1, first.local_addr().unwrap()).await;
        echo_tcp(&second, &mut tcp, b"after").await;
        let snapshot = wait_connections(address, 1).await;
        assert_eq!(snapshot["connections"][0]["chains"], json!(["b","pick"]));
        assert_eq!(request(address, "DELETE", "/connections", "").await.0, 204);
        assert_closed(&mut tcp).await;
        proxy.stop().await;

        let proxy = Server::start_config(CHEESE_BOX, work.path(), "restarted", &config).await;
        let address = proxy.clash_address().await;
        assert_eq!(request(address, "GET", "/proxies/pick", "").await.1["now"], "b");
        proxy.stop().await;
        a.stop().await;
        b.stop().await;
    }).await.expect("Clash TCP/UDP control test timed out");
}

async fn udp_flow(proxy: &Server) -> (TcpStream, SocketAddr, UdpSocket) {
    let dns = UdpSocket::bind(LOOPBACK).await.unwrap();
    let target = dns.local_addr().unwrap();
    let datagrams = UdpSocket::bind(LOOPBACK).await.unwrap();
    let (control, relay) =
        socks_command(proxy.address("entry"), 3, datagrams.local_addr().unwrap()).await;
    let mut packet = [0, 0, 0, 1, 127, 0, 0, 1].to_vec();
    packet.extend_from_slice(&target.port().to_be_bytes());
    packet.extend_from_slice(b"udp");
    datagrams.send_to(&packet, relay).await.unwrap();
    let mut buffer = [0; 64];
    let (size, peer) = dns.recv_from(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..size], b"udp");
    dns.send_to(&buffer[..size], peer).await.unwrap();
    let (size, _) = datagrams.recv_from(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..size], &packet);
    (control, SocketAddr::V4(relay), datagrams)
}

#[tokio::test]
async fn clash_changes_dns_mode_and_flushes_fakeip_storage() {
    let work = tempfile::tempdir().unwrap();
    let mut config = config(json!([direct("plain")]));
    config["experimental"]["cache_file"] =
        json!({"enabled":true,"path":work.path().join("state.redb"),"store_fakeip":true});
    config["dns"] = json!({
        "servers":[{"type":"local","tag":"local"},{"type":"fakeip","tag":"fake","inet4_range":"198.18.0.0/24"}],
        "rules":[
            {"clash_mode":"Rule","domain":"switch.test","action":"predefined","answer":["switch.test. 60 IN A 192.0.2.1"]},
            {"clash_mode":"Direct","domain":"switch.test","action":"predefined","answer":["switch.test. 60 IN A 192.0.2.2"]},
            {"domain_suffix":".fake.test","action":"route","server":"fake"}
        ]
    });
    let proxy = Server::start_config(CHEESE_BOX, work.path(), "proxy", &config).await;
    let address = proxy.clash_address().await;
    dns_answer(address, "switch.test", "192.0.2.1").await;
    let mut logs = websocket(address, "/logs?level=info").await;
    assert_eq!(
        request(address, "PATCH", "/configs", r#"{"mode":"direct"}"#)
            .await
            .0,
        204
    );
    let update = frame(&mut logs).await;
    assert_eq!(update["type"], "info");
    assert!(
        update["payload"]
            .as_str()
            .unwrap()
            .contains("Clash mode changed")
    );
    drop(logs);
    dns_answer(address, "switch.test", "192.0.2.2").await;
    dns_answer(address, "a.fake.test", "198.18.0.2").await;
    dns_answer(address, "b.fake.test", "198.18.0.3").await;
    assert_eq!(
        request(address, "POST", "/cache/fakeip/flush", "").await.0,
        204
    );
    assert_eq!(
        request(address, "POST", "/cache/dns/flush", "").await.0,
        204
    );
    proxy.stop().await;

    let proxy = Server::start_config(CHEESE_BOX, work.path(), "restarted", &config).await;
    let address = proxy.clash_address().await;
    assert_eq!(
        request(address, "GET", "/configs", "").await.1["mode"],
        "Direct"
    );
    dns_answer(address, "b.fake.test", "198.18.0.2").await;
    proxy.stop().await;
}

async fn dns_answer(address: SocketAddr, name: &str, expected: &str) {
    let (status, answer) = request(
        address,
        "GET",
        &format!("/dns/query?name={name}&type=A"),
        "",
    )
    .await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["Answer"][0]["data"], expected, "{answer}");
}

struct HttpFixture {
    address: SocketAddr,
    task: JoinHandle<()>,
}

impl HttpFixture {
    async fn serve(body: impl Fn() -> Vec<u8> + Send + 'static) -> Self {
        let listener = TcpListener::bind(LOOPBACK).await.unwrap();
        let address = listener.local_addr().unwrap();
        let body = std::sync::Arc::new(std::sync::Mutex::new(body));
        let task = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let body = body.clone();
                tokio::spawn(async move {
                    let mut header = Vec::new();
                    // The unhealthy group member sends SOCKS bytes instead of HTTP.
                    let Ok(first) = stream.read_u8().await else {
                        return;
                    };
                    if first == 5 {
                        return;
                    }
                    header.push(first);
                    while !header.ends_with(b"\r\n\r\n") {
                        let Ok(byte) = stream.read_u8().await else {
                            return;
                        };
                        header.push(byte);
                    }
                    let content = body.lock().unwrap()();
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                        content.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    if !header.starts_with(b"HEAD ") {
                        let _ = stream.write_all(&content).await;
                    }
                });
            }
        });
        Self { address, task }
    }

    fn url(&self) -> String {
        format!("http://{}/fixture", self.address)
    }
}

impl Drop for HttpFixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test]
async fn clash_group_probe_respects_member_capabilities_and_tracks_history() {
    let work = tempfile::tempdir().unwrap();
    let fixture = HttpFixture::serve(Vec::new).await;
    let mut config = config(json!([
        direct("healthy"),
        {"type":"socks","tag":"other","server":"127.0.0.1","server_port":fixture.address.port()},
        {"type":"urltest","tag":"automatic","outbounds":["other","healthy"],"url":fixture.url(),"interval":"1s"}
    ]));
    config["route"] = json!({"final":"automatic"});
    let proxy = Server::start_config(CHEESE_BOX, work.path(), "proxy", &config).await;
    let address = proxy.clash_address().await;
    let (status, result) = request(address, "GET", "/group/automatic/delay?timeout=600", "").await;
    assert_eq!(status, 200, "{result}");
    assert!(result["healthy"].is_u64(), "{result}");
    assert!(result.get("other").is_none());
    let info = request(address, "GET", "/proxies/automatic", "").await.1;
    assert_eq!(info["now"], "healthy");
    assert!(info["history"][0]["delay"].is_u64());
    proxy.stop().await;
}

#[tokio::test]
async fn clash_serves_and_upgrades_dashboard_and_checks_browser_auth() {
    let work = tempfile::tempdir().unwrap();
    let valid = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let shared = valid.clone();
    let fixture = HttpFixture::serve(move || {
        if shared.load(std::sync::atomic::Ordering::Relaxed) {
            archive()
        } else {
            b"invalid zip".to_vec()
        }
    })
    .await;
    let ui = work.path().join("dashboard");
    std::fs::create_dir(&ui).unwrap();
    std::fs::write(ui.join("index.html"), "old dashboard").unwrap();
    let mut config = config(json!([direct("plain")]));
    let options = &mut config["experimental"]["clash_api"];
    options["external_ui"] = json!(ui);
    options["external_ui_download_url"] = json!(fixture.url());
    options["external_ui_download_detour"] = json!("plain");
    options["access_control_allow_origin"] = json!(["https://dashboard.test"]);
    options["access_control_allow_private_network"] = json!(true);
    let proxy = Server::start_config(CHEESE_BOX, work.path(), "proxy", &config).await;
    let address = proxy.clash_address().await;
    assert_eq!(wire(address, "GET", "/proxies", "", "").await.0, 401);
    let (status, headers, _) = wire(address,"OPTIONS","/proxies","","Origin: https://dashboard.test\r\nAccess-Control-Request-Method: GET\r\nAccess-Control-Request-Private-Network: true\r\n").await;
    assert_eq!(status, 204);
    assert!(headers.contains("access-control-allow-private-network: true"));
    assert!(headers.contains("access-control-allow-origin: https://dashboard.test"));
    assert_eq!(request(address, "GET", "/ui/", "").await.1, "old dashboard");
    let (status, response) = request(address, "POST", "/upgrade/ui", "").await;
    assert_eq!(status, 200, "{response}");
    assert_eq!(request(address, "GET", "/ui/", "").await.1, "new dashboard");
    valid.store(false, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(request(address, "POST", "/upgrade/ui", "").await.0, 500);
    assert_eq!(request(address, "GET", "/ui/", "").await.1, "new dashboard");
    proxy.stop().await;
}

fn archive() -> Vec<u8> {
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    zip.start_file(
        "release/index.html",
        zip::write::SimpleFileOptions::default(),
    )
    .unwrap();
    zip.write_all(b"new dashboard").unwrap();
    zip.finish().unwrap().into_inner()
}

#[tokio::test]
async fn clash_changes_a_multiplex_detour_while_previous_streams_drain() {
    timeout(DEADLINE * 3, async {
        let work = tempfile::tempdir().unwrap();
        let first = TcpListener::bind(LOOPBACK).await.unwrap();
        let second = TcpListener::bind(LOOPBACK).await.unwrap();
        let remote_a =
            trojan_hop(work.path(), "remote-a", first.local_addr().unwrap().port()).await;
        let remote_b =
            trojan_hop(work.path(), "remote-b", second.local_addr().unwrap().port()).await;
        let a = socks_hop(work.path(), "dial-a", remote_a.address("hop-a").port()).await;
        let b = socks_hop(work.path(), "dial-b", remote_b.address("hop-a").port()).await;
        let mut trojan = support::trojan_outbound("hop-a", remote_a.address("hop-a"));
        trojan["multiplex"] = json!({"enabled":true,"protocol":"yamux","max_connections":1});
        trojan["detour"] = json!("carrier");
        let mut config = config(json!([
            trojan, {"type":"selector","tag":"carrier","outbounds":["a","b"]},
            hop_outbound("a", a.address("hop")), hop_outbound("b", b.address("hop")),
        ]));
        config["route"] = json!({"final":"hop-a"});
        let proxy = Server::start_config(CHEESE_BOX, work.path(), "mux", &config).await;
        let address = proxy.clash_address().await;

        let target = first.local_addr().unwrap();
        let (mut previous, _) = socks_command(proxy.address("entry"), 1, target).await;
        let (mut old_origin, _) = first.accept().await.unwrap();
        roundtrip(&mut previous, &mut old_origin, b"old").await;
        assert_eq!(
            request(address, "PUT", "/proxies/carrier", r#"{"name":"b"}"#)
                .await
                .0,
            204
        );

        let (mut next, _) = socks_command(proxy.address("entry"), 1, target).await;
        echo_tcp(&second, &mut next, b"new").await;
        roundtrip(&mut previous, &mut old_origin, b"still open").await;
        proxy.stop().await;
        a.stop().await;
        b.stop().await;
        remote_a.stop().await;
        remote_b.stop().await;
    })
    .await
    .expect("selector/multiplex test timed out");
}

async fn trojan_hop(work: &Path, tag: &str, port: u16) -> Server {
    let mut inbound = support::trojan_inbound("hop-a");
    inbound["multiplex"] = json!({"enabled":true});
    Server::start_config(CHEESE_BOX, work, tag, &json!({
        "inbounds":[inbound],
        "outbounds":[direct("local")],
        "route":{"rules":[{"inbound":"hop-a","action":"route","outbound":"local","override_address":"127.0.0.1","override_port":port}]}
    })).await
}

async fn roundtrip(client: &mut TcpStream, origin: &mut TcpStream, payload: &[u8]) {
    client.write_all(payload).await.unwrap();
    let mut buffer = vec![0; payload.len()];
    origin.read_exact(&mut buffer).await.unwrap();
    assert_eq!(buffer, payload);
    origin.write_all(payload).await.unwrap();
    client.read_exact(&mut buffer).await.unwrap();
    assert_eq!(buffer, payload);
}
