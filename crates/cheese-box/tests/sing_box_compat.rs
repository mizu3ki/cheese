mod support;

#[path = "support/shadowsocks_reference.rs"]
mod shadowsocks_reference;

use std::{
    env,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use serde_json::{Value, json};
use support::{
    BODY, CHEESE_BOX, LOOPBACK, Origin, Server, fetch, quic_inbound, quic_outbound, socks_command,
    trojan_inbound, trojan_outbound,
};
use tokio::{net::UdpSocket, process::Command, task::JoinHandle};

fn sing_box() -> PathBuf {
    env::var_os("SING_BOX_BIN")
        .map(|path| {
            PathBuf::from(path)
                .canonicalize()
                .expect("invalid SING_BOX_BIN")
        })
        .expect("use cargo xtask test-compat to prepare the pinned sing-box binary")
}

#[tokio::test]
async fn trojan_interoperates_in_both_directions() {
    let sing_box = sing_box();
    let cheese_box = Path::new(CHEESE_BOX);
    for (direction, client_bin, server_bin) in [
        ("cheese-to-sing", cheese_box, sing_box.as_path()),
        ("sing-to-cheese", sing_box.as_path(), cheese_box),
    ] {
        let work = tempfile::tempdir().unwrap();
        let origin = Origin::start().await;
        let server = Server::start(
            server_bin,
            work.path(),
            direction,
            &[trojan_inbound("hop-a")],
        )
        .await;
        let config = json!({"log":{"disabled":true}, "outbounds":[trojan_outbound("hop-a", server.address("hop-a"))]});
        let result = fetch(
            Command::new(client_bin),
            work.path(),
            direction,
            &config,
            Some("hop-a"),
            &origin.url("127.0.0.1"),
        )
        .await;
        assert!(
            result.status.success(),
            "{direction}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(result.stdout, BODY, "{direction}");
        origin.served().await;
        server.stop().await;
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Question {
    name: String,
    kind: u16,
}

#[tokio::test]
async fn trojan_utls_presets_connect_to_sing_box() {
    let reference = sing_box();
    let work = tempfile::tempdir().unwrap();
    let server = Server::start(&reference, work.path(), "utls", &[trojan_inbound("hop-a")]).await;
    for (label, utls) in [
        ("default", json!({"enabled": true})),
        (
            "firefox",
            json!({"enabled": true, "fingerprint": "firefox"}),
        ),
    ] {
        let origin = Origin::start().await;
        let mut outbound = trojan_outbound("hop-a", server.address("hop-a"));
        outbound["tls"]["utls"] = utls;
        let config = json!({"outbounds":[outbound]});
        let result = fetch(
            Command::new(CHEESE_BOX),
            work.path(),
            label,
            &config,
            Some("hop-a"),
            &origin.url("127.0.0.1"),
        )
        .await;
        assert!(
            result.status.success(),
            "{label}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(result.stdout, BODY, "{label}");
        origin.served().await;
    }
    server.stop().await;
}

struct Resolver {
    address: SocketAddr,
    questions: Arc<Mutex<Vec<Question>>>,
    task: JoinHandle<()>,
}

impl Resolver {
    async fn start() -> Self {
        let socket = UdpSocket::bind(LOOPBACK).await.unwrap();
        let address = socket.local_addr().unwrap();
        let questions = Arc::new(Mutex::new(Vec::new()));
        let observed = questions.clone();
        let task = tokio::spawn(async move {
            let mut buffer = [0; 1500];
            loop {
                let (length, peer) = socket.recv_from(&mut buffer).await.unwrap();
                let query = &buffer[..length];
                let (question, end) = read_question(query);
                let has_answer = question.kind == 1;
                observed.lock().unwrap().push(question);
                let mut reply = query[..2].to_vec();
                reply.extend([0x81, 0x80, 0, 1, 0, u8::from(has_answer), 0, 0, 0, 0]);
                reply.extend(&query[12..end]);
                if has_answer {
                    // Pointer to the question name, IN A, TTL 60, 127.0.0.1.
                    reply.extend([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
                }
                socket.send_to(&reply, peer).await.unwrap();
            }
        });
        Self {
            address,
            questions,
            task,
        }
    }

    fn config(&self, tag: &str) -> Value {
        json!({"type":"udp", "tag":tag, "server":"127.0.0.1", "server_port":self.address.port()})
    }

    fn observed(&self) -> Vec<Question> {
        let mut questions = self.questions.lock().unwrap().clone();
        questions.sort_unstable();
        questions.dedup();
        questions
    }
}

impl Drop for Resolver {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn read_question(query: &[u8]) -> (Question, usize) {
    assert_eq!(&query[4..6], &[0, 1], "expected one DNS question");
    let mut end = 12;
    let mut labels = Vec::new();
    loop {
        let length = usize::from(query[end]);
        end += 1;
        if length == 0 {
            break;
        }
        assert!(length <= 63, "expected an uncompressed question name");
        labels.push(std::str::from_utf8(&query[end..end + length]).unwrap());
        end += length;
    }
    let kind = u16::from_be_bytes([query[end], query[end + 1]]);
    assert_eq!(&query[end + 2..end + 4], &[0, 1], "expected IN class");
    (
        Question {
            name: labels.join(".").to_ascii_lowercase(),
            kind,
        },
        end + 4,
    )
}

#[derive(Clone, Copy, Debug)]
enum DnsCase {
    LegacyRule,
    DefaultResolver,
    OutboundResolver,
}

#[derive(Debug, PartialEq, Eq)]
struct Observation {
    body: Vec<u8>,
    questions: [Vec<Question>; 2],
}

async fn observe_dns(binary: &Path, case: DnsCase) -> Observation {
    let work = tempfile::tempdir().unwrap();
    let first = Resolver::start().await;
    let second = Resolver::start().await;
    let origin = Origin::start().await;
    let mut config = json!({
        "log":{"disabled":true},
        "outbounds":[{"type":"direct","tag":"direct"}],
        "dns":{
            "strategy":"ipv4_only",
            "servers":[first.config("first"), second.config("second")],
            "rules":[{"domain":"target.test","action":"route","server":"second"}]
        }
    });
    match case {
        DnsCase::LegacyRule => {}
        DnsCase::DefaultResolver => {
            config["route"] =
                json!({"default_domain_resolver":{"server":"first", "strategy":"ipv4_only"}});
        }
        DnsCase::OutboundResolver => {
            config["route"] =
                json!({"default_domain_resolver":{"server":"second", "strategy":"ipv4_only"}});
            config["outbounds"][0]["domain_resolver"] =
                json!({"server":"first", "strategy":"ipv4_only"});
        }
    }
    let mut command = Command::new(binary);
    if matches!(case, DnsCase::LegacyRule) && binary != Path::new(CHEESE_BOX) {
        // The upstream release makes dial-time DNS rules without an explicit
        // resolver an opt-in. Only this fixture exercises that legacy path.
        command.env("ENABLE_DEPRECATED_MISSING_DOMAIN_RESOLVER", "true");
    }
    let result = fetch(
        command,
        work.path(),
        "dns",
        &config,
        None,
        &origin.url("target.test"),
    )
    .await;
    assert!(
        result.status.success(),
        "{case:?} at {}: {}",
        binary.display(),
        String::from_utf8_lossy(&result.stderr)
    );
    origin.served().await;
    Observation {
        body: result.stdout,
        questions: [first.observed(), second.observed()],
    }
}

#[tokio::test]
async fn dns_upstream_selection_matches_sing_box() {
    let sing_box = sing_box();
    for (case, expected_upstream) in [
        (DnsCase::LegacyRule, 1),
        (DnsCase::DefaultResolver, 0),
        (DnsCase::OutboundResolver, 0),
    ] {
        let reference = observe_dns(&sing_box, case).await;
        let actual = observe_dns(Path::new(CHEESE_BOX), case).await;
        let mut expected = Observation {
            body: BODY.to_vec(),
            questions: [Vec::new(), Vec::new()],
        };
        expected.questions[expected_upstream].push(Question {
            name: "target.test".into(),
            kind: 1,
        });
        assert_eq!(
            actual, reference,
            "{case:?}: cheese-box differs from sing-box"
        );
        assert_eq!(
            reference, expected,
            "{case:?}: unexpected behavior for the shared fixture"
        );
    }
}

#[tokio::test]
async fn sing_box_dns_upstreams_query_our_listeners() {
    let binary = sing_box();
    let work = tempfile::tempdir().unwrap();
    let protocols = ["udp", "tcp", "tls", "https", "h3", "quic"];
    let listeners: Vec<_> = protocols.iter().map(|protocol| {
        let mut inbound = json!({
            "type":"dns", "tag":protocol, "transport":protocol, "listen":"127.0.0.1", "listen_port":0
        });
        if !matches!(*protocol, "udp" | "tcp") {
            inbound["tls"] = trojan_inbound("hop-a")["tls"].clone();
        }
        inbound
    }).collect();
    let server = Server::start_config(CHEESE_BOX, work.path(), "dns-origin", &json!({
        "inbounds":listeners, "dns":{"rules":[{
            "domain":"actual.example","action":"predefined","answer":["actual.example. 60 IN A 192.0.2.25"]
        }]}
    })).await;

    for protocol in protocols {
        let peer = server.address(protocol);
        let mut upstream = json!({
            "type":protocol,"tag":"remote","server":peer.ip(),"server_port":peer.port()
        });
        if !matches!(protocol, "udp" | "tcp") {
            upstream["tls"] = trojan_outbound("hop-a", peer)["tls"].clone();
        }
        let config = json!({
            "inbounds":[{"type":"direct","tag":"dns","listen":"127.0.0.1","listen_port":0,"network":"udp"}],
            "dns":{"servers":[upstream]},
            "route":{"rules":[{"inbound":"dns","action":"hijack-dns"}]}
        });
        let reference = Server::start_config(&binary, work.path(), protocol, &config).await;
        let query = cheese_dns::named_query("actual.example", cheese_dns::RecordType::A).unwrap();
        let reply = tokio::time::timeout(
            support::DEADLINE,
            cheese_dns::Resolver::new(reference.address("dns")).exchange(&query),
        )
        .await
        .unwrap_or_else(|_| panic!("{protocol} query timed out"))
        .unwrap();
        assert_eq!(reply.metadata.id, query.metadata.id, "{protocol}");
        assert_eq!(
            reply.metadata.response_code,
            cheese_dns::ResponseCode::NoError,
            "{protocol}"
        );
        assert_eq!(reply.answers.len(), 1, "{protocol}");
        assert_eq!(
            reply.answers[0].data.to_string(),
            "192.0.2.25",
            "{protocol}"
        );
        reference.stop().await;
    }
    server.stop().await;
}

#[tokio::test]
async fn tuic_tcp_and_both_udp_modes_interoperate_in_both_directions() {
    let reference = sing_box();
    let work = tempfile::tempdir().unwrap();
    for (direction, client_bin, server_bin) in quic_directions(&reference) {
        let case = format!("tuic-{direction}");
        let server = Server::start(server_bin, work.path(), &case, &[quic_inbound("tuic")]).await;
        for mode in ["native", "quic"] {
            let mut outbound = quic_outbound("tuic", server.address("quic-in"));
            outbound["udp_relay_mode"] = json!(mode);
            assert_proxy_traffic(client_bin, work.path(), &format!("{case}-{mode}"), outbound)
                .await;
        }
        server.stop().await;
    }
}

const SHADOWSOCKS_128: &str = "MDEyMzQ1Njc4OWFiY2RlZg==";
const SHADOWSOCKS_256: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";

fn shadowsocks_inbound(method: &str, password: &str) -> Value {
    json!({
        "type":"shadowsocks", "tag":"remote", "listen":"127.0.0.1", "listen_port":0,
        "method":method, "password":password
    })
}

fn shadowsocks_outbound(server: SocketAddr, method: &str, password: &str) -> Value {
    json!({
        "type":"shadowsocks", "tag":"out", "server":server.ip(), "server_port":server.port(),
        "method":method, "password":password
    })
}

async fn start_shadowsocks(binary: &Path, work: &Path, label: &str, mut inbound: Value) -> Server {
    if binary != Path::new(CHEESE_BOX) && inbound["network"] != "tcp" {
        // sing-box chooses TCP and UDP ephemeral ports independently.
        let port = loop {
            let tcp = tokio::net::TcpListener::bind(LOOPBACK).await.unwrap();
            let address = tcp.local_addr().unwrap();
            if UdpSocket::bind(address).await.is_ok() {
                break address.port();
            }
        };
        inbound["listen_port"] = json!(port);
    }
    Server::start(binary, work, label, &[inbound]).await
}

#[tokio::test]
async fn shadowsocks_tcp_and_native_udp_interoperate_for_each_method() {
    let reference = sing_box();
    let work = tempfile::tempdir().unwrap();
    for (direction, client, server) in quic_directions(&reference) {
        for (method, password) in [
            ("none", ""),
            ("aes-128-gcm", "loopback-test"),
            ("aes-192-gcm", "loopback-test"),
            ("aes-256-gcm", "loopback-test"),
            ("chacha20-ietf-poly1305", "loopback-test"),
            ("xchacha20-ietf-poly1305", "loopback-test"),
            ("2022-blake3-aes-128-gcm", SHADOWSOCKS_128),
            ("2022-blake3-aes-256-gcm", SHADOWSOCKS_256),
            ("2022-blake3-chacha20-poly1305", SHADOWSOCKS_256),
        ] {
            let label = format!("shadowsocks-{method}-{direction}");
            let inbound = shadowsocks_inbound(method, password);
            let remote = start_shadowsocks(server, work.path(), &label, inbound).await;
            let outbound = shadowsocks_outbound(remote.address("remote"), method, password);
            assert_proxy_traffic(client, work.path(), &label, outbound).await;
            remote.stop().await;
        }
    }
}

#[tokio::test]
async fn shadowsocks_multi_user_interoperates_in_both_directions() {
    let reference = sing_box();
    let work = tempfile::tempdir().unwrap();
    for (direction, client, server) in quic_directions(&reference) {
        let secondary_key = "YWJjZGVmZ2hpamtsbW5vcA==";
        for (method, password, passwords, outbound_password) in [
            (
                "aes-128-gcm",
                "",
                ["alice-key", "bob-key"],
                "bob-key".to_string(),
            ),
            (
                "2022-blake3-aes-128-gcm",
                SHADOWSOCKS_128,
                [secondary_key, "AAECAwQFBgcICQoLDA0ODw=="],
                format!("{SHADOWSOCKS_128}:AAECAwQFBgcICQoLDA0ODw=="),
            ),
        ] {
            let label = format!("shadowsocks-users-{method}-{direction}");
            let mut inbound = shadowsocks_inbound(method, password);
            inbound["users"] = json!([
                {"name":"alice","password":passwords[0]},
                {"name":"bob","password":passwords[1]}
            ]);
            let remote = start_shadowsocks(server, work.path(), &label, inbound).await;
            let outbound =
                shadowsocks_outbound(remote.address("remote"), method, &outbound_password);
            assert_proxy_traffic(client, work.path(), &label, outbound).await;
            remote.stop().await;
        }
    }
}

#[tokio::test]
async fn shadowsocks_sip023_relays_forward_tcp_and_udp_in_both_orders() {
    const KEYS_128: [&str; 3] = [
        SHADOWSOCKS_128,
        "YWJjZGVmZ2hpamtsbW5vcA==",
        "AAECAwQFBgcICQoLDA0ODw==",
    ];
    const KEYS_256: [&str; 3] = [
        SHADOWSOCKS_256,
        "AAECAwQFBgcICQoLDA0ODwABAgMEBQYHCAkKCwwNDg8=",
        "YWJjZGVmZ2hpamtsbW5vcGFiY2RlZmdoaWprbG1ub3A=",
    ];

    let reference = sing_box();
    let work = tempfile::tempdir().unwrap();
    for (direction, client, other) in quic_directions(&reference) {
        for (method, keys) in [
            ("2022-blake3-aes-128-gcm", KEYS_128),
            ("2022-blake3-aes-256-gcm", KEYS_256),
        ] {
            let label = format!("shadowsocks-relay-{method}-{direction}");
            let terminal = start_shadowsocks(
                other,
                work.path(),
                &format!("{label}-terminal"),
                shadowsocks_inbound(method, keys[2]),
            )
            .await;
            let relay_two = shadowsocks_relay(
                client,
                work.path(),
                &format!("{label}-two"),
                method,
                keys[1],
                keys[2],
                terminal.address("remote"),
            )
            .await;
            let relay_one = shadowsocks_relay(
                other,
                work.path(),
                &format!("{label}-one"),
                method,
                keys[0],
                keys[1],
                relay_two.address("remote"),
            )
            .await;
            let outbound =
                shadowsocks_outbound(relay_one.address("remote"), method, &keys.join(":"));
            assert_proxy_traffic(client, work.path(), &label, outbound).await;
            relay_one.stop().await;
            relay_two.stop().await;
            terminal.stop().await;
        }
    }
}

async fn shadowsocks_relay(
    binary: &Path,
    work: &Path,
    label: &str,
    method: &str,
    identity: &str,
    next_key: &str,
    next: SocketAddr,
) -> Server {
    let mut inbound = shadowsocks_inbound(method, identity);
    inbound["destinations"] = json!([{
        "name": "downstream", "server": next.ip(), "server_port": next.port(), "password": next_key,
    }]);
    start_shadowsocks(binary, work, label, inbound).await
}

#[tokio::test]
async fn shadowsocks_sip003_quic_uses_the_sing_box_v2ray_carrier() {
    let reference = sing_box();
    let work = tempfile::tempdir().unwrap();
    let method = "aes-128-gcm";
    let password = "loopback-test";
    let mut inbound = shadowsocks_inbound(method, password);
    inbound["network"] = json!("tcp");
    let backend = Server::start(&reference, work.path(), "quic-plugin-backend", &[inbound]).await;
    let target = backend.address("remote");

    // The fallback passes unrecognized streams to Shadowsocks unchanged,
    // leaving sing-box's own V2Ray QUIC transport as the reference carrier.
    let mut inbound = trojan_inbound("hop-a");
    inbound["transport"] = json!({"type":"quic"});
    inbound["fallback"] = json!({"server":target.ip(), "server_port":target.port()});
    let carrier = Server::start(&reference, work.path(), "quic-plugin-carrier", &[inbound]).await;
    let mut outbound = shadowsocks_outbound(carrier.address("hop-a"), method, password);
    outbound["plugin"] = json!("v2ray-plugin");
    // SIP003 option strings interpret backslashes as escapes.
    std::fs::copy(
        support::tls_fixtures().join("ca.pem"),
        work.path().join("ca.pem"),
    )
    .unwrap();
    outbound["plugin_opts"] = json!("mode=quic;tls;host=hop-a.test;cert=ca.pem");
    outbound["udp_over_tcp"] = json!(true);
    for (name, client) in [
        ("cheese", Path::new(CHEESE_BOX)),
        ("sing", reference.as_path()),
    ] {
        let case = format!("shadowsocks-sip003-quic-{name}");
        assert_proxy_traffic(client, work.path(), &case, outbound.clone()).await;
    }
    carrier.stop().await;
    backend.stop().await;
}

#[tokio::test]
async fn shadowsocks_udp_over_tcp_and_multiplex_interoperate_in_both_directions() {
    let reference = sing_box();
    let work = tempfile::tempdir().unwrap();
    let method = "2022-blake3-aes-128-gcm";
    for (direction, client, server) in quic_directions(&reference) {
        let mut inbound = shadowsocks_inbound(method, SHADOWSOCKS_128);
        inbound["network"] = json!("tcp");
        inbound["multiplex"] = json!({"enabled":true,"padding":true});
        let label = format!("shadowsocks-extensions-{direction}");
        let remote = start_shadowsocks(server, work.path(), &label, inbound).await;
        for version in [1, 2] {
            let mut outbound =
                shadowsocks_outbound(remote.address("remote"), method, SHADOWSOCKS_128);
            outbound["udp_over_tcp"] = json!({"enabled":true,"version":version});
            assert_proxy_traffic(
                client,
                work.path(),
                &format!("{label}-uot-{version}"),
                outbound,
            )
            .await;
        }
        for protocol in ["h2mux", "smux", "yamux"] {
            let mut outbound =
                shadowsocks_outbound(remote.address("remote"), method, SHADOWSOCKS_128);
            outbound["multiplex"] =
                json!({"enabled":true,"protocol":protocol,"padding":true,"max_connections":1});
            assert_proxy_traffic(
                client,
                work.path(),
                &format!("{label}-{protocol}"),
                outbound,
            )
            .await;
        }
        remote.stop().await;
    }
}

#[tokio::test]
async fn socks_legacy_and_udp_over_tcp_interoperate_in_both_directions() {
    let reference = sing_box();
    let work = tempfile::tempdir().unwrap();
    for (direction, client, server) in quic_directions(&reference) {
        let remote = Server::start(
            server,
            work.path(),
            direction,
            &[json!({"type":"socks","tag":"remote","listen":"127.0.0.1","listen_port":0})],
        )
        .await;
        let remote_addr = remote.address("remote");
        let origin = Origin::start().await;
        let config = json!({"outbounds":[{"type":"socks","tag":"out","version":"4",
            "server":remote_addr.ip(),"server_port":remote_addr.port()}]});
        let response = fetch(
            Command::new(client),
            work.path(),
            &format!("socks4-{direction}"),
            &config,
            Some("out"),
            &origin.url("127.0.0.1"),
        )
        .await;
        assert!(
            response.status.success(),
            "{direction}: {}",
            String::from_utf8_lossy(&response.stderr)
        );
        assert_eq!(response.stdout, BODY);
        origin.served().await;

        for version in ["4a", "5"] {
            for framing in [1, 2] {
                let label = format!("socks-{direction}-{version}-uot-{framing}");
                let outbound = json!({
                    "type":"socks","tag":"out","version":version,
                    "server":remote_addr.ip(),"server_port":remote_addr.port(),
                    "udp_over_tcp":{"enabled":true,"version":framing}
                });
                assert_proxy_traffic(client, work.path(), &label, outbound).await;
            }
        }
        remote.stop().await;
    }
}

#[tokio::test]
async fn http_connect_path_and_headers_match_sing_box() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let reference = sing_box();
    let work = tempfile::tempdir().unwrap();
    for client in [Path::new(CHEESE_BOX), reference.as_path()] {
        let listener = tokio::net::TcpListener::bind(LOOPBACK).await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = BufReader::new(socket);
            let mut line = String::new();
            socket.read_line(&mut line).await.unwrap();
            assert_eq!(line, "CONNECT /connect%3Ftest=1 HTTP/1.1\r\n");
            let mut headers = Vec::new();
            loop {
                line.clear();
                assert_ne!(socket.read_line(&mut line).await.unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                headers.push(line.to_ascii_lowercase());
            }
            assert!(headers.iter().any(|line| line == "x-fixture: blep\r\n"));
            socket
                .get_mut()
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            line.clear();
            socket.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("GET /probe HTTP/1.1"));
            loop {
                line.clear();
                assert_ne!(socket.read_line(&mut line).await.unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
            }
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                BODY.len()
            );
            socket.get_mut().write_all(head.as_bytes()).await.unwrap();
            socket.get_mut().write_all(BODY).await.unwrap();
        });
        let config = json!({"outbounds":[{"type":"http","server":address.ip(),"server_port":address.port(),
            "path":"/connect?test=1","headers":{"x-fixture":"blep"}}]});
        let output = fetch(
            Command::new(client),
            work.path(),
            "connect-header",
            &config,
            None,
            "http://127.0.0.1:12345/probe",
        )
        .await;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, BODY);
        server.await.unwrap();
    }
}

#[tokio::test]
async fn trojan_carriers_interoperate_in_both_directions() {
    let reference = sing_box();
    let work = tempfile::tempdir().unwrap();
    let carriers = [
        ("ws", true, json!({"type":"ws","path":"/socket"})),
        (
            "ws-early",
            true,
            json!({"type":"ws","path":"/socket","max_early_data":128,"early_data_header_name":"X-Stream-Data"}),
        ),
        (
            "httpupgrade",
            true,
            json!({"type":"httpupgrade","path":"/upgrade","host":"front.test"}),
        ),
        (
            "http1",
            false,
            json!({"type":"http","path":"/io","host":"front.test","method":"POST"}),
        ),
        (
            "http2",
            true,
            json!({"type":"http","path":"/io","host":"front.test","method":"POST"}),
        ),
        (
            "grpc",
            true,
            json!({"type":"grpc","service_name":"fixture-stream"}),
        ),
        ("quic", true, json!({"type":"quic"})),
    ];
    for (carrier, tls, transport) in carriers {
        for (direction, client, server) in quic_directions(&reference) {
            let name = format!("trojan-{carrier}-{direction}");
            let mut inbound = trojan_inbound("hop-a");
            inbound["transport"] = transport.clone();
            if !tls {
                inbound.as_object_mut().unwrap().remove("tls");
            }
            let remote = Server::start(server, work.path(), &name, &[inbound]).await;
            let mut outbound = trojan_outbound("hop-a", remote.address("hop-a"));
            outbound["transport"] = transport.clone();
            if !tls {
                outbound.as_object_mut().unwrap().remove("tls");
            }
            assert_proxy_traffic(client, work.path(), &name, outbound).await;
            remote.stop().await;
        }
    }
}

#[tokio::test]
async fn trojan_multiplex_interoperates_in_both_directions() {
    let reference = sing_box();
    let work = tempfile::tempdir().unwrap();
    for (protocol, pad) in [
        ("h2mux", false),
        ("h2mux", true),
        ("smux", false),
        ("yamux", false),
    ] {
        for (direction, client, server) in quic_directions(&reference) {
            let name = format!("trojan-multiplex-{protocol}-{pad}-{direction}");
            let mut inbound = trojan_inbound("hop-a");
            inbound["multiplex"] = json!({"enabled":true,"padding":pad});
            let remote = Server::start(server, work.path(), &name, &[inbound]).await;
            let mut outbound = trojan_outbound("hop-a", remote.address("hop-a"));
            outbound["multiplex"] = json!({"enabled":true,"protocol":protocol,"padding":pad,"max_connections":1,"min_streams":8});
            assert_proxy_traffic(client, work.path(), &name, outbound).await;
            remote.stop().await;
        }
    }
}

#[tokio::test]
async fn trojan_mutual_tls_interoperates_in_both_directions() {
    let reference = sing_box();
    let work = tempfile::tempdir().unwrap();
    let client_identity = trojan_inbound("hop-b");
    for curve in ["P256", "P521"] {
        for (direction, client, server) in quic_directions(&reference) {
            let name = format!("trojan-mtls-{curve}-{direction}");
            let mut inbound = trojan_inbound("hop-a");
            inbound["tls"]["client_authentication"] = json!("require-any");
            restrict_tls(&mut inbound["tls"], curve);
            let remote = Server::start(server, work.path(), &name, &[inbound]).await;
            let mut outbound = trojan_outbound("hop-a", remote.address("hop-a"));
            outbound["tls"]["client_certificate_path"] =
                client_identity["tls"]["certificate_path"].clone();
            outbound["tls"]["client_key_path"] = client_identity["tls"]["key_path"].clone();
            restrict_tls(&mut outbound["tls"], curve);
            assert_proxy_traffic(client, work.path(), &name, outbound).await;
            remote.stop().await;
        }
    }
}

fn restrict_tls(tls: &mut Value, curve: &str) {
    tls["min_version"] = json!("1.2");
    tls["max_version"] = json!("1.2");
    tls["curve_preferences"] = json!([curve]);
    tls["cipher_suites"] = json!(["TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"]);
    tls["handshake_timeout"] = json!("3s");
}

#[tokio::test]
async fn trojan_ech_client_connects_to_sing_box() {
    let reference = sing_box();
    let work = tempfile::tempdir().unwrap();
    let generated = Command::new(&reference)
        .args(["generate", "ech-keypair", "outer.test"])
        .output()
        .await
        .unwrap();
    assert!(generated.status.success());
    let pem = String::from_utf8(generated.stdout).unwrap();
    let key_offset = pem.find("-----BEGIN ECH KEYS-----").unwrap();
    let (config, key) = pem.split_at(key_offset);
    let config_file = work.path().join("ech.pem");
    std::fs::write(&config_file, config).unwrap();

    for carrier in ["tcp", "quic"] {
        let name = format!("trojan-ech-{carrier}");
        let mut inbound = trojan_inbound("hop-a");
        inbound["tls"]["ech"] = json!({"enabled":true,"key":key.lines().collect::<Vec<_>>()});
        if carrier == "quic" {
            inbound["transport"] = json!({"type":"quic"});
        }
        let remote = Server::start(&reference, work.path(), &name, &[inbound]).await;
        let mut outbound = trojan_outbound("hop-a", remote.address("hop-a"));
        outbound["tls"]["ech"] = if carrier == "quic" {
            outbound["transport"] = json!({"type":"quic"});
            json!({"enabled":true,"config_path":config_file})
        } else {
            json!({"enabled":true,"config":config.trim().lines().collect::<Vec<_>>()})
        };
        assert_proxy_traffic(Path::new(CHEESE_BOX), work.path(), &name, outbound).await;
        remote.stop().await;
    }
}

#[tokio::test]
async fn native_socks_udp_can_use_a_trojan_detour() {
    let reference = sing_box();
    let work = tempfile::tempdir().unwrap();
    for (direction, client, server) in quic_directions(&reference) {
        let remote = Server::start(
            server,
            work.path(),
            direction,
            &[
                trojan_inbound("hop-a"),
                json!({"type":"socks","tag":"inner","listen":"127.0.0.1","listen_port":0}),
            ],
        )
        .await;
        let target = remote.address("inner");
        let outer = Server::start_config(
            client,
            work.path(),
            &format!("{direction}-detour"),
            &json!({
                "inbounds":[{"type":"socks","tag":"entry","listen":"127.0.0.1","listen_port":0}],
                "outbounds":[
                    {"type":"socks","tag":"chained","server":target.ip(),"server_port":target.port(),"detour":"hop-a"},
                    trojan_outbound("hop-a", remote.address("hop-a")),
                ]
            }),
        )
        .await;
        udp_echo_through_socks(outer.address("entry"), direction, 0x37).await;
        outer.stop().await;
        remote.stop().await;
    }
}

#[tokio::test]
async fn tuic_udp_over_stream_interoperates_in_both_directions() {
    let reference = sing_box();
    let work = tempfile::tempdir().unwrap();
    for (direction, client, server) in quic_directions(&reference) {
        let label = format!("tuic-uot-{direction}");
        let remote = Server::start(server, work.path(), &label, &[quic_inbound("tuic")]).await;
        let mut outbound = quic_outbound("tuic", remote.address("quic-in"));
        outbound["udp_over_stream"] = json!(true);
        assert_proxy_traffic(client, work.path(), &label, outbound).await;
        remote.stop().await;
    }
}

#[tokio::test]
async fn hysteria2_tcp_and_udp_interoperate_in_both_directions() {
    let reference = sing_box();
    let work = tempfile::tempdir().unwrap();
    let obfs = json!({"type":"salamander","password":"loopback-salamander"});
    for (direction, client_bin, server_bin) in quic_directions(&reference) {
        let case = format!("hysteria2-{direction}");
        let mut inbound = quic_inbound("hysteria2");
        inbound["obfs"] = obfs.clone();
        let server = Server::start(server_bin, work.path(), &case, &[inbound]).await;
        let mut outbound = quic_outbound("hysteria2", server.address("quic-in"));
        outbound["obfs"] = obfs.clone();
        assert_proxy_traffic(client_bin, work.path(), &case, outbound).await;
        server.stop().await;
    }
}

#[tokio::test]
async fn hysteria2_realm_interoperates_in_both_directions() {
    let reference = sing_box();
    let work = tempfile::tempdir().unwrap();
    let stun = UdpSocket::bind(LOOPBACK).await.unwrap();
    let stun_address = stun.local_addr().unwrap();
    let stun_task = tokio::spawn(stun_loopback(stun));
    let listener = tokio::net::TcpListener::bind(LOOPBACK).await.unwrap();
    let control_address = listener.local_addr().unwrap();
    drop(listener);
    let relay = Server::start_config(
        &reference,
        work.path(),
        "realm-service",
        &json!({
            "inbounds": [],
            "services": [{"type":"hysteria-realm","tag":"realm-service",
                "listen":"127.0.0.1","listen_port":control_address.port(),
                "users":[{"name":"fixture","token":"loopback-realm-token"}]}]
        }),
    )
    .await;
    tokio::time::timeout(support::DEADLINE, async {
        while tokio::net::TcpStream::connect(control_address)
            .await
            .is_err()
        {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("realm service did not listen");

    for (direction, client, server) in quic_directions(&reference) {
        let name = format!("realm-{direction}");
        let realm = json!({"server_url":format!("http://{control_address}"),
            "realm_id":name,"token":"loopback-realm-token","stun_servers":[stun_address.to_string()],
            "ip_version":4});
        let mut inbound = quic_inbound("hysteria2");
        inbound["realm"] = realm.clone();
        let remote = Server::start(server, work.path(), &name, &[inbound]).await;
        let registered = format!("registered realm={name}");
        tokio::time::timeout(support::DEADLINE, async {
            while !relay.logs().contains(&registered) {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("Hysteria2 inbound did not register its Realm");

        let mut outbound = quic_outbound("hysteria2", remote.address("quic-in"));
        let object = outbound.as_object_mut().unwrap();
        object.remove("server");
        object.remove("server_port");
        object.insert("realm".into(), realm);
        // Keep the reference-side Realm configuration stable. A feature build
        // exercises the default Cronet path when Cheese initiates the connection.
        if !cfg!(feature = "hysteria2-cronet") || client != Path::new(CHEESE_BOX) {
            object.insert("disable_chrome_parrot".into(), json!(true));
        }
        assert_proxy_traffic(client, work.path(), &name, outbound).await;
        remote.stop().await;
    }
    relay.stop().await;
    stun_task.abort();
}

async fn stun_loopback(stun: UdpSocket) {
    let mut packet = [0u8; 256];
    loop {
        let (size, peer) = stun.recv_from(&mut packet).await.unwrap();
        let SocketAddr::V4(peer) = peer else { continue };
        if size < 20 || packet[..2] != [0, 1] || packet[4..8] != [0x21, 0x12, 0xa4, 0x42] {
            continue;
        }
        let mut reply = vec![1, 1, 0, 12];
        reply.extend_from_slice(&packet[4..20]);
        reply.extend_from_slice(&[0, 0x20, 0, 8, 0, 1]);
        reply.extend_from_slice(&(peer.port() ^ 0x2112).to_be_bytes());
        reply.extend(
            peer.ip()
                .octets()
                .into_iter()
                .zip([0x21, 0x12, 0xa4, 0x42])
                .map(|(value, mask)| value ^ mask),
        );
        stun.send_to(&reply, peer).await.unwrap();
    }
}

fn quic_directions(reference: &Path) -> [(&'static str, &Path, &Path); 2] {
    let cheese_box = Path::new(CHEESE_BOX);
    [
        ("cheese-to-sing", cheese_box, reference),
        ("sing-to-cheese", reference, cheese_box),
    ]
}

async fn assert_proxy_traffic(client_bin: &Path, work: &Path, case: &str, outbound: Value) {
    let socks = Server::start_config(
        client_bin,
        work,
        &format!("{case}-client"),
        &json!({
            "inbounds":[{"type":"socks","tag":"socks","listen":"127.0.0.1","listen_port":0}],
            "outbounds":[outbound]
        }),
    )
    .await;
    let entry = socks.address("socks");
    let origin = Origin::start().await;
    let url = origin.url("127.0.0.1");
    let config = json!({
        "outbounds":[{"type":"socks","tag":"entry","server":entry.ip(),"server_port":entry.port()}]
    });
    let (response, (), ()) = tokio::join!(
        fetch(Command::new(CHEESE_BOX), work, case, &config, None, &url),
        udp_echo_through_socks(entry, case, 0x51),
        udp_echo_through_socks(entry, case, 0x27),
    );
    assert!(
        response.status.success(),
        "{case}: {}",
        String::from_utf8_lossy(&response.stderr)
    );
    assert_eq!(response.stdout, BODY, "{case}");
    origin.served().await;
    socks.stop().await;
}

async fn udp_echo_through_socks(entry: SocketAddr, case: &str, marker: u8) {
    use tokio::time::{Instant, timeout_at};

    let deadline = Instant::now() + support::DEADLINE;
    let origin = UdpSocket::bind(LOOPBACK).await.unwrap();
    let target = origin.local_addr().unwrap();
    let datagrams = UdpSocket::bind(LOOPBACK).await.unwrap();
    let client = datagrams.local_addr().unwrap();
    let (_control, relay) = timeout_at(deadline, socks_command(entry, 3, client))
        .await
        .unwrap_or_else(|_| panic!("{case} UDP association {marker:#04x} to {entry} timed out"));
    datagrams.connect(relay).await.unwrap();
    let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1];
    packet.extend_from_slice(&target.port().to_be_bytes());
    let mut buffer = [0; 8192];
    for size in [17, 4096] {
        let context = format!("{case} UDP association {marker:#04x}, {size} bytes via {relay}");
        packet.resize(10 + size, marker);
        datagrams.send(&packet).await.unwrap();
        let (length, peer) = timeout_at(deadline, origin.recv_from(&mut buffer))
            .await
            .unwrap_or_else(|_| panic!("{context}: origin {target} did not receive the packet"))
            .unwrap();
        origin.send_to(&buffer[..length], peer).await.unwrap();
        let received = timeout_at(deadline, datagrams.recv(&mut buffer))
            .await
            .unwrap_or_else(|_| panic!("{context}: client {client} did not receive the echo"))
            .unwrap();
        assert_eq!(&buffer[..received], &packet, "{context}");
    }
}

#[tokio::test]
async fn tuic_inbound_does_not_open_a_target_with_invalid_credentials() {
    let reference = sing_box();
    let work = tempfile::tempdir().unwrap();
    let server = Server::start(
        CHEESE_BOX,
        work.path(),
        "tuic-auth",
        &[quic_inbound("tuic")],
    )
    .await;
    let origin = tokio::net::TcpListener::bind(LOOPBACK).await.unwrap();
    let url = format!("http://{}/probe", origin.local_addr().unwrap());
    for (field, value) in [
        ("password", "incorrect-password"),
        ("uuid", "3dd61d93-75d8-4da4-ac0e-6aece7eac365"),
    ] {
        let mut outbound = quic_outbound("tuic", server.address("quic-in"));
        outbound[field] = json!(value);
        let config = json!({"outbounds":[outbound]});
        let result = tokio::select! {
            biased;
            accepted = origin.accept() => panic!("TUIC forwarded an unauthenticated request: {accepted:?}"),
            result = fetch(Command::new(&reference), work.path(), field, &config, Some("quic-out"), &url) => result,
        };
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
    }
    server.stop().await;
}

#[tokio::test]
async fn clash_controller_contract_matches_sing_box() {
    let reference = sing_box();
    let work = tempfile::tempdir().unwrap();
    let config = json!({
        "log":{"level":"info"},
        "inbounds":[{"type":"socks","tag":"entry","listen":"127.0.0.1","listen_port":0}],
        "outbounds":[
            {"type":"direct","tag":"first"},
            {"type":"direct","tag":"second"},
            {"type":"selector","tag":"pick","outbounds":["first","second"],"default":"first"}
        ],
        "route":{"final":"pick","rules":[{"clash_mode":"Rule","domain":"route.test","action":"route","outbound":"first"}]},
        "dns":{"rules":[
            {"clash_mode":"Rule","domain":"fixture.test","action":"predefined","answer":["fixture.test. 60 IN A 192.0.2.1"]},
            {"clash_mode":"Direct","domain":"fixture.test","action":"predefined","answer":["fixture.test. 60 IN A 192.0.2.2"]}
        ]},
        "experimental":{"clash_api":{"external_controller":"127.0.0.1:0","secret":support::clash::SECRET}}
    });
    let expected = observe_clash(&reference, work.path(), "reference", &config).await;
    let actual = observe_clash(Path::new(CHEESE_BOX), work.path(), "cheese", &config).await;
    for ((operation, expected), (observed, actual)) in expected.into_iter().zip(actual) {
        assert_eq!(operation, observed);
        assert_eq!(actual, expected, "{operation}");
    }
}

async fn observe_clash(
    binary: &Path,
    work: &Path,
    name: &str,
    config: &Value,
) -> Vec<(String, (u16, Value))> {
    use support::clash::{frame, request, websocket, wire};
    let server = Server::start_config(binary, work, name, config).await;
    let address = server.clash_address().await;
    let mut observations = Vec::new();
    for (method, path, body) in [
        ("GET", "/", ""),
        ("GET", "/configs", ""),
        ("GET", "/proxies", ""),
        ("GET", "/group", ""),
        ("GET", "/group/pick", ""),
        ("GET", "/group/first", ""),
        ("GET", "/proxies/missing", ""),
        ("GET", "/rules", ""),
        ("GET", "/dns/query?name=fixture.test", ""),
        ("GET", "/dns/query?name=fixture.test&type=NOT-A-TYPE", ""),
        ("PUT", "/proxies/pick", r#"{"name":"missing"}"#),
        ("PUT", "/proxies/first", r#"{"name":"second"}"#),
        ("PUT", "/proxies/pick", r#"{"name":"second"}"#),
        ("GET", "/proxies/pick", ""),
        ("PATCH", "/configs", r#"{"mode":"direct"}"#),
        ("GET", "/configs", ""),
        ("GET", "/dns/query?name=fixture.test", ""),
        ("POST", "/cache/dns/flush", ""),
        ("POST", "/cache/fakeip/flush", ""),
        ("GET", "/providers/proxies", ""),
        ("GET", "/providers/rules", ""),
        ("GET", "/providers/proxies/missing", ""),
        ("POST", "/script", ""),
        ("PATCH", "/script", ""),
        ("GET", "/profile/tracing", ""),
        ("PUT", "/configs", ""),
        ("DELETE", "/connections/not-an-id", ""),
        ("DELETE", "/connections", ""),
        ("POST", "/upgrade/ui", ""),
    ] {
        observations.push((
            format!("{method} {path}"),
            request(address, method, path, body).await,
        ));
    }
    let (status, _, payload) = wire(address, "GET", "/configs", "", "").await;
    observations.push((
        "unauthenticated".into(),
        (status, serde_json::from_str(&payload).unwrap()),
    ));
    for path in ["/traffic", "/memory", "/connections?interval=100"] {
        let mut socket = websocket(address, path).await;
        let mut response = frame(&mut socket).await;
        if path.starts_with("/connections") {
            response.as_object_mut().unwrap().remove("memory");
        }
        observations.push((path.into(), (101, response)));
    }
    server.stop().await;
    observations
}
