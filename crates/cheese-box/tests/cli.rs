mod support;

#[cfg(feature = "naiveproxy")]
#[path = "support/naive.rs"]
mod naive;

use serde_json::json;
use support::{BODY, CHEESE_BOX, Origin, Server, fetch, trojan_inbound, trojan_outbound};
use tokio::process::Command;

#[tokio::test]
async fn fetch_through_socks_and_two_trojans_checks_each_tls_identity() {
    let work = tempfile::tempdir().unwrap();
    let inbounds = [
        json!({"type":"socks", "tag":"entry", "listen":"127.0.0.1", "listen_port":0}),
        trojan_inbound("hop-a"),
        trojan_inbound("hop-b"),
    ];
    let server = Server::start(CHEESE_BOX, work.path(), "multihop", &inbounds).await;
    let entry = server.address("entry");
    let origin = Origin::start().await;
    let url = origin.url("127.0.0.1");

    let mut first = trojan_outbound("hop-a", server.address("hop-a"));
    first["detour"] = json!("entry");
    let mut second = trojan_outbound("hop-b", server.address("hop-b"));
    second["detour"] = json!("hop-a");
    let config = json!({"log":{"disabled":true}, "outbounds":[
        second, first, {"type":"socks", "tag":"entry", "server":entry.ip().to_string(), "server_port":entry.port()}
    ]});

    // Keep the origin alive for the failing requests so that an unrelated origin
    // connection failure cannot stand in for a TLS name rejection.
    for (index, tag, other_name) in [(1, "hop-a", "hop-b.test"), (0, "hop-b", "hop-a.test")] {
        let mut wrong = config.clone();
        wrong["outbounds"][index]["tls"]["server_name"] = json!(other_name);
        let failure = fetch(
            Command::new(CHEESE_BOX),
            work.path(),
            tag,
            &wrong,
            Some("hop-b"),
            &url,
        )
        .await;
        assert!(
            !failure.status.success() && failure.stdout.is_empty(),
            "{failure:?}"
        );
        let stderr = String::from_utf8_lossy(&failure.stderr);
        assert!(
            stderr.contains(&format!("outbound {tag:?} TLS handshake")),
            "{stderr}"
        );
        assert!(stderr.contains("certificate"), "{stderr}");
    }

    let result = fetch(
        Command::new(CHEESE_BOX),
        work.path(),
        "valid",
        &config,
        Some("hop-b"),
        &url,
    )
    .await;
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(result.stdout, BODY);
    origin.served().await;
    server.stop().await;
}

#[tokio::test]
async fn check_merges_configuration_before_validating_its_fields() {
    let work = tempfile::tempdir().unwrap();
    let first = work.path().join("01-valid.json");
    let second = work.path().join("02-shadowed.json");
    std::fs::write(&first, r#"{"log":{"disabled":true}}"#).unwrap();
    std::fs::write(
        &second,
        r#"{"log":{"disabled":"invalid when used"},"outbounds":[{"type":"direct"}]}"#,
    )
    .unwrap();

    let alone = Command::new(CHEESE_BOX)
        .arg("check")
        .arg("-c")
        .arg(&second)
        .output()
        .await
        .unwrap();
    assert!(!alone.status.success());
    assert!(String::from_utf8_lossy(&alone.stderr).contains("log.disabled"));

    let merged = Command::new(CHEESE_BOX)
        .arg("check")
        .arg("-c")
        .arg(&second)
        .arg("-c")
        .arg(&first)
        .output()
        .await
        .unwrap();
    assert!(
        merged.status.success(),
        "{}",
        String::from_utf8_lossy(&merged.stderr)
    );
}

fn dns_listener(tag: &str) -> serde_json::Value {
    json!({"type":"dns", "tag":tag, "listen":"127.0.0.1", "listen_port":0})
}

fn dns_rule(address: &str) -> serde_json::Value {
    json!({
        "domain":"fixture.test", "query_type":"A", "action":"predefined",
        "answer":[format!("fixture.test. 60 IN A {address}")]
    })
}

async fn query_dns(address: std::net::SocketAddr, name: &str) -> cheese_dns::Message {
    let query = cheese_dns::named_query(name, cheese_dns::RecordType::A).unwrap();
    let response = tokio::time::timeout(
        support::DEADLINE,
        cheese_dns::Resolver::new(address).exchange(&query),
    )
    .await
    .expect("DNS query timed out")
    .unwrap();
    assert_eq!(response.metadata.id, query.metadata.id);
    response
}

fn assert_dns_address(response: cheese_dns::Message, expected: &str) {
    assert_eq!(
        response.metadata.response_code,
        cheese_dns::ResponseCode::NoError
    );
    assert_eq!(response.answers.len(), 1);
    assert_eq!(response.answers[0].data.to_string(), expected);
}

#[tokio::test]
async fn dns_listeners_interoperate_with_all_wire_upstreams() {
    let work = tempfile::tempdir().unwrap();
    let protocols = ["udp", "tcp", "tls", "https", "h3", "quic"];
    let mut inbounds = Vec::new();
    for protocol in protocols {
        let mut inbound = dns_listener(protocol);
        inbound["transport"] = json!(protocol);
        if !matches!(protocol, "tcp" | "udp") {
            inbound["tls"] = trojan_inbound("hop-a")["tls"].clone();
        }
        inbounds.push(inbound);
    }
    let origin = Server::start_config(
        CHEESE_BOX,
        work.path(),
        "dns-origin",
        &json!({
            "inbounds":inbounds, "dns":{"rules":[dns_rule("192.0.2.25")]}
        }),
    )
    .await;

    let mut front_inbound = dns_listener("front");
    front_inbound["transport"] = json!("udp");
    for (protocol, method) in protocols
        .into_iter()
        .map(|protocol| (protocol, "POST"))
        .chain([("https", "GET"), ("h3", "GET")])
    {
        let peer = origin.address(protocol);
        let mut upstream = json!({
            "type":protocol, "tag":"remote", "server":peer.ip(), "server_port":peer.port(),
            "detour":"loopback"
        });
        if !matches!(protocol, "tcp" | "udp") {
            upstream["tls"] = trojan_outbound("hop-a", peer)["tls"].clone();
            upstream["method"] = json!(method);
        }
        let config = json!({
            "inbounds":[front_inbound], "dns":{"servers":[upstream]},
            "outbounds":[{"type":"direct","tag":"loopback"}]
        });
        let front = Server::start_config(
            CHEESE_BOX,
            work.path(),
            &format!("dns-{protocol}-{method}"),
            &config,
        )
        .await;
        assert_dns_address(
            query_dns(front.address("front"), "fixture.test").await,
            "192.0.2.25",
        );
        front.stop().await;
    }
    origin.stop().await;
}

#[tokio::test]
async fn dns_udp_truncation_retries_the_upstream_over_tcp() {
    let work = tempfile::tempdir().unwrap();
    let answers: Vec<_> = (0..100)
        .map(|index| format!("fixture.test. 60 IN A 192.0.2.{index}"))
        .collect();
    let origin = Server::start_config(
        CHEESE_BOX,
        work.path(),
        "dns-large",
        &json!({
            "inbounds":[dns_listener("dual")],
            "dns":{"rules":[{
                "domain":"fixture.test", "action":"predefined", "answer":answers
            }]}
        }),
    )
    .await;
    let peer = origin.address("dual");
    let front = Server::start_config(
        CHEESE_BOX,
        work.path(),
        "dns-forward",
        &json!({
            "inbounds":[dns_listener("dns")],
            "dns":{"servers":[{"type":"udp","server":peer.ip(),"server_port":peer.port()}]}
        }),
    )
    .await;
    let reply = query_dns(front.address("dns"), "fixture.test").await;
    assert!(!reply.metadata.truncation);
    assert_eq!(reply.answers.len(), answers.len());
    front.stop().await;
    origin.stop().await;
}

#[tokio::test]
async fn dns_fakeip_allocations_survive_restart() {
    let work = tempfile::tempdir().unwrap();
    let cache = work.path().join("dns.redb");
    let config = json!({
        "inbounds":[dns_listener("dns")],
        "dns":{
            "rules":[{"domain_suffix":"fixture.test","server":"fake"}],
            "servers":[{"type":"local","tag":"local"},{"type":"fakeip","tag":"fake","inet4_range":"198.18.0.0/24"}]
        },
        "experimental":{"cache_file":{"enabled":true,"store_fakeip":true,"path":cache}}
    });
    let mut expected = Vec::new();
    let names = ["first.fixture.test", "second.fixture.test"];
    for iteration in 0..2 {
        let server = Server::start_config(CHEESE_BOX, work.path(), "dns-fakeip", &config).await;
        let order = if iteration == 0 { [0, 1] } else { [1, 0] };
        for index in order {
            let reply = query_dns(server.address("dns"), names[index]).await;
            assert_eq!(
                reply.metadata.response_code,
                cheese_dns::ResponseCode::NoError
            );
            assert_eq!(reply.answers.len(), 1);
            let actual = reply.answers[0].data.to_string();
            if iteration == 0 {
                expected.push(actual);
            } else {
                assert_eq!(actual, expected[index]);
            }
        }
        server.stop().await;
    }
    assert_ne!(expected[0], expected[1]);
}

#[tokio::test]
async fn remote_rule_set_updates_live_dns_policy() {
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let listener = tokio::net::TcpListener::bind(support::LOOPBACK)
        .await
        .unwrap();
    let url = format!("http://{}/rules.json", listener.local_addr().unwrap());
    let initial = r#"{"version":3,"rules":[{"domain":"fixture.test"}]}"#;
    let body = Arc::new(Mutex::new(initial));
    let responses = body.clone();
    let (served, mut requests) = tokio::sync::mpsc::unbounded_channel();
    let origin = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let mut stream = BufReader::new(stream);
            let mut line = String::new();
            while stream.read_line(&mut line).await.unwrap() > 0 && line != "\r\n" {
                line.clear();
            }
            let response = *responses.lock().unwrap();
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                response.len()
            );
            stream.write_all(header.as_bytes()).await.unwrap();
            stream.write_all(response.as_bytes()).await.unwrap();
            let _ = served.send(response);
        }
    });
    let work = tempfile::tempdir().unwrap();
    let mut first = dns_rule("192.0.2.10");
    first.as_object_mut().unwrap().remove("domain");
    first["rule_set"] = json!("external");
    let config = json!({
        "inbounds":[dns_listener("dns")],
        "route":{"rule_set":[{
            "type":"remote","tag":"external","format":"source","url":url,"update_interval":"100ms"
        }]},
        "dns":{"rules":[first,dns_rule("192.0.2.20")]},
        "experimental":{"cache_file":{"enabled":true,"path":work.path().join("rules.redb")}}
    });
    let server = Server::start_config(CHEESE_BOX, work.path(), "dns-remote-rules", &config).await;
    let peer = server.address("dns");
    assert_dns_address(query_dns(peer, "fixture.test").await, "192.0.2.10");

    *body.lock().unwrap() = "invalid rule-set";
    tokio::time::timeout(support::DEADLINE, async {
        while requests.recv().await.unwrap() != "invalid rule-set" {}
    })
    .await
    .unwrap();
    assert_dns_address(query_dns(peer, "fixture.test").await, "192.0.2.10");

    *body.lock().unwrap() = r#"{"version":3,"rules":[{"domain":"different.test"}]}"#;
    tokio::time::timeout(support::DEADLINE, async {
        loop {
            let reply = query_dns(peer, "fixture.test").await;
            if reply.answers[0].data.to_string() == "192.0.2.20" {
                assert_dns_address(reply, "192.0.2.20");
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    server.stop().await;
    origin.abort();
    let _ = origin.await;
    let offline = Server::start_config(CHEESE_BOX, work.path(), "dns-cached-rules", &config).await;
    assert_dns_address(
        query_dns(offline.address("dns"), "fixture.test").await,
        "192.0.2.20",
    );
    offline.stop().await;
}

#[tokio::test]
async fn dns_rules_use_preferred_hosts_and_local_neighbor_names() {
    let work = tempfile::tempdir().unwrap();
    let hosts = work.path().join("hosts");
    let leases = work.path().join("dnsmasq.leases");
    std::fs::write(&hosts, "192.0.2.51 hosts.fixture.test\n").unwrap();
    std::fs::write(&leases, "0 02:00:00:00:00:01 192.0.2.61 nas *\n").unwrap();
    let config = json!({
        "inbounds":[dns_listener("dns")],
        "route":{"dhcp_lease_files":leases},
        "dns":{
            "servers":[
                {"type":"hosts","tag":"fallback"},
                {"type":"hosts","tag":"test-hosts","path":hosts},
                {"type":"local","tag":"neighbors","neighbor_domain":[".lan"]}
            ],
            "rules":[
                {"preferred_by":"test-hosts","server":"test-hosts"},
                {"preferred_by":"neighbors","server":"neighbors"}
            ],
            "final":"fallback"
        }
    });
    let server = Server::start_config(CHEESE_BOX, work.path(), "dns-preferred", &config).await;
    let peer = server.address("dns");
    assert_dns_address(query_dns(peer, "hosts.fixture.test").await, "192.0.2.51");
    assert_dns_address(query_dns(peer, "nas.lan").await, "192.0.2.61");
    std::fs::write(&hosts, "192.0.2.52 hosts.fixture.test\n").unwrap();
    tokio::time::timeout(support::DEADLINE, async {
        loop {
            let reply = query_dns(peer, "hosts.fixture.test").await;
            if reply.answers[0].data.to_string() == "192.0.2.52" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    server.stop().await;
}

#[tokio::test]
async fn hysteria2_chrome_parrot_selects_the_initial_packet_format() {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    use support::{DEADLINE, quic_outbound};
    use tokio::{net::UdpSocket, time::timeout};

    let work = tempfile::tempdir().unwrap();
    for (bind, parrot_size) in [
        (SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), 1250),
        (SocketAddr::from((Ipv6Addr::LOCALHOST, 0)), 1230),
    ] {
        for (mode, disable, expected_size, expected_source_id_len) in [
            ("default", None, parrot_size, 0),
            ("enabled", Some(false), parrot_size, 0),
            ("disabled", Some(true), 1200, 8),
        ] {
            let label = format!("v{}-{mode}", if bind.is_ipv6() { 6 } else { 4 });
            let peer = UdpSocket::bind(bind).await.unwrap();
            let mut outbound = quic_outbound("hysteria2", peer.local_addr().unwrap());
            if let Some(disable) = disable {
                outbound["disable_chrome_parrot"] = json!(disable);
            }
            let config = json!({"outbounds":[outbound]});
            let request = fetch(
                Command::new(CHEESE_BOX),
                work.path(),
                &label,
                &config,
                Some("quic-out"),
                "http://127.0.0.1:1/",
            );
            tokio::pin!(request);
            let mut datagram = [0; 1500];
            let size = tokio::select! {
                output = &mut request => panic!("{label}: fetch exited before sending QUIC: {output:?}"),
                received = timeout(DEADLINE, peer.recv_from(&mut datagram)) => received.unwrap().unwrap().0,
            };
            assert_eq!(size, expected_size, "{label}");
            let destination_id_len = usize::from(datagram[5]);
            assert_eq!(
                datagram[6 + destination_id_len],
                expected_source_id_len,
                "{label}"
            );
        }
    }
}

#[tokio::test]
async fn quic_inbounds_release_live_streams_associations_and_listeners_on_shutdown() {
    use tokio::{task::LocalSet, time::timeout};

    LocalSet::new()
        .run_until(async {
            for protocol in ["tuic", "hysteria2"] {
                timeout(support::DEADLINE, check_quic_shutdown(protocol))
                    .await
                    .unwrap_or_else(|_| panic!("{protocol} shutdown test timed out"));
            }
        })
        .await;
}

async fn check_quic_shutdown(protocol: &str) {
    use cheese_engine::{config::Config, service::Service};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, UdpSocket},
        sync::oneshot,
        task::spawn_local,
    };

    use support::{LOOPBACK, quic_inbound, quic_outbound, socks_command};

    let work = tempfile::tempdir().unwrap();
    let config = Config::parse(json!({"inbounds":[quic_inbound(protocol)]}).to_string()).unwrap();
    let service = Service::bind(&config).await.unwrap();
    let listener = service.local_addr().unwrap();
    let (stop, shutdown) = oneshot::channel();
    let runner = spawn_local(service.run_until(async {
        let _ = shutdown.await;
        Ok(())
    }));
    let front = Server::start_config(
        CHEESE_BOX,
        work.path(),
        "quic-client",
        &json!({
            "inbounds":[{"type":"socks","tag":"socks","listen":"127.0.0.1","listen_port":0}],
            "outbounds":[quic_outbound(protocol,listener)]
        }),
    )
    .await;
    let socks = front.address("socks");

    let tcp_target = TcpListener::bind(LOOPBACK).await.unwrap();
    let (mut downstream, _) = socks_command(socks, 1, tcp_target.local_addr().unwrap()).await;
    downstream.write_all(b"live").await.unwrap();
    let (mut upstream, _) = tcp_target.accept().await.unwrap();
    let mut data = [0; 4];
    upstream.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"live");

    let (_udp_control, _udp_client, udp_forwarder) = open_quic_udp(socks).await;

    stop.send(()).unwrap();
    runner.await.unwrap().unwrap();
    assert_stream_closed(&mut upstream).await;
    assert_stream_closed(&mut downstream).await;
    UdpSocket::bind(listener)
        .await
        .expect("QUIC listener still bound after shutdown");
    UdpSocket::bind(udp_forwarder)
        .await
        .expect("routed UDP socket still bound after shutdown");
    front.stop().await;
}

async fn open_quic_udp(
    socks: std::net::SocketAddr,
) -> (
    tokio::net::TcpStream,
    tokio::net::UdpSocket,
    std::net::SocketAddr,
) {
    use support::{LOOPBACK, socks_command};
    use tokio::net::UdpSocket;

    let udp_target = UdpSocket::bind(LOOPBACK).await.unwrap();
    let udp_client = UdpSocket::bind(LOOPBACK).await.unwrap();
    let (control, relay) = socks_command(socks, 3, udp_client.local_addr().unwrap()).await;
    let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1];
    packet.extend_from_slice(&udp_target.local_addr().unwrap().port().to_be_bytes());
    packet.extend_from_slice(b"live");
    udp_client.send_to(&packet, relay).await.unwrap();
    let mut data = [0; 4];
    let (size, udp_forwarder) = udp_target.recv_from(&mut data).await.unwrap();
    assert_eq!(&data[..size], b"live");
    udp_target.send_to(&data, udp_forwarder).await.unwrap();
    let mut echoed = [0; 16];
    let (size, _) = udp_client.recv_from(&mut echoed).await.unwrap();
    assert_eq!(&echoed[..size], &packet);

    (control, udp_client, udp_forwarder)
}

async fn assert_stream_closed(stream: &mut tokio::net::TcpStream) {
    use std::io::ErrorKind;
    use tokio::io::AsyncReadExt;

    match stream.read(&mut [0; 1]).await {
        Ok(0) => {}
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
            ) => {}
        result => panic!("expected the live TCP stream to close, got {result:?}"),
    }
}
