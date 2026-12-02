mod support;

use std::{
    env,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use serde_json::{Value, json};
use support::{BODY, CHEEZE_BOX, LOOPBACK, Origin, Server, fetch, trojan_inbound, trojan_outbound};
use tokio::{net::UdpSocket, process::Command, task::JoinHandle};

fn sing_box() -> PathBuf {
    env::var_os("SING_BOX_BIN")
        .map(|path| {
            PathBuf::from(path)
                .canonicalize()
                .expect("invalid SING_BOX_BIN")
        })
        .expect("use just test-compat to prepare the pinned sing-box binary")
}

#[tokio::test]
async fn trojan_interoperates_in_both_directions() {
    let sing_box = sing_box();
    let cheeze_box = Path::new(CHEEZE_BOX);
    for (direction, client_bin, server_bin) in [
        ("cheeze-to-sing", cheeze_box, sing_box.as_path()),
        ("sing-to-cheeze", sing_box.as_path(), cheeze_box),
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
    if matches!(case, DnsCase::LegacyRule) && binary != Path::new(CHEEZE_BOX) {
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
        let actual = observe_dns(Path::new(CHEEZE_BOX), case).await;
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
            "{case:?}: cheeze-box differs from sing-box"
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
    let server = Server::start_config(CHEEZE_BOX, work.path(), "dns-origin", &json!({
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
        let query = cheeze_dns::named_query("actual.example", cheeze_dns::RecordType::A).unwrap();
        let reply = tokio::time::timeout(
            support::DEADLINE,
            cheeze_dns::Resolver::new(reference.address("dns")).exchange(&query),
        )
        .await
        .unwrap_or_else(|_| panic!("{protocol} query timed out"))
        .unwrap();
        assert_eq!(reply.metadata.id, query.metadata.id, "{protocol}");
        assert_eq!(
            reply.metadata.response_code,
            cheeze_dns::ResponseCode::NoError,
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
