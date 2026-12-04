use std::net::SocketAddr;

use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    process::Command,
    task::JoinSet,
    time::timeout,
};

use crate::support::{CHEESE_BOX, DEADLINE, LOOPBACK, Origin, Server, fetch, socks_command};

fn tls() -> (Value, Value) {
    let now = OffsetDateTime::now_utc();
    let mut ca = CertificateParams::new(Vec::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.not_before = now - Duration::days(1);
    ca.not_after = now + Duration::days(30);
    let ca_key = KeyPair::generate().unwrap();
    let trusted = ca.self_signed(&ca_key).unwrap().pem();
    let issuer = Issuer::new(ca, ca_key);
    let mut leaf = CertificateParams::new(vec!["naive.fixture.test".into()]).unwrap();
    leaf.extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    leaf.not_before = now - Duration::days(1);
    leaf.not_after = now + Duration::days(7);
    let key = KeyPair::generate().unwrap();
    let certificate = leaf.signed_by(&key, &issuer).unwrap().pem();
    (
        json!({"enabled":true,"certificate":certificate,"key":key.serialize_pem()}),
        json!({"enabled":true,"server_name":"naive.fixture.test","certificate":trusted}),
    )
}

fn naive_config(server: SocketAddr, detour: SocketAddr, tls: Value, password: &str) -> Value {
    json!({
        "inbounds":[{"type":"socks","tag":"front","listen":"127.0.0.1","listen_port":0}],
        "outbounds":[
            {"type":"naive","tag":"naive","server":server.ip(),"server_port":server.port(),
             "username":"fixture","password":password,"tls":tls,"detour":"via"},
            {"type":"socks","tag":"via","server":detour.ip(),"server_port":detour.port(),"network":"tcp"}
        ],
        "route":{"final":"naive"}
    })
}

async fn echo_after_eof(listener: TcpListener) {
    let mut tasks = JoinSet::new();
    for _ in 0..2 {
        let (mut stream, _) = listener.accept().await.unwrap();
        tasks.spawn(async move {
            let mut payload = Vec::new();
            stream.read_to_end(&mut payload).await.unwrap();
            stream.write_all(&payload).await.unwrap();
            stream.shutdown().await.unwrap();
        });
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
}

async fn send_and_half_close(entry: SocketAddr, origin: SocketAddr, fill: u8) {
    let (mut stream, _) = socks_command(entry, 1, origin).await;
    let expected = vec![fill; 160 * 1024];
    stream.write_all(&expected).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut payload = Vec::new();
    stream.read_to_end(&mut payload).await.unwrap();
    assert_eq!(payload, expected);
}

#[tokio::test]
async fn naive_http2_with_detour_preserves_concurrency_half_close_and_authentication() {
    let work = tempfile::tempdir().unwrap();
    let (server_tls, client_tls) = tls();
    let remote = Server::start(
        CHEESE_BOX,
        work.path(),
        "naive-remote",
        &[
            json!({"type":"naive","tag":"naive","listen":"127.0.0.1","listen_port":0,
                  "users":[{"username":"fixture","password":"correct"}],"tls":server_tls}),
            json!({"type":"socks","tag":"detour","listen":"127.0.0.1","listen_port":0}),
        ],
    )
    .await;
    let config = naive_config(
        remote.address("naive"),
        remote.address("detour"),
        client_tls,
        "correct",
    );
    let front = Server::start_config(CHEESE_BOX, work.path(), "naive-front", &config).await;
    let listener = TcpListener::bind(LOOPBACK).await.unwrap();
    let origin = listener.local_addr().unwrap();
    let echo = tokio::spawn(echo_after_eof(listener));
    timeout(DEADLINE, async {
        let entry = front.address("front");
        tokio::join!(
            send_and_half_close(entry, origin, b'a'),
            send_and_half_close(entry, origin, b'b'),
        );
        echo.await.unwrap();
    })
    .await
    .expect("Naive streams did not finish");

    let mut wrong = config;
    wrong["outbounds"][0]["password"] = json!("wrong");
    let origin = Origin::start().await;
    let failure = fetch(
        Command::new(CHEESE_BOX),
        work.path(),
        "naive-bad-password",
        &wrong,
        Some("naive"),
        &origin.url("127.0.0.1"),
    )
    .await;
    assert!(!failure.status.success(), "{failure:?}");
    let stderr = String::from_utf8_lossy(&failure.stderr);
    assert!(
        stderr.contains("Naive CONNECT returned status 407"),
        "{stderr}"
    );

    front.stop().await;
    remote.stop().await;
}
