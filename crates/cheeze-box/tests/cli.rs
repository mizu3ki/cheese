mod support;

use serde_json::json;
use support::{BODY, CHEEZE_BOX, Origin, Server, fetch, trojan_inbound, trojan_outbound};
use tokio::process::Command;

#[tokio::test]
async fn fetch_through_socks_and_two_trojans_checks_each_tls_identity() {
    let work = tempfile::tempdir().unwrap();
    let inbounds = [
        json!({"type":"socks", "tag":"entry", "listen":"127.0.0.1", "listen_port":0}),
        trojan_inbound("hop-a"),
        trojan_inbound("hop-b"),
    ];
    let server = Server::start(CHEEZE_BOX, work.path(), "multihop", &inbounds).await;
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
            Command::new(CHEEZE_BOX),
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
        Command::new(CHEEZE_BOX),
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

    let alone = Command::new(CHEEZE_BOX)
        .arg("check")
        .arg("-c")
        .arg(&second)
        .output()
        .await
        .unwrap();
    assert!(!alone.status.success());
    assert!(String::from_utf8_lossy(&alone.stderr).contains("log.disabled"));

    let merged = Command::new(CHEEZE_BOX)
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
