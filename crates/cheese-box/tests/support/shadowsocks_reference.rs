use std::{
    env,
    fs::File,
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use tokio::{
    net::{TcpListener, TcpStream, UdpSocket},
    process::{Child, Command},
    time::{sleep, timeout},
};

use super::{
    CHEESE_BOX, LOOPBACK, Server, assert_proxy_traffic, json, shadowsocks_inbound,
    shadowsocks_outbound, sing_box,
};
use crate::support::{DEADLINE, tls_fixtures};

struct Reference {
    child: Child,
    address: SocketAddr,
    log: PathBuf,
}

impl Reference {
    async fn start(
        mut command: Command,
        address: SocketAddr,
        work: &Path,
        label: &str,
        ready_file: Option<&Path>,
    ) -> Self {
        let log = work.join(format!("{label}.log"));
        let file = File::create(&log).unwrap();
        let mut child = command
            .stdin(Stdio::null())
            .stdout(file.try_clone().unwrap())
            .stderr(file)
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        timeout(DEADLINE, async {
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    panic!(
                        "{label}: {status}\n{}",
                        std::fs::read_to_string(&log).unwrap()
                    );
                }
                if ready_file.is_none_or(Path::is_file) {
                    match TcpStream::connect(address).await {
                        Ok(_) => break,
                        Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {}
                        Err(error) => panic!("{label}: {error}"),
                    }
                }
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "{label}: listener timed out\n{}",
                std::fs::read_to_string(&log).unwrap()
            )
        });
        Self {
            child,
            address,
            log,
        }
    }

    async fn stop(mut self) {
        self.child.kill().await.unwrap();
    }
}

impl Drop for Reference {
    fn drop(&mut self) {
        if std::thread::panicking()
            && let Ok(log) = std::fs::read_to_string(&self.log)
        {
            eprintln!("{}:\n{log}", self.log.display());
        }
    }
}

async fn free_tcp_udp_address() -> SocketAddr {
    loop {
        let tcp = TcpListener::bind(LOOPBACK).await.unwrap();
        let address = tcp.local_addr().unwrap();
        if UdpSocket::bind(address).await.is_ok() {
            return address;
        }
    }
}

#[tokio::test]
async fn shadowsocks_legacy_outbounds_match_sing_box() {
    let server = reference_override("SHADOWSOCKS_RUST_SERVER_BIN");
    let reference = sing_box();
    let work = tempfile::tempdir().unwrap();
    for method in [
        "aes-128-ctr",
        "aes-192-ctr",
        "aes-256-ctr",
        "aes-128-cfb",
        "aes-192-cfb",
        "aes-256-cfb",
        "rc4-md5",
        "chacha20-ietf",
    ] {
        let address = free_tcp_udp_address().await;
        let target = if let Some(server) = &server {
            let mut command = Command::new(server);
            command.args([
                "-s",
                &address.to_string(),
                "-m",
                method,
                "-k",
                "loopback-test",
                "-U",
            ]);
            Reference::start(command, address, work.path(), method, None).await
        } else {
            start_mihomo(work.path(), address, method, None).await
        };
        let outbound = shadowsocks_outbound(target.address, method, "loopback-test");
        assert_reference_outbound(
            &reference,
            work.path(),
            &format!("shadowsocks-legacy-{method}"),
            outbound,
        )
        .await;
        target.stop().await;
    }
}

#[tokio::test]
async fn shadowsocks_simple_obfs_outbounds_match_sing_box() {
    let obfs = reference_override("SIMPLE_OBFS_SERVER_BIN");
    let reference = sing_box();
    let work = tempfile::tempdir().unwrap();
    let backend = if obfs.is_some() {
        Some(start_plugin_backend(&reference, work.path()).await)
    } else {
        None
    };
    for mode in ["http", "tls"] {
        let address = free_tcp_udp_address().await;
        let target = if let Some((obfs, backend)) = obfs.as_ref().zip(backend.as_ref()) {
            let mut command = Command::new(obfs);
            sip003_environment(
                &mut command,
                address,
                backend.address("remote"),
                &format!("obfs={mode}"),
            );
            Reference::start(command, address, work.path(), mode, None).await
        } else {
            start_mihomo(work.path(), address, "aes-128-gcm", Some(mode)).await
        };
        let mut outbound = shadowsocks_outbound(target.address, "aes-128-gcm", "loopback-test");
        outbound["plugin"] = json!("obfs-local");
        outbound["plugin_opts"] = json!(format!("obfs={mode};obfs-host=hop-a.test"));
        outbound["udp_over_tcp"] = json!(true);
        assert_reference_outbound(
            &reference,
            work.path(),
            &format!("shadowsocks-sip003-{mode}-obfs"),
            outbound,
        )
        .await;
        target.stop().await;
    }
    if let Some(backend) = backend {
        backend.stop().await;
    }
}

#[tokio::test]
async fn shadowsocks_v2ray_plugin_outbounds_match_sing_box() {
    let v2ray = reference_override("V2RAY_PLUGIN_BIN").expect("run cargo xtask test-compat");
    let reference = sing_box();
    let work = tempfile::tempdir().unwrap();
    let backend = start_plugin_backend(&reference, work.path()).await;
    let fixtures = tls_fixtures();
    let cert = fixtures.join("hop-a.pem");
    let key = fixtures.join("hop-a.key");
    std::fs::copy(fixtures.join("ca.pem"), work.path().join("ca.pem")).unwrap();

    for (label, tls, mux) in [("ws", false, 0), ("ws-mux", false, 1), ("wss", true, 0)] {
        let address = free_tcp_udp_address().await;
        let mut command = Command::new(&v2ray);
        let mut options = format!("mode=websocket;host=hop-a.test;path=/carrier;mux={mux}");
        command.args(["-server", "-loglevel", "debug"]);
        sip003_environment(&mut command, address, backend.address("remote"), &options);
        if tls {
            command
                .arg("-tls")
                .arg("-cert")
                .arg(&cert)
                .arg("-key")
                .arg(&key);
            options.push_str(";tls;cert=ca.pem");
        }
        let target = Reference::start(command, address, work.path(), label, None).await;
        let mut outbound = shadowsocks_outbound(target.address, "aes-128-gcm", "loopback-test");
        outbound["plugin"] = json!("v2ray-plugin");
        outbound["plugin_opts"] = json!(options);
        outbound["udp_over_tcp"] = json!(true);
        assert_reference_outbound(
            &reference,
            work.path(),
            &format!("shadowsocks-sip003-{label}"),
            outbound,
        )
        .await;
        target.stop().await;
    }
    backend.stop().await;
}

fn reference_override(name: &str) -> Option<std::ffi::OsString> {
    env::var_os(name).filter(|path| !path.is_empty())
}

async fn start_plugin_backend(reference: &Path, work: &Path) -> Server {
    let mut inbound = shadowsocks_inbound("aes-128-gcm", "loopback-test");
    inbound["network"] = json!("tcp");
    Server::start(reference, work, "plugin-backend", &[inbound]).await
}

async fn start_mihomo(
    work: &Path,
    address: SocketAddr,
    method: &str,
    obfs: Option<&str>,
) -> Reference {
    let mihomo = reference_override("MIHOMO_BIN").expect("run cargo xtask test-compat");
    let home = work.join(format!("mihomo-{}", address.port()));
    std::fs::create_dir(&home).unwrap();
    let config = home.join("config.yaml");
    let mut inbound = json!({
        "type":"shadowsocks", "name":"ss", "listen":address.ip(), "port":address.port(),
        "cipher":method, "password":"loopback-test", "udp":obfs.is_none()
    });
    if let Some(mode) = obfs {
        inbound["simple-obfs"] = json!({"enable":true, "mode":mode});
    }
    std::fs::write(
        &config,
        json!({"mode":"direct", "listeners":[inbound]}).to_string(),
    )
    .unwrap();
    let ready_file = home.join("mihomo-ready");
    let mut command = Command::new(mihomo);
    // Mihomo binds listeners before it enables forwarding. The hook runs after both.
    command
        .current_dir(&home)
        .arg("-d")
        .arg(&home)
        .arg("-f")
        .arg(&config)
        .args(["-post-up", "echo ready > mihomo-ready"]);
    Reference::start(
        command,
        address,
        work,
        &format!("mihomo-{}", address.port()),
        Some(&ready_file),
    )
    .await
}

async fn assert_reference_outbound(
    reference: &Path,
    work: &Path,
    case: &str,
    outbound: serde_json::Value,
) {
    for (implementation, client) in [("sing", reference), ("cheese", Path::new(CHEESE_BOX))] {
        let label = format!("{case}-{implementation}");
        assert_proxy_traffic(client, work, &label, outbound.clone()).await;
    }
}

fn sip003_environment(
    command: &mut Command,
    incoming: SocketAddr,
    backend: SocketAddr,
    options: &str,
) {
    command
        .env("SS_REMOTE_HOST", incoming.ip().to_string())
        .env("SS_REMOTE_PORT", incoming.port().to_string())
        .env("SS_LOCAL_HOST", backend.ip().to_string())
        .env("SS_LOCAL_PORT", backend.port().to_string())
        .env("SS_PLUGIN_OPTIONS", options);
}
