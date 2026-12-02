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
use crate::support::{DEADLINE, TLS_FIXTURES};

struct Reference {
    child: Child,
    address: SocketAddr,
    log: PathBuf,
}

impl Reference {
    async fn start(mut command: Command, address: SocketAddr, work: &Path, label: &str) -> Self {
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
                match TcpStream::connect(address).await {
                    Ok(_) => break,
                    Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                        sleep(Duration::from_millis(20)).await;
                    }
                    Err(error) => panic!("{label}: {error}"),
                }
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
#[ignore = "requires the standalone Shadowsocks Rust reference server"]
async fn shadowsocks_legacy_outbounds_match_sing_box_against_ssserver() {
    let server =
        env::var_os("SHADOWSOCKS_RUST_SERVER_BIN").expect("set SHADOWSOCKS_RUST_SERVER_BIN");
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
        let mut command = Command::new(&server);
        command.args([
            "-s",
            &address.to_string(),
            "-m",
            method,
            "-k",
            "loopback-test",
            "-U",
        ]);
        let target = Reference::start(command, address, work.path(), method).await;
        for (implementation, client) in [
            ("sing", reference.as_path()),
            ("cheese", Path::new(CHEESE_BOX)),
        ] {
            let label = format!("shadowsocks-legacy-{method}-{implementation}");
            let outbound = shadowsocks_outbound(target.address, method, "loopback-test");
            assert_proxy_traffic(client, work.path(), &label, outbound).await;
        }
        target.stop().await;
    }
}

#[tokio::test]
#[ignore = "requires the standalone obfs-server and v2ray-plugin references"]
async fn shadowsocks_sip003_outbounds_match_sing_box_against_reference_plugins() {
    let obfs = env::var_os("SIMPLE_OBFS_SERVER_BIN").expect("set SIMPLE_OBFS_SERVER_BIN");
    let v2ray = env::var_os("V2RAY_PLUGIN_BIN").expect("set V2RAY_PLUGIN_BIN");
    let reference = sing_box();
    let work = tempfile::tempdir().unwrap();
    let method = "aes-128-gcm";
    let password = "loopback-test";
    let mut inbound = shadowsocks_inbound(method, password);
    inbound["network"] = json!("tcp");
    let backend = Server::start(&reference, work.path(), "plugin-backend", &[inbound]).await;
    let backend = backend.address("remote");
    let cert = Path::new(TLS_FIXTURES).join("hop-a.pem");
    let key = Path::new(TLS_FIXTURES).join("hop-a.key");
    let ca = Path::new(TLS_FIXTURES).join("ca.pem");
    let name = "hop-a.test";

    for (label, mode, secret, mux) in [
        ("http-obfs", "http", false, 0),
        ("tls-obfs", "tls", false, 0),
        ("ws", "websocket", false, 0),
        ("ws-mux", "websocket", false, 1),
        ("wss", "websocket", true, 0),
    ] {
        let address = free_tcp_udp_address().await;
        let (mut command, plugin, mut options) = match mode {
            "http" | "tls" => {
                let mut command = Command::new(&obfs);
                sip003_environment(&mut command, address, backend, &format!("obfs={mode}"));
                (
                    command,
                    "obfs-local",
                    format!("obfs={mode};obfs-host={name}"),
                )
            }
            _ => {
                let mut command = Command::new(&v2ray);
                let options = format!("mode={mode};host={name};path=/carrier;mux={mux}");
                command.args(["-server", "-loglevel", "debug"]);
                sip003_environment(&mut command, address, backend, &options);
                (command, "v2ray-plugin", options)
            }
        };
        if secret {
            command
                .arg("-tls")
                .arg("-cert")
                .arg(&cert)
                .arg("-key")
                .arg(&key);
            options.push_str(&format!(";tls;cert={}", ca.display()));
        }
        let target = Reference::start(command, address, work.path(), label).await;
        for (implementation, client) in [
            ("sing", reference.as_path()),
            ("cheese", Path::new(CHEESE_BOX)),
        ] {
            let label = format!("shadowsocks-sip003-{label}-{implementation}");
            let mut outbound = shadowsocks_outbound(target.address, method, password);
            outbound["plugin"] = json!(plugin);
            outbound["plugin_opts"] = json!(options);
            outbound["udp_over_tcp"] = json!(true);
            assert_proxy_traffic(client, work.path(), &label, outbound).await;
        }
        target.stop().await;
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
