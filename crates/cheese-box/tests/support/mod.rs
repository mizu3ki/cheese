#[allow(dead_code)]
pub mod clash;

use std::{
    ffi::OsStr,
    fs::{self, File},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    path::{Path, PathBuf},
    process::{Output, Stdio},
    time::Duration,
};

use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    task::JoinHandle,
    time::{sleep, timeout},
};

pub const CHEESE_BOX: &str = env!("CARGO_BIN_EXE_cheese-box");
pub const LOOPBACK: (Ipv4Addr, u16) = (Ipv4Addr::LOCALHOST, 0);
pub const DEADLINE: Duration = Duration::from_secs(8);
pub const BODY: &[u8] = b"response from the loopback origin";

pub fn tls_fixtures() -> PathBuf {
    // Cargo runs integration tests from the package root of the active checkout.
    std::env::current_dir()
        .expect("resolve the test package directory")
        .join("tests/support/tls")
}

pub struct Server {
    child: Child,
    log: PathBuf,
    addresses: Vec<(String, SocketAddr)>,
}

impl Server {
    pub async fn start(
        binary: impl AsRef<OsStr>,
        work_dir: &Path,
        name: &str,
        inbounds: &[Value],
    ) -> Self {
        Self::start_config(binary, work_dir, name, &json!({"inbounds": inbounds})).await
    }

    pub async fn start_config(
        binary: impl AsRef<OsStr>,
        work_dir: &Path,
        name: &str,
        input: &Value,
    ) -> Self {
        let inbounds = input["inbounds"].as_array().unwrap();
        let config = work_dir.join(format!("{name}.json"));
        let log = work_dir.join(format!("{name}.log"));
        fs::write(&config, input.to_string()).unwrap();
        let log_file = File::create(&log).unwrap();
        let child = Command::new(binary)
            .current_dir(work_dir)
            .args(["run", "--disable-color", "-c"])
            .arg(&config)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file.try_clone().unwrap()))
            .stderr(Stdio::from(log_file))
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut server = Self {
            child,
            log,
            addresses: Vec::new(),
        };
        server.addresses = timeout(DEADLINE, async {
            loop {
                let logs = server.logs();
                assert!(
                    server.child.try_wait().unwrap().is_none(),
                    "{name} exited:\n{logs}"
                );
                let addresses: Option<Vec<_>> = inbounds
                    .iter()
                    .map(|inbound| {
                        let tag = inbound["tag"].as_str().unwrap();
                        listener_address(&logs, tag).map(|address| (tag.to_owned(), address))
                    })
                    .collect();
                if let Some(addresses) = addresses {
                    return addresses;
                }
                sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{name} did not start:\n{}", server.logs()));
        server
    }

    #[allow(dead_code)]
    pub async fn clash_address(&self) -> SocketAddr {
        timeout(DEADLINE, async {
            loop {
                for line in self.logs().lines() {
                    if let Some((_, address)) = line.split_once("restful api listening at ")
                        && let Ok(address) = address.trim().parse()
                    {
                        return address;
                    }
                    if line.contains("Clash API started")
                        && let Some(address) = line
                            .split_whitespace()
                            .find_map(|field| field.strip_prefix("listen=")?.parse().ok())
                    {
                        return address;
                    }
                }
                sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("Clash API listener did not start:\n{}", self.logs()))
    }

    pub fn logs(&self) -> String {
        fs::read_to_string(&self.log).unwrap_or_default()
    }

    pub fn address(&self, tag: &str) -> SocketAddr {
        self.addresses
            .iter()
            .find(|(name, _)| name == tag)
            .unwrap()
            .1
    }

    pub async fn stop(mut self) {
        #[cfg(unix)]
        {
            let status = Command::new("kill")
                .args(["-TERM", &self.child.id().unwrap().to_string()])
                .status()
                .await
                .unwrap();
            assert!(status.success(), "could not signal the test server");
        }
        #[cfg(not(unix))]
        self.child.start_kill().unwrap();

        let status = timeout(DEADLINE, self.child.wait())
            .await
            .expect("test server did not exit")
            .unwrap();
        #[cfg(unix)]
        assert!(
            status.success(),
            "test server exited with {status}:\n{}",
            self.logs()
        );
        #[cfg(not(unix))]
        let _ = status;
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("{}:\n{}", self.log.display(), self.logs());
        }
    }
}

fn listener_address(logs: &str, tag: &str) -> Option<SocketAddr> {
    logs.lines().find_map(|line| {
        if line.contains("proxy listener started")
            && line
                .split_whitespace()
                .any(|field| field.strip_prefix("tag=") == Some(tag))
        {
            return line
                .split_whitespace()
                .find_map(|field| field.strip_prefix("listen=")?.parse().ok());
        }
        if !logs.contains("sing-box started (") {
            return None;
        }
        let (inbound, address) = line
            .split_once("tcp server started at ")
            .or_else(|| line.split_once("udp server started at "))?;
        inbound
            .contains(&format!("[{tag}]"))
            .then(|| address.trim().parse().ok())
            .flatten()
    })
}

pub async fn fetch(
    mut command: Command,
    work_dir: &Path,
    name: &str,
    config: &Value,
    outbound: Option<&str>,
    url: &str,
) -> Output {
    let path = work_dir.join(format!("fetch-{name}.json"));
    fs::write(&path, config.to_string()).unwrap();
    command
        .current_dir(work_dir)
        .args(["tools", "fetch", "--disable-color", "-c"])
        .arg(path)
        .kill_on_drop(true);
    if let Some(outbound) = outbound {
        command.args(["-o", outbound]);
    }
    timeout(DEADLINE, command.arg(url).output())
        .await
        .unwrap_or_else(|_| panic!("fetch {name} timed out"))
        .unwrap()
}

pub fn trojan_inbound(tag: &str) -> Value {
    let fixtures = tls_fixtures();
    json!({
        "type": "trojan", "tag": tag, "listen": "127.0.0.1", "listen_port": 0,
        "users": [{"name": "loopback", "password": tag}],
        "tls": {
            "enabled": true,
            "certificate_path": fixtures.join(format!("{tag}.pem")),
            "key_path": fixtures.join(format!("{tag}.key"))
        }
    })
}

pub fn trojan_outbound(tag: &str, server: SocketAddr) -> Value {
    json!({
        "type": "trojan", "tag": tag, "server": server.ip().to_string(), "server_port": server.port(),
        "password": tag,
        "tls": {
            "enabled": true, "server_name": format!("{tag}.test"),
            "certificate_path": tls_fixtures().join("ca.pem")
        }
    })
}

const QUIC_PASSWORD: &str = "loopback-quic-fixture";
const TUIC_UUID: &str = "2dd61d93-75d8-4da4-ac0e-6aece7eac365";

pub fn quic_inbound(protocol: &str) -> Value {
    let tls = trojan_inbound("hop-a")["tls"].clone();
    let mut user = json!({"name":"fixture", "password":QUIC_PASSWORD});
    if protocol == "tuic" {
        user["uuid"] = json!(TUIC_UUID);
    }
    json!({
        "type":protocol, "tag":"quic-in", "listen":"127.0.0.1", "listen_port":0,
        "users":[user], "tls":tls
    })
}

pub fn quic_outbound(protocol: &str, peer: SocketAddr) -> Value {
    let tls = trojan_outbound("hop-a", peer)["tls"].clone();
    let mut outbound = json!({
        "type":protocol, "tag":"quic-out", "server":peer.ip(), "server_port":peer.port(),
        "password":QUIC_PASSWORD, "tls":tls
    });
    if protocol == "tuic" {
        outbound["uuid"] = json!(TUIC_UUID);
    }
    outbound
}

pub async fn socks_command(
    entry: SocketAddr,
    command: u8,
    destination: SocketAddr,
) -> (TcpStream, SocketAddrV4) {
    let SocketAddr::V4(destination) = destination else {
        panic!("expected IPv4 loopback destination");
    };
    let mut control = TcpStream::connect(entry).await.unwrap();
    control.write_all(&[5, 1, 0]).await.unwrap();
    let mut selection = [0; 2];
    control.read_exact(&mut selection).await.unwrap();
    assert_eq!(selection, [5, 0]);

    let mut request = vec![5, command, 0, 1];
    request.extend_from_slice(&destination.ip().octets());
    request.extend_from_slice(&destination.port().to_be_bytes());
    control.write_all(&request).await.unwrap();
    let mut reply = [0; 10];
    control.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    let address = Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]);
    let port = u16::from_be_bytes([reply[8], reply[9]]);
    (control, SocketAddrV4::new(address, port))
}

pub struct Origin {
    port: u16,
    task: JoinHandle<()>,
}

impl Origin {
    pub async fn start() -> Self {
        let listener = TcpListener::bind(LOOPBACK).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(socket);
            let mut request_line = String::new();
            reader.read_line(&mut request_line).await.unwrap();
            assert!(
                request_line.starts_with("GET /probe HTTP/"),
                "{request_line:?}"
            );
            let mut header = String::new();
            loop {
                header.clear();
                assert!(reader.read_line(&mut header).await.unwrap() > 0);
                if header == "\r\n" {
                    break;
                }
            }
            let socket = reader.get_mut();
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                BODY.len()
            );
            socket.write_all(head.as_bytes()).await.unwrap();
            socket.write_all(BODY).await.unwrap();
            socket.shutdown().await.unwrap();
        });
        Self { port, task }
    }

    pub fn url(&self, host: &str) -> String {
        format!("http://{host}:{}/probe", self.port)
    }

    pub async fn served(mut self) {
        timeout(DEADLINE, &mut self.task)
            .await
            .expect("origin received no request")
            .unwrap();
    }
}

impl Drop for Origin {
    fn drop(&mut self) {
        self.task.abort();
    }
}
