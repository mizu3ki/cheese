use std::{io, path::Path, sync::Arc};

use cheeze_tls::{Client, Server, TimeProvider, client_config_with_time, server_config_with_time};
use hyper::Version;

use crate::tcp::Session;

pub(super) async fn secure_session(
    session: Session,
    tls: &Client,
) -> io::Result<(Session, Version)> {
    let bound_addr = session.bound_addr();
    let stream = tls
        .connect(session)
        .await
        .map_err(|error| io::Error::new(error.kind(), format!("TLS handshake: {error}")))?;
    let version = match stream.get_ref().1.alpn_protocol() {
        Some(b"h2") => Version::HTTP_2,
        _ => Version::HTTP_11,
    };
    Ok((Session::from_stream(stream, bound_addr), version))
}

pub fn client_tls(server_name: &str, certificate_path: Option<&Path>) -> io::Result<Client> {
    client_tls_with_time(server_name, certificate_path, None)
}

pub fn client_tls_with_time(
    server_name: &str,
    certificate_path: Option<&Path>,
    clock: Option<Arc<dyn TimeProvider>>,
) -> io::Result<Client> {
    client_with_alpn(server_name, certificate_path, &[b"http/1.1"], clock)
}

pub(super) fn fetch_tls(server_name: &str) -> io::Result<Client> {
    client_with_alpn(server_name, None, &[b"h2", b"http/1.1"], None)
}

fn client_with_alpn(
    server_name: &str,
    certificate_path: Option<&Path>,
    alpn: &[&[u8]],
    clock: Option<Arc<dyn TimeProvider>>,
) -> io::Result<Client> {
    let mut config = client_config_with_time(certificate_path, clock)?;
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    Client::new(config, server_name)
}

pub fn server_tls(certificate_path: &Path, key_path: &Path) -> io::Result<Server> {
    server_tls_with_time(certificate_path, key_path, None)
}

pub fn server_tls_with_time(
    certificate_path: &Path,
    key_path: &Path,
    clock: Option<Arc<dyn TimeProvider>>,
) -> io::Result<Server> {
    let mut config = server_config_with_time(certificate_path, key_path, clock)?;
    config.alpn_protocols.push(b"http/1.1".to_vec());
    Ok(Server::new(config))
}
