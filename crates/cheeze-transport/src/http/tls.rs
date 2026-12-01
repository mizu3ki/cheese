use std::{io, path::Path};

use cheeze_tls::{Client, Server, client_config, server_config};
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
    client_with_alpn(server_name, certificate_path, &[b"http/1.1"])
}

pub(super) fn fetch_tls(server_name: &str) -> io::Result<Client> {
    client_with_alpn(server_name, None, &[b"h2", b"http/1.1"])
}

fn client_with_alpn(
    server_name: &str,
    certificate_path: Option<&Path>,
    alpn: &[&[u8]],
) -> io::Result<Client> {
    let mut config = client_config(certificate_path)?;
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    Client::new(config, server_name)
}

pub fn server_tls(certificate_path: &Path, key_path: &Path) -> io::Result<Server> {
    let mut config = server_config(certificate_path, key_path)?;
    config.alpn_protocols.push(b"http/1.1".to_vec());
    Ok(Server::new(config))
}
