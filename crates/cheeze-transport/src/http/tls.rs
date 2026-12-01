use std::{io, path::Path};

use cheeze_tls::{Client, Server, client_config, server_config};

pub fn client_tls(server_name: &str, certificate_path: Option<&Path>) -> io::Result<Client> {
    let mut config = client_config(certificate_path)?;
    config.alpn_protocols.push(b"http/1.1".to_vec());
    Client::new(config, server_name)
}

pub fn server_tls(certificate_path: &Path, key_path: &Path) -> io::Result<Server> {
    let mut config = server_config(certificate_path, key_path)?;
    config.alpn_protocols.push(b"http/1.1".to_vec());
    Ok(Server::new(config))
}
