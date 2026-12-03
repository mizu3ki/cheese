mod profiles;
pub(super) mod quic;
mod shape;

use std::{
    io,
    sync::{Arc, OnceLock},
};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use rustls::{
    Error,
    client::{
        ClientHelloContext, ClientHelloCustomizer, ClientHelloPlan, ClientHelloSessionId,
        Resumption,
    },
};

use crate::{ClientConfig, Versions};
use profiles::UtlsClientHelloProfile;

/// A browser-style preset for outbound TLS ClientHello messages.
#[derive(Clone, Copy, Debug)]
pub struct Fingerprint(&'static UtlsClientHelloProfile);

impl Fingerprint {
    /// Resolves a configured fingerprint name. An empty name selects Chrome.
    pub fn named(name: &str) -> Option<Self> {
        let name = match name {
            "random" => {
                static RANDOM: OnceLock<&str> = OnceLock::new();
                RANDOM.get_or_init(|| ["chrome", "firefox", "safari"][fastrand::usize(..3)])
            }
            name => name,
        };
        profiles::named(name).map(Self)
    }

    pub(super) fn versions(self, configured: Versions) -> io::Result<Versions> {
        match (shape::profile_offers_tls13(self.0), configured) {
            (false, Versions::Tls13) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "uTLS fingerprint only supports TLS 1.2",
            )),
            (false, _) => Ok(Versions::Tls12),
            (_, configured) => Ok(configured),
        }
    }

    pub(super) fn apply(self, config: &mut ClientConfig) {
        config.client_hello_customizer = Some(Arc::new(self));
        config.resumption = Resumption::disabled();
        shape::retain_profile_certificate_decompressors(self.0, &mut config.cert_decompressors);
    }
}

impl ClientHelloCustomizer for Fingerprint {
    fn build_client_hello_plan(
        &self,
        context: ClientHelloContext<'_>,
    ) -> Result<Option<ClientHelloPlan>, Error> {
        if context.is_quic {
            return Err(Error::General(
                "uTLS presets here require stream TLS".into(),
            ));
        }
        let alpn = (!context.alpn_protocols.is_empty()).then_some(context.alpn_protocols);
        let draws = shape::HelloDraws::draw(self.0)?;
        let mut plan =
            shape::apply_utls_profile(ClientHelloPlan::new(), self.0, context, &draws, alpn)?;
        if !context.versions.contains(&&rustls::version::TLS13) {
            let mut session_id = vec![0; 32];
            SystemRandom::new()
                .fill(&mut session_id)
                .map_err(|_| Error::General("uTLS session ID generation failed".into()))?;
            plan = plan.with_session_id(ClientHelloSessionId::try_from(session_id)?);
        }
        Ok(Some(plan))
    }
}

#[cfg(test)]
mod tests {
    use rustls::{ClientConnection, Connection, ServerConnection, pki_types::ServerName};

    use super::*;
    use crate::{
        CertificatePins, CryptoOptions, Pem, client_config_with_crypto, server_config_with_pem,
    };

    fn transfer(from: &mut Connection, to: &mut Connection) -> Vec<u8> {
        let mut bytes = Vec::new();
        while from.wants_write() {
            from.write_tls(&mut bytes).unwrap();
        }
        let mut input = bytes.as_slice();
        while !input.is_empty() {
            assert_ne!(to.read_tls(&mut input).unwrap(), 0);
            to.process_new_packets().unwrap();
        }
        bytes
    }

    fn extension_ids(hello: &[u8]) -> Vec<u16> {
        let read_u16 = |offset| u16::from_be_bytes([hello[offset], hello[offset + 1]]);
        // TLS record header, handshake header, legacy version and random.
        let mut offset = 5 + 4 + 2 + 32;
        offset += 1 + usize::from(hello[offset]);
        offset += 2 + usize::from(read_u16(offset));
        offset += 1 + usize::from(hello[offset]);
        let end = offset + 2 + usize::from(read_u16(offset));
        offset += 2;
        let mut ids = Vec::new();
        while offset < end {
            ids.push(read_u16(offset));
            offset += 4 + usize::from(read_u16(offset + 2));
        }
        ids
    }

    #[test]
    fn browser_presets_authenticate_tls_and_emit_distinct_client_hellos() {
        const CA: &[u8] = include_bytes!("../../../cheese-box/tests/support/tls/ca.pem");
        const CERT: &[u8] = include_bytes!("../../../cheese-box/tests/support/tls/hop-a.pem");
        const KEY: &[u8] = include_bytes!("../../../cheese-box/tests/support/tls/hop-a.key");
        let mut server = server_config_with_pem(Pem::Inline(CERT), Pem::Inline(KEY), None).unwrap();
        server.alpn_protocols = vec![b"http/1.1".to_vec()];
        let server = Arc::new(server);
        for (name, versions) in [
            ("chrome", Versions::Both),
            ("firefox", Versions::Both),
            ("safari", Versions::Both),
            ("edge", Versions::Both),
            ("ios", Versions::Both),
            ("android", Versions::Both),
            ("qq", Versions::Both),
            ("random", Versions::Both),
            ("chrome", Versions::Tls12),
        ] {
            let mut config = client_config_with_crypto(
                Some(Pem::Inline(CA)),
                None,
                false,
                CertificatePins::default(),
                versions,
                &CryptoOptions {
                    utls: Some(Fingerprint::named(name).unwrap()),
                    ..Default::default()
                },
            )
            .unwrap();
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
            let mut client = Connection::Client(
                ClientConnection::new(
                    Arc::new(config),
                    ServerName::try_from("hop-a.test").unwrap(),
                )
                .unwrap_or_else(|error| panic!("{name}: {error}")),
            );
            let mut peer = Connection::Server(ServerConnection::new(server.clone()).unwrap());
            let hello = transfer(&mut client, &mut peer);
            let extensions = extension_ids(&hello);
            match name {
                "chrome" => assert!(extensions.contains(&0xca34)),
                "firefox" => assert!(extensions.contains(&0x0022)),
                _ => {}
            }
            for _ in 0..8 {
                if !client.is_handshaking() && !peer.is_handshaking() {
                    break;
                }
                transfer(&mut peer, &mut client);
                transfer(&mut client, &mut peer);
            }
            assert!(!client.is_handshaking() && !peer.is_handshaking());
            assert_eq!(client.alpn_protocol(), Some(b"http/1.1".as_slice()));
            if matches!(versions, Versions::Tls12) {
                assert_eq!(
                    client.protocol_version(),
                    Some(rustls::ProtocolVersion::TLSv1_2)
                );
            }
        }
    }
}
