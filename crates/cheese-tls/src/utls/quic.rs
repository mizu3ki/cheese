use std::sync::Arc;

use rustls::{
    CertificateCompressionAlgorithm, CipherSuite, Error, NamedGroup,
    client::{
        ClientHelloCertificateCompressionAlgorithms, ClientHelloCipherSuites, ClientHelloContext,
        ClientHelloCustomizer, ClientHelloExactExtension, ClientHelloExactExtensions,
        ClientHelloExtensionOrder, ClientHelloExtensionPlan, ClientHelloKeySharePlan,
        ClientHelloPlan, ClientHelloRawExtension, ClientHelloRawExtensions,
        ClientHelloSupportedGroups, Resumption,
    },
};

const ECH: u16 = 0xfe0d;
const APPLICATION_SETTINGS: u16 = 0x44cd;
const TRUST_ANCHORS: u16 = 0xca34;
const SIGNATURE_ALGORITHMS: u16 = 13;

// The length-prefixed IDs in SagerNet quic-go v0.61.0-sing-box-mod.15.
const TRUST_ANCHOR_IDS: &[u8] = &[
    0, 184, 5, 0x82, 0xdf, 0x13, 0x02, 0x01, 5, 0x82, 0xdf, 0x13, 0x02, 0x06, 5, 0x82, 0xdf, 0x13,
    0x02, 0x0d, 5, 0x82, 0xdf, 0x13, 0x02, 0x0e, 5, 0x82, 0xdf, 0x13, 0x02, 0x0f, 5, 0x82, 0xdf,
    0x13, 0x02, 0x12, 5, 0x82, 0xdf, 0x13, 0x02, 0x13, 5, 0x82, 0xdf, 0x13, 0x02, 0x14, 8, 0x83,
    0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x07, 8, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x08, 8,
    0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x09, 8, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01,
    0x0a, 8, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0b, 8, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d,
    0x01, 0x0c, 8, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0d, 8, 0x83, 0x9a, 0x64, 0x8c, 0x9b,
    0x2d, 0x01, 0x12, 8, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x13, 4, 0xd6, 0x79, 0x09, 0x01,
    4, 0xd6, 0x79, 0x09, 0x04, 4, 0xd6, 0x79, 0x09, 0x05, 4, 0xd6, 0x79, 0x09, 0x06, 4, 0xd6, 0x79,
    0x09, 0x07, 4, 0xd6, 0x79, 0x09, 0x08, 4, 0xd6, 0x79, 0x09, 0x0a, 4, 0xd6, 0x79, 0x09, 0x0b, 4,
    0xd6, 0x79, 0x09, 0x0c, 4, 0xd6, 0x79, 0x09, 0x0d, 4, 0xd6, 0x79, 0x09, 0x0f,
];

/// Applies the Hysteria2 Chrome QUIC ClientHello to an existing TLS client.
pub fn configure_chrome_quic(tls: &mut rustls::ClientConfig) {
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.client_hello_customizer = Some(Arc::new(ClientHello {
        grease_ech: !tls.has_ech_config(),
    }));
    tls.resumption = Resumption::disabled();
    tls.enable_early_data = false;
    tls.cert_decompressors
        .retain(|codec| codec.algorithm() == CertificateCompressionAlgorithm::Brotli);
}

#[derive(Debug)]
struct ClientHello {
    grease_ech: bool,
}

impl ClientHelloCustomizer for ClientHello {
    fn build_client_hello_plan(
        &self,
        context: ClientHelloContext<'_>,
    ) -> Result<Option<ClientHelloPlan>, Error> {
        if !context.is_quic {
            return Err(Error::General(
                "the Chrome QUIC profile requires QUIC".into(),
            ));
        }
        let mut order = [
            0,
            10,
            SIGNATURE_ALGORITHMS,
            16,
            27,
            43,
            45,
            51,
            57,
            APPLICATION_SETTINGS,
            ECH,
            TRUST_ANCHORS,
        ];
        fastrand::shuffle(&mut order);

        let alps = super::shape::application_settings_payload(&[b"h3"])?;
        let raw = ClientHelloRawExtensions::try_from(vec![
            ClientHelloRawExtension::new(APPLICATION_SETTINGS, alps)?,
            ClientHelloRawExtension::new(TRUST_ANCHORS, TRUST_ANCHOR_IDS.to_vec())?,
        ])?;
        let plan = ClientHelloPlan::new()
            .with_cipher_suites(ClientHelloCipherSuites::try_from(vec![
                CipherSuite::TLS13_AES_128_GCM_SHA256,
                CipherSuite::TLS13_AES_256_GCM_SHA384,
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            ])?)
            .with_supported_groups(ClientHelloSupportedGroups::try_from(vec![
                NamedGroup::X25519MLKEM768,
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1,
            ])?)
            .with_key_share_plan(
                ClientHelloKeySharePlan::try_from(vec![
                    NamedGroup::X25519MLKEM768,
                    NamedGroup::X25519,
                ])?
                .with_independent_shares(),
            )
            .with_certificate_compression_algorithms(
                ClientHelloCertificateCompressionAlgorithms::try_from(vec![
                    CertificateCompressionAlgorithm::Brotli,
                ])?,
            )
            .with_extensions(ClientHelloExtensionPlan::try_from(vec![
                5, 11, 23, 35, 0xff01,
            ])?)
            .with_extension_order(ClientHelloExtensionOrder::try_from(order.to_vec())?)
            .with_raw_extensions(raw);
        // Match the advertised order while retaining the configured rustls verifier.
        let schemes: [u16; 9] = [
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
        ];
        let mut signatures = (2 * schemes.len() as u16).to_be_bytes().to_vec();
        signatures.extend(schemes.into_iter().flat_map(u16::to_be_bytes));
        let mut exact = vec![ClientHelloExactExtension::new(
            SIGNATURE_ALGORITHMS,
            signatures,
        )?];
        if self.grease_ech {
            let grease = super::shape::EchDraw::draw(&super::profiles::ECH_GREASE_BORING)?;
            exact.push(ClientHelloExactExtension::new(
                ECH,
                super::shape::encrypted_client_hello_body(grease)?,
            )?);
        }
        let exact = ClientHelloExactExtensions::try_from(exact)?;
        Ok(Some(plan.with_exact_extensions(exact)))
    }
}

#[cfg(test)]
mod tests {
    use rustls::quic::{ClientConnection, ServerConnection, Version};

    use super::*;
    use crate::{CryptoOptions, Pem, Versions, client_config_with_pem, server_config_with_crypto};

    #[test]
    fn chrome_quic_can_negotiate_either_advertised_key_share() {
        const CA: &[u8] = include_bytes!("../../../cheese-box/tests/support/tls/ca.pem");
        const CERT: &[u8] = include_bytes!("../../../cheese-box/tests/support/tls/hop-a.pem");
        const KEY: &[u8] = include_bytes!("../../../cheese-box/tests/support/tls/hop-a.key");
        let mut client_config = client_config_with_pem(Some(Pem::Inline(CA)), None, false).unwrap();
        configure_chrome_quic(&mut client_config);
        let client_config = Arc::new(client_config);

        for group in [NamedGroup::X25519, NamedGroup::X25519MLKEM768] {
            let mut server_config = server_config_with_crypto(
                Pem::Inline(CERT),
                Pem::Inline(KEY),
                None,
                Versions::Tls13,
                Default::default(),
                &CryptoOptions {
                    key_exchange: vec![group],
                    ..CryptoOptions::default()
                },
            )
            .unwrap();
            server_config.alpn_protocols = vec![b"h3".to_vec()];
            let mut client = ClientConnection::new(
                client_config.clone(),
                Version::V1,
                "hop-a.test".try_into().unwrap(),
                vec![],
            )
            .unwrap();
            let mut server =
                ServerConnection::new(Arc::new(server_config), Version::V1, vec![]).unwrap();

            let mut flight = Vec::new();
            client.write_hs(&mut flight);
            server.read_hs(&flight).unwrap();
            // ServerHello and the encrypted server handshake use different keys.
            for _ in 0..2 {
                flight.clear();
                assert!(server.write_hs(&mut flight).is_some());
                client.read_hs(&flight).unwrap();
            }
            // Advance through handshake and then application keys to emit Finished.
            for _ in 0..2 {
                flight.clear();
                assert!(client.write_hs(&mut flight).is_some());
                if !flight.is_empty() {
                    server.read_hs(&flight).unwrap();
                }
            }
            assert!(!client.is_handshaking());
            assert!(!server.is_handshaking());
            assert_eq!(
                client.negotiated_key_exchange_group().unwrap().name(),
                group
            );
        }
    }
}
