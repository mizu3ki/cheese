use std::{path::PathBuf, time::Duration};

use serde::Deserialize;

use super::{DecodeResult, invalid};
use crate::config::input::OneOrMany;

/// Owned PEM data decoded from proxy TLS settings.
#[derive(Clone)]
pub enum PemData {
    /// Path to a file containing PEM data.
    File(PathBuf),
    /// PEM text embedded directly in the configuration.
    Inline(String),
}

impl PemData {
    /// Borrows the path or bytes for a TLS configuration builder.
    pub fn as_pem(&self) -> cheese_tls::Pem<'_> {
        match self {
            Self::File(path) => cheese_tls::Pem::File(path),
            Self::Inline(pem) => cheese_tls::Pem::Inline(pem.as_bytes()),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::config) struct ServerTlsInput {
    pub(in crate::config) enabled: Option<bool>,
    pub(in crate::config) alpn: Option<OneOrMany<String>>,
    certificate: Option<OneOrMany<String>>,
    certificate_path: Option<PathBuf>,
    key: Option<OneOrMany<String>>,
    key_path: Option<PathBuf>,
    pub(in crate::config) min_version: Option<String>,
    pub(in crate::config) max_version: Option<String>,
    handshake_timeout: Option<String>,
    cipher_suites: Option<OneOrMany<CipherSuite>>,
    curve_preferences: Option<OneOrMany<KeyExchange>>,
    client_authentication: Option<ClientAuthInput>,
    client_certificate: Option<OneOrMany<String>>,
    client_certificate_path: Option<PathBuf>,
    client_certificate_public_key_sha256: Option<OneOrMany<String>>,
}

/// Client authentication policy shared by the proxy TLS listeners.
#[derive(Clone, Debug, Default)]
pub struct ClientAuth {
    mode: cheese_tls::ClientAuthMode,
    roots: Option<PemData>,
    pins: Vec<[u8; 32]>,
}

impl ClientAuth {
    pub(crate) fn as_ref(&self) -> cheese_tls::ClientAuth<'_> {
        cheese_tls::ClientAuth {
            mode: self.mode,
            roots: self.roots.as_ref().map(PemData::as_pem),
            public_key_pins: &self.pins,
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum ClientAuthInput {
    No,
    Request,
    RequireAny,
    VerifyIfGiven,
    RequireAndVerify,
}

impl ServerTlsInput {
    pub(in crate::config) fn crypto(&mut self) -> cheese_tls::CryptoOptions {
        crypto(self.cipher_suites.take(), self.curve_preferences.take())
    }

    pub(in crate::config) fn handshake_timeout(
        &self,
        path: &str,
    ) -> DecodeResult<Option<Duration>> {
        handshake_timeout(self.handshake_timeout.as_deref(), path)
    }

    pub(in crate::config) fn client_auth(&mut self, path: &str) -> DecodeResult<ClientAuth> {
        use cheese_tls::ClientAuthMode;
        let roots = pem(
            self.client_certificate.take(),
            self.client_certificate_path.take(),
            path,
            "client_certificate",
        )?;
        let pins = pins(
            self.client_certificate_public_key_sha256.take(),
            path,
            "client_certificate_public_key_sha256",
        )?;
        if roots.is_some() && !pins.is_empty() {
            return Err(invalid(format!(
                "{path}.tls: client certificate CAs conflict with public-key pins"
            )));
        }
        let mode = match self.client_authentication.take() {
            Some(ClientAuthInput::No) => ClientAuthMode::None,
            Some(ClientAuthInput::Request) => ClientAuthMode::Request,
            Some(ClientAuthInput::RequireAny) => ClientAuthMode::RequireAny,
            Some(ClientAuthInput::VerifyIfGiven) => ClientAuthMode::VerifyIfGiven,
            Some(ClientAuthInput::RequireAndVerify) => ClientAuthMode::RequireAndVerify,
            None if roots.is_some() || !pins.is_empty() => ClientAuthMode::RequireAndVerify,
            None => ClientAuthMode::None,
        };
        Ok(ClientAuth { mode, roots, pins })
    }

    pub(in crate::config) fn identity(&mut self, path: &str) -> DecodeResult<(PemData, PemData)> {
        let required = |value: Option<OneOrMany<String>>, file: Option<PathBuf>, field| {
            pem(value, file, path, field)?
                .ok_or_else(|| invalid(format!("{path}.tls.{field}: expected PEM material")))
        };
        Ok((
            required(
                self.certificate.take(),
                self.certificate_path.take(),
                "certificate",
            )?,
            required(self.key.take(), self.key_path.take(), "key")?,
        ))
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::config) struct ClientInput {
    pub(in crate::config) enabled: Option<bool>,
    pub(in crate::config) server_name: Option<String>,
    pub(in crate::config) insecure: Option<bool>,
    pub(in crate::config) disable_sni: Option<bool>,
    pub(in crate::config) alpn: Option<OneOrMany<String>>,
    pub(in crate::config) min_version: Option<String>,
    pub(in crate::config) max_version: Option<String>,
    handshake_timeout: Option<String>,
    cipher_suites: Option<OneOrMany<CipherSuite>>,
    curve_preferences: Option<OneOrMany<KeyExchange>>,
    ech: Option<ClientEch>,
    utls: Option<ClientUtls>,
    certificate: Option<OneOrMany<String>>,
    certificate_path: Option<PathBuf>,
    certificate_sha256: Option<OneOrMany<String>>,
    certificate_public_key_sha256: Option<OneOrMany<String>>,
    client_certificate: Option<OneOrMany<String>>,
    client_certificate_path: Option<PathBuf>,
    client_key: Option<OneOrMany<String>>,
    client_key_path: Option<PathBuf>,
}

/// PEM identity offered when a TLS server requests client authentication.
#[derive(Clone, Debug)]
pub struct ClientIdentity {
    certificate: PemData,
    key: PemData,
}

impl ClientIdentity {
    pub(crate) fn apply(&self, config: &mut cheese_tls::ClientConfig) -> std::io::Result<()> {
        cheese_tls::set_client_identity(config, self.certificate.as_pem(), self.key.as_pem())
    }
}

impl ClientInput {
    pub(in crate::config) fn crypto(
        &mut self,
        path: &str,
    ) -> DecodeResult<cheese_tls::CryptoOptions> {
        let mut crypto = crypto(self.cipher_suites.take(), self.curve_preferences.take());
        crypto.utls = self
            .utls
            .take()
            .filter(|utls| utls.enabled.unwrap_or_default())
            .map(|utls| {
                let fingerprint = utls.fingerprint.as_deref().unwrap_or_default();
                cheese_tls::UtlsFingerprint::named(fingerprint).ok_or_else(|| {
                    invalid(format!(
                        "{path}.tls.utls.fingerprint: unsupported fingerprint {fingerprint:?}"
                    ))
                })
            })
            .transpose()?;
        if let Some(ech) = self
            .ech
            .take()
            .filter(|ech| ech.enabled.unwrap_or_default())
        {
            if ech.query_server_name.is_some() && ech.config.is_none() && ech.config_path.is_none()
            {
                return Err(invalid(format!(
                    "{path}.tls.ech.query_server_name: ECH discovery through DNS is unavailable"
                )));
            }
            crypto.ech = Some(
                match pem(ech.config, ech.config_path, path, "ech.config")? {
                    Some(PemData::File(path)) => cheese_tls::EchConfig::File(path),
                    Some(PemData::Inline(pem)) => cheese_tls::EchConfig::Inline(pem),
                    None => {
                        return Err(invalid(format!(
                            "{path}.tls.ech: supply config or config_path for ECH"
                        )));
                    }
                },
            );
        }
        Ok(crypto)
    }

    pub(in crate::config) fn quic_crypto(
        &mut self,
        path: &str,
    ) -> DecodeResult<cheese_tls::CryptoOptions> {
        let crypto = self.crypto(path)?;
        if crypto.utls.is_some() {
            return Err(invalid(format!(
                "{path}.tls.utls: browser presets require stream TLS"
            )));
        }
        Ok(crypto)
    }

    pub(in crate::config) fn handshake_timeout(
        &self,
        path: &str,
    ) -> DecodeResult<Option<Duration>> {
        handshake_timeout(self.handshake_timeout.as_deref(), path)
    }

    pub(in crate::config) fn client_identity(
        &mut self,
        path: &str,
    ) -> DecodeResult<Option<ClientIdentity>> {
        let cert = pem(
            self.client_certificate.take(),
            self.client_certificate_path.take(),
            path,
            "client_certificate",
        )?;
        let key = pem(
            self.client_key.take(),
            self.client_key_path.take(),
            path,
            "client_key",
        )?;
        match (cert, key) {
            (None, None) => Ok(None),
            (Some(certificate), Some(key)) => Ok(Some(ClientIdentity { certificate, key })),
            _ => Err(invalid(format!(
                "{path}.tls: client_certificate and client_key must be provided together"
            ))),
        }
    }

    pub(in crate::config) fn trust(
        &mut self,
        path: &str,
    ) -> DecodeResult<(Option<PemData>, cheese_tls::CertificatePins)> {
        let certificate = pem(
            self.certificate.take(),
            self.certificate_path.take(),
            path,
            "certificate",
        )?;
        let pins = cheese_tls::CertificatePins {
            certificate: pins(self.certificate_sha256.take(), path, "certificate_sha256")?,
            public_key: pins(
                self.certificate_public_key_sha256.take(),
                path,
                "certificate_public_key_sha256",
            )?,
        };
        if certificate.is_some() && !pins.is_empty() {
            return Err(invalid(format!(
                "{path}.tls: certificate pins conflict with custom roots"
            )));
        }
        Ok((certificate, pins))
    }
}

pub(super) fn handshake_timeout(value: Option<&str>, path: &str) -> DecodeResult<Option<Duration>> {
    super::socket::duration(value, &format!("{path}.tls"), "handshake_timeout")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientEch {
    enabled: Option<bool>,
    config: Option<OneOrMany<String>>,
    config_path: Option<PathBuf>,
    query_server_name: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientUtls {
    enabled: Option<bool>,
    fingerprint: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum CipherSuite {
    #[serde(rename = "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256")]
    Ecdsa128,
    #[serde(rename = "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384")]
    Ecdsa256,
    #[serde(rename = "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256")]
    EcdsaChacha,
    #[serde(rename = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")]
    Rsa128,
    #[serde(rename = "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384")]
    Rsa256,
    #[serde(rename = "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256")]
    RsaChacha,
    #[serde(
        rename = "TLS_AES_128_GCM_SHA256",
        alias = "TLS_AES_256_GCM_SHA384",
        alias = "TLS_CHACHA20_POLY1305_SHA256"
    )]
    Tls13,
}

#[derive(Deserialize)]
enum KeyExchange {
    P256,
    P384,
    P521,
    X25519,
    X25519MLKEM768,
}

fn crypto(
    ciphers: Option<OneOrMany<CipherSuite>>,
    groups: Option<OneOrMany<KeyExchange>>,
) -> cheese_tls::CryptoOptions {
    use cheese_tls::{CipherSuite as Suite, NamedGroup};
    let cipher_suites = OneOrMany::into_vec(ciphers)
        .into_iter()
        .filter_map(|suite| {
            Some(match suite {
                CipherSuite::Ecdsa128 => Suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                CipherSuite::Ecdsa256 => Suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                CipherSuite::EcdsaChacha => Suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                CipherSuite::Rsa128 => Suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                CipherSuite::Rsa256 => Suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                CipherSuite::RsaChacha => Suite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
                CipherSuite::Tls13 => return None,
            })
        })
        .collect();
    let key_exchange = OneOrMany::into_vec(groups)
        .into_iter()
        .map(|group| match group {
            KeyExchange::P256 => NamedGroup::secp256r1,
            KeyExchange::P384 => NamedGroup::secp384r1,
            KeyExchange::P521 => NamedGroup::secp521r1,
            KeyExchange::X25519 => NamedGroup::X25519,
            KeyExchange::X25519MLKEM768 => NamedGroup::X25519MLKEM768,
        })
        .collect();
    cheese_tls::CryptoOptions {
        cipher_suites,
        key_exchange,
        ..Default::default()
    }
}

fn pins(values: Option<OneOrMany<String>>, path: &str, key: &str) -> DecodeResult<Vec<[u8; 32]>> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    OneOrMany::into_vec(values)
        .into_iter()
        .map(|value| {
            STANDARD
                .decode(value)
                .ok()
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or_else(|| {
                    invalid(format!(
                        "{path}.tls.{key}: expected a base64 SHA-256 digest"
                    ))
                })
        })
        .collect()
}

pub(super) fn pem(
    inline: Option<OneOrMany<String>>,
    file: Option<PathBuf>,
    path: &str,
    key: &str,
) -> DecodeResult<Option<PemData>> {
    let file = file.filter(|file| !file.as_os_str().is_empty());
    match (inline, file) {
        (Some(_), Some(_)) => Err(invalid(format!(
            "{path}.tls.{key}: cannot combine inline PEM and a file"
        ))),
        (_, Some(file)) => Ok(Some(PemData::File(file))),
        (Some(inline), None) => {
            let mut text = String::new();
            for line in OneOrMany::into_vec(Some(inline)) {
                text.push_str(&line);
                text.push('\n');
            }
            Ok(Some(PemData::Inline(text)))
        }
        (None, None) => Ok(None),
    }
}

pub(in crate::config) fn versions(
    minimum: Option<&str>,
    maximum: Option<&str>,
    path: &str,
) -> DecodeResult<cheese_tls::Versions> {
    use cheese_tls::Versions;
    match (minimum.unwrap_or_default(), maximum.unwrap_or_default()) {
        ("" | "1.0" | "1.1" | "1.2", "" | "1.3") => Ok(Versions::Both),
        ("" | "1.0" | "1.1" | "1.2", "1.2") => Ok(Versions::Tls12),
        ("1.3", "" | "1.3") => Ok(Versions::Tls13),
        _ => Err(invalid(format!(
            "{path}.tls: expected a TLS version range including 1.2 or 1.3"
        ))),
    }
}

pub(super) fn alpn(input: Option<OneOrMany<String>>, path: &str) -> DecodeResult<Vec<Vec<u8>>> {
    OneOrMany::into_vec(input)
        .into_iter()
        .map(|name| {
            if !(1..=255).contains(&name.len()) {
                return Err(invalid(format!(
                    "{path}.tls.alpn: expected a protocol name"
                )));
            }
            Ok(name.into_bytes())
        })
        .collect()
}

impl std::fmt::Debug for PemData {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::File(path) => formatter.debug_tuple("File").field(path).finish(),
            Self::Inline(_) => formatter.write_str("Inline(<PEM>)"),
        }
    }
}
