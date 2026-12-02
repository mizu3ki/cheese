use std::path::PathBuf;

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
    pub fn as_pem(&self) -> cheeze_tls::Pem<'_> {
        match self {
            Self::File(path) => cheeze_tls::Pem::File(path),
            Self::Inline(pem) => cheeze_tls::Pem::Inline(pem.as_bytes()),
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
}

impl ServerTlsInput {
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
    certificate: Option<OneOrMany<String>>,
    certificate_path: Option<PathBuf>,
    certificate_sha256: Option<OneOrMany<String>>,
    certificate_public_key_sha256: Option<OneOrMany<String>>,
}

impl ClientInput {
    pub(in crate::config) fn trust(
        &mut self,
        path: &str,
    ) -> DecodeResult<(Option<PemData>, cheeze_tls::CertificatePins)> {
        let certificate = pem(
            self.certificate.take(),
            self.certificate_path.take(),
            path,
            "certificate",
        )?;
        let pins = cheeze_tls::CertificatePins {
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

fn pem(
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
) -> DecodeResult<cheeze_tls::Versions> {
    use cheeze_tls::Versions;
    match (minimum.unwrap_or_default(), maximum.unwrap_or_default()) {
        ("" | "1.0" | "1.1" | "1.2", "" | "1.3") => Ok(Versions::Both),
        ("" | "1.0" | "1.1" | "1.2", "1.2") => Ok(Versions::Tls12),
        ("1.3", "" | "1.3") => Ok(Versions::Tls13),
        _ => Err(invalid(format!(
            "{path}.tls: expected a TLS version range including 1.2 or 1.3"
        ))),
    }
}
