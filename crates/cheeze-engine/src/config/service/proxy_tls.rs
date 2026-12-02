use std::path::PathBuf;

use serde_json::{Map, Value};

use super::{DecodeResult, invalid, section_field, string};

/// Owned PEM data decoded from proxy TLS settings.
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

pub(super) fn pins(
    fields: &Map<String, Value>,
    path: &str,
    key: &str,
) -> DecodeResult<Vec<[u8; 32]>> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let Some(value) = section_field(fields, key).filter(|value| !value.is_null()) else {
        return Ok(Vec::new());
    };
    value
        .as_array()
        .map_or(std::slice::from_ref(value), Vec::as_slice)
        .iter()
        .map(|value| {
            value
                .as_str()
                .and_then(|value| STANDARD.decode(value).ok())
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
    fields: &Map<String, Value>,
    path: &str,
    key: &str,
) -> DecodeResult<Option<PemData>> {
    let key_path = format!("{key}_path");
    let filename = string(fields, &key_path)?.filter(|value| !value.is_empty());
    let inline = section_field(fields, key).filter(|value| !value.is_null());
    if filename.is_some() && inline.is_some() {
        return Err(invalid(format!(
            "{path}.tls.{key}: cannot combine inline PEM and a file"
        )));
    }
    if let Some(filename) = filename {
        return Ok(Some(PemData::File(filename.into())));
    }
    let Some(inline) = inline else {
        return Ok(None);
    };
    let lines = inline
        .as_array()
        .map_or(std::slice::from_ref(inline), Vec::as_slice);
    let mut pem = String::new();
    for value in lines {
        pem.push_str(
            value
                .as_str()
                .ok_or_else(|| invalid(format!("{path}.tls.{key}: expected a PEM string")))?,
        );
        pem.push('\n');
    }
    Ok(Some(PemData::Inline(pem)))
}
