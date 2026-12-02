use serde::Deserialize;

use super::{DecodeResult, invalid};

#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum Window {
    Bytes(u64),
    Unit(String),
}

pub(super) fn window(
    input: Option<&Window>,
    default: u64,
    path: &str,
    key: &str,
) -> DecodeResult<u64> {
    let Some(input) = input else {
        return Ok(default);
    };
    let bytes = match input {
        Window::Bytes(bytes) => *bytes,
        Window::Unit(value) => {
            let value = value.trim();
            let split = value
                .find(|c: char| !c.is_ascii_digit() && c != '.')
                .unwrap_or(value.len());
            let (amount, unit) = value.split_at(split);
            let scale = match unit.trim().to_ascii_lowercase().as_str() {
                "" | "b" => 1,
                "kb" => 1000,
                "kib" => 1 << 10,
                "mb" => 1_000_000,
                "mib" => 1 << 20,
                "gb" => 1_000_000_000,
                "gib" => 1 << 30,
                _ => return Err(invalid(format!("{path}.{key}: invalid byte unit"))),
            };
            amount
                .parse::<f64>()
                .ok()
                .map(|amount| amount * f64::from(scale))
                .filter(|bytes| (0.0..(1u64 << 62) as f64).contains(bytes))
                .ok_or_else(|| invalid(format!("{path}.{key}: invalid receive window")))?
                as u64
        }
    };
    Ok(if bytes == 0 { default } else { bytes })
}
