use std::{io, path::Path};

use cheeze_dns::ResponseCache;
use serde_json::{Map, Value};

use super::invalid;
use crate::config::{Config, section_field};

const DEFAULT_CACHE_CAPACITY: u64 = 1024;
const DEFAULT_CACHE_FILE: &str = "cheeze-cache.db";

pub(super) fn decode(
    config: &Config,
    dns: &Map<String, Value>,
) -> io::Result<Option<ResponseCache>> {
    if flag(dns, "disable_cache", "dns")? {
        tracing::debug!("DNS cache disabled");
        return Ok(None);
    }
    let capacity = match section_field(dns, "cache_capacity") {
        None | Some(Value::Null) => DEFAULT_CACHE_CAPACITY,
        Some(value) => value
            .as_u64()
            .filter(|&n| u32::try_from(n).is_ok())
            .ok_or_else(|| invalid("dns.cache_capacity: expected a nonnegative integer"))?
            .max(DEFAULT_CACHE_CAPACITY),
    };
    let document = config.document();
    let cache_file = section_field(document, "experimental")
        .and_then(Value::as_object)
        .and_then(|experimental| section_field(experimental, "cache_file"))
        .and_then(Value::as_object);
    if let Some(file) = cache_file
        && flag(file, "enabled", "experimental.cache_file")?
        && flag(file, "store_dns", "experimental.cache_file")?
    {
        let path = text(file, "path")?.unwrap_or(DEFAULT_CACHE_FILE);
        let cache_id = text(file, "cache_id")?.unwrap_or_default();
        // Include the outbound graph so changing an upstream or its detour cannot
        // recover answers from the old network path under the same tag.
        let namespace = serde_json::to_vec(&(
            cache_id,
            dns,
            section_field(document, "outbounds"),
            section_field(document, "route")
                .and_then(Value::as_object)
                .and_then(|route| section_field(route, "default_domain_resolver")),
        ))
        .map_err(invalid)?;
        let path = std::path::absolute(Path::new(path))?;
        tracing::debug!(backend = "disk", path = %path.display(), "DNS cache configured");
        return Ok(Some(ResponseCache::persistent(path, &namespace)));
    }
    tracing::debug!(backend = "memory", capacity, "DNS cache configured");
    Ok(Some(ResponseCache::memory(capacity)))
}

fn flag(fields: &Map<String, Value>, key: &str, path: &str) -> io::Result<bool> {
    match section_field(fields, key) {
        None | Some(Value::Null) => Ok(false),
        Some(value) => value
            .as_bool()
            .ok_or_else(|| invalid(format!("{path}.{key}: expected a boolean"))),
    }
}

fn text<'a>(fields: &'a Map<String, Value>, key: &str) -> io::Result<Option<&'a str>> {
    match section_field(fields, key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_str()
            .map(|text| Some(text).filter(|text| !text.is_empty()))
            .ok_or_else(|| invalid(format!("experimental.cache_file.{key}: expected a string"))),
    }
}
