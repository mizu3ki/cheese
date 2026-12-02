use std::{io, path::Path};

use cheeze_dns::ResponseCache;

use crate::config::Config;

const DEFAULT_CACHE_FILE: &str = "cheeze-cache.db";

pub(super) fn open(config: &Config) -> io::Result<Option<ResponseCache>> {
    let dns = config.dns();
    if dns.disable_cache {
        tracing::debug!("DNS cache disabled");
        return Ok(None);
    }
    if let Some(file) = config.cache_file() {
        let path = file
            .path
            .as_deref()
            .unwrap_or_else(|| Path::new(DEFAULT_CACHE_FILE));
        let path = std::path::absolute(path)?;
        tracing::debug!(backend = "disk", path = %path.display(), "DNS cache configured");
        return Ok(Some(ResponseCache::persistent(path, &file.namespace)));
    }
    let capacity = dns.cache_capacity;
    tracing::debug!(backend = "memory", capacity, "DNS cache configured");
    Ok(Some(ResponseCache::memory(capacity)))
}
