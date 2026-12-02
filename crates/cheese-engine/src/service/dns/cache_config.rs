use std::{io, path::Path};

use cheese_dns::ResponseCache;

use crate::config::Config;

pub(super) const DEFAULT_CACHE_FILE: &str = "cheese-cache.db";

pub(super) fn open(config: &Config) -> io::Result<Option<ResponseCache>> {
    let dns = config.dns();
    if dns.disable_cache {
        tracing::debug!("DNS cache disabled");
        return Ok(None);
    }
    if let Some(file) = config.cache_file().filter(|file| file.store_dns) {
        let path = file
            .path
            .as_deref()
            .unwrap_or_else(|| Path::new(DEFAULT_CACHE_FILE));
        let path = std::path::absolute(path)?;
        tracing::debug!(backend = "disk", path = %path.display(), "DNS cache configured");
        return Ok(Some(ResponseCache::persistent_with_policy(
            path,
            &file.namespace,
            dns.cache_policy,
        )));
    }
    let capacity = dns.cache_capacity;
    tracing::debug!(backend = "memory", capacity, "DNS cache configured");
    Ok(Some(ResponseCache::memory_with_policy(
        capacity,
        dns.cache_policy,
    )))
}

pub(super) fn open_rejected(config: &Config) -> io::Result<Option<cheese_dns::RejectedCache>> {
    let Some(file) = config.cache_file() else {
        return Ok(None);
    };
    let Some(duration) = file.rdrc_timeout.filter(|_| !config.dns().disable_cache) else {
        return Ok(None);
    };
    let base = file
        .path
        .as_deref()
        .unwrap_or_else(|| Path::new(DEFAULT_CACHE_FILE));
    let mut path = std::path::absolute(base)?.into_os_string();
    path.push(".rdrc");
    Ok(Some(cheese_dns::RejectedCache::persistent(
        path.into(),
        &file.namespace,
        duration,
    )))
}
