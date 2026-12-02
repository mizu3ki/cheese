use std::{io, path::Path};

use crate::ResponseCache;

use super::Settings;

pub(super) const DEFAULT_CACHE_FILE: &str = "cheese-cache.db";

pub(super) fn open(config: &Settings<'_>) -> io::Result<Option<ResponseCache>> {
    if config.disable_cache {
        tracing::debug!("DNS cache disabled");
        return Ok(None);
    }
    if let Some(file) = config.cache_file.filter(|file| file.store_dns) {
        let path = file
            .path
            .as_deref()
            .unwrap_or_else(|| Path::new(DEFAULT_CACHE_FILE));
        let path = std::path::absolute(path)?;
        tracing::debug!(backend = "disk", path = %path.display(), "DNS cache configured");
        return Ok(Some(ResponseCache::persistent_with_policy(
            path,
            &file.namespace,
            config.cache_policy,
        )));
    }
    let capacity = config.cache_capacity;
    tracing::debug!(backend = "memory", capacity, "DNS cache configured");
    Ok(Some(ResponseCache::memory_with_policy(
        capacity,
        config.cache_policy,
    )))
}

pub(super) fn open_rejected(config: &Settings<'_>) -> io::Result<Option<crate::RejectedCache>> {
    let Some(file) = config.cache_file else {
        return Ok(None);
    };
    let Some(duration) = file.rdrc_timeout.filter(|_| !config.disable_cache) else {
        return Ok(None);
    };
    let base = file
        .path
        .as_deref()
        .unwrap_or_else(|| Path::new(DEFAULT_CACHE_FILE));
    let mut path = std::path::absolute(base)?.into_os_string();
    path.push(".rdrc");
    Ok(Some(crate::RejectedCache::persistent(
        path.into(),
        &file.namespace,
        duration,
    )))
}
