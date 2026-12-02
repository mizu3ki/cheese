use std::{io, path::Path, sync::Arc};

use cheese_rules::sources::{self, Cache};
use tokio::sync::OnceCell;

use crate::config::Config;

use super::{fetch::download_rule_set, invalid, outbound::Outbounds};

pub(super) async fn prepare(config: &Config) -> io::Result<()> {
    config
        .rule_sources()
        .get_or_try_init(|| async {
            let bootstrap = OnceCell::<Arc<Outbounds>>::new();
            sources::load(
                config.rule_resources().map_err(invalid)?,
                &config.rule_definitions(),
                cache(config)?.as_ref(),
                async |detour, url| {
                    let outbounds = bootstrap
                        .get_or_try_init(|| async { Outbounds::bootstrap(config).map(Arc::new) })
                        .await?;
                    download_rule_set(outbounds.clone(), detour, url).await
                },
            )
            .await
        })
        .await?;
    Ok(())
}

pub(super) fn refresh(config: &Config) -> io::Result<Option<sources::Refresh>> {
    sources::Refresh::new(
        config.rule_resources().map_err(invalid)?,
        config.rule_sources().get().cloned().unwrap_or_default(),
        config.rule_definitions(),
        cache(config)?,
    )
}

fn cache(config: &Config) -> io::Result<Option<Cache>> {
    config
        .cache_file()
        .map(|cache| {
            let base = cache
                .path
                .as_deref()
                .unwrap_or_else(|| Path::new("cheese-cache.db"));
            Cache::new(base, cache.id.clone())
        })
        .transpose()
}
