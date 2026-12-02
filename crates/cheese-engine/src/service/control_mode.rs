use std::sync::{Arc, RwLock};

use tokio::sync::Mutex;

use super::{control_store::Store, outbound::Outbounds};
use crate::config::Config;

pub(super) struct Mode {
    current: RwLock<Arc<str>>,
    modes: Vec<String>,
    update: Mutex<()>,
}

impl Mode {
    pub(super) fn new(config: &Config, store: Option<&Store>) -> Option<Self> {
        let options = config.clash()?;
        let default = if options.default_mode.is_empty() {
            "Rule"
        } else {
            &options.default_mode
        };
        let mut modes = config.clash_modes();
        modes.retain(|mode| !mode.is_empty());
        let preferred = ["Rule", "Global", "Direct"];
        modes.sort_by(|left, right| {
            let rank = |value: &str| preferred.iter().position(|candidate| *candidate == value);
            match (rank(left), rank(right)) {
                (None, None) => left.cmp(right),
                (None, Some(_)) => std::cmp::Ordering::Less,
                (Some(_), None) => std::cmp::Ordering::Greater,
                (Some(left), Some(right)) => left.cmp(&right),
            }
        });
        modes.dedup();
        if !modes.iter().any(|mode| mode == default) {
            modes.insert(0, default.to_owned());
        }
        let saved = store.and_then(|store| match store.load("mode", "") {
            Ok(mode) => mode,
            Err(error) => {
                tracing::warn!(%error, "could not load Clash mode");
                None
            }
        });
        let mode = saved
            .as_deref()
            .and_then(|saved| modes.iter().find(|mode| mode.eq_ignore_ascii_case(saved)))
            .map_or(default, String::as_str);
        Some(Self {
            current: RwLock::new(Arc::from(mode)),
            modes,
            update: Mutex::new(()),
        })
    }

    pub(super) fn current(&self) -> Arc<str> {
        self.current.read().unwrap().clone()
    }

    pub(super) fn modes(&self) -> &[String] {
        &self.modes
    }

    pub(super) async fn set(&self, requested: &str, outbounds: &Outbounds) {
        let Some(mode) = self
            .modes
            .iter()
            .find(|mode| mode.eq_ignore_ascii_case(requested))
        else {
            return;
        };
        let _update = self.update.lock().await;
        if self.current().as_ref() == mode {
            return;
        }
        *self.current.write().unwrap() = Arc::from(mode.as_str());
        outbounds.clear_dns_cache().await;
        outbounds.save_control("mode", "", mode).await;
        tracing::info!(%mode, "Clash mode changed");
    }
}
