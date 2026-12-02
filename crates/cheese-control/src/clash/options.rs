use std::path::PathBuf;

use serde::{Deserialize, Deserializer};

/// Listening, authentication and dashboard settings for the Clash API.
#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Options {
    /// TCP address and port. An empty value leaves the HTTP service disabled.
    pub external_controller: String,
    /// Directory containing dashboard assets, when enabled.
    pub external_ui: Option<PathBuf>,
    /// Source of the dashboard ZIP archive.
    pub external_ui_download_url: Option<String>,
    /// Outbound tag used to fetch dashboard updates.
    pub external_ui_download_detour: Option<String>,
    /// Bearer secret shared with authorized API clients.
    pub secret: String,
    /// Initial routing and DNS mode.
    pub default_mode: String,
    /// Browser origins permitted by CORS. An empty list allows any origin.
    #[serde(deserialize_with = "origins")]
    pub access_control_allow_origin: Vec<String>,
    /// Allows browser preflight requests for the private network.
    pub access_control_allow_private_network: bool,
}

fn origins<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Origins {
        One(String),
        Many(Vec<String>),
    }
    Ok(match Origins::deserialize(deserializer)? {
        Origins::One(origin) => vec![origin],
        Origins::Many(origins) => origins,
    })
}
