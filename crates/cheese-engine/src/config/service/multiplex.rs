use serde::Deserialize;

use super::{DecodeResult, invalid};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MultiplexInput {
    enabled: Option<bool>,
    protocol: Option<String>,
    max_connections: Option<usize>,
    min_streams: Option<usize>,
    max_streams: Option<usize>,
    padding: Option<bool>,
    brutal: Option<Brutal>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Brutal {
    enabled: Option<bool>,
    up_mbps: Option<u64>,
    down_mbps: Option<u64>,
}

impl Brutal {
    fn build(self, path: &str) -> DecodeResult<cheese_multiplex::brutal::Bandwidth> {
        let speed = |mbps: Option<u64>, field| {
            mbps.filter(|mbps| *mbps > 0)
                .and_then(|mbps| mbps.checked_mul(125_000))
                .ok_or_else(|| invalid(format!("{path}.multiplex.brutal.{field}: invalid speed")))
        };
        Ok(cheese_multiplex::brutal::Bandwidth {
            send: speed(self.up_mbps, "up_mbps")?,
            receive: speed(self.down_mbps, "down_mbps")?,
        })
    }
}

impl MultiplexInput {
    pub(super) fn build(self, path: &str) -> DecodeResult<Option<cheese_multiplex::Options>> {
        if self.enabled != Some(true) {
            return Ok(None);
        }
        use cheese_multiplex::Protocol;
        let protocol = match self.protocol.as_deref() {
            None | Some("" | "h2mux") => Protocol::H2mux,
            Some("smux") => Protocol::Smux,
            Some("yamux") => Protocol::Yamux,
            _ => {
                return Err(invalid(format!(
                    "{path}.multiplex.protocol: expected h2mux, smux, or yamux"
                )));
            }
        };
        Ok(Some(cheese_multiplex::Options {
            protocol,
            min_streams: self.min_streams.filter(|value| *value > 0),
            max_streams: self.max_streams.filter(|value| *value > 0),
            max_connections: self.max_connections.filter(|value| *value > 0),
            padding: self.padding.unwrap_or(false),
            brutal: self
                .brutal
                .filter(|brutal| brutal.enabled == Some(true))
                .map(|brutal| brutal.build(path))
                .transpose()?,
        }))
    }
}
