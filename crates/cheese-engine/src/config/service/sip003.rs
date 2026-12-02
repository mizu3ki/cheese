use std::collections::HashMap;

use cheese_transport::shadowsocks::plugin::ObfsMode;
use http::HeaderValue;

use super::{DecodeResult, invalid, proxy_tls::PemData};

/// Built-in Shadowsocks SIP003 transports supported by sing-box.
#[derive(Clone, Debug)]
pub enum ShadowsocksPlugin {
    /// Simple-obfs over a TCP connection.
    Obfs {
        /// HTTP or TLS-style framing.
        mode: ObfsMode,
        /// Host sent to the peer in the first request.
        host: String,
    },
    /// The WebSocket mode of `v2ray-plugin`.
    WebSocket {
        /// HTTP Host header.
        host: HeaderValue,
        /// WebSocket request path.
        path: String,
        /// Optional TLS settings for WebSocket.
        tls: Option<ShadowsocksPluginTls>,
        /// Enable legacy VMess mux framing.
        mux: bool,
    },
    /// The QUIC mode of `v2ray-plugin`.
    Quic(ShadowsocksPluginTls),
}

/// TLS credentials and server name used by the V2Ray plugin.
#[derive(Clone, Debug)]
pub struct ShadowsocksPluginTls {
    /// Optional name for certificate verification and SNI.
    pub server_name: Option<String>,
    /// Optional trust roots from the `cert` or `certRaw` plugin option.
    pub certificate: Option<PemData>,
}

impl ShadowsocksPlugin {
    /// Parses a built-in plugin name and its SIP003 options string.
    pub(crate) fn parse(name: &str, options: &str, path: &str) -> DecodeResult<Self> {
        let options = parse_options(options, path)?;
        let get = |key: &str| options.get(key).map(String::as_str);
        match name {
            "obfs-local" => {
                let mode = match get("obfs").unwrap_or("http") {
                    "http" => ObfsMode::Http,
                    "tls" => ObfsMode::Tls,
                    _ => {
                        return Err(invalid(format!(
                            "{path}.plugin_opts: expected obfs=http or obfs=tls"
                        )));
                    }
                };
                let host = get("obfs-host").unwrap_or_default();
                if host.len() > 1024 || host.chars().any(char::is_control) {
                    return Err(invalid(format!("{path}.plugin_opts: invalid obfs-host")));
                }
                Ok(Self::Obfs {
                    mode,
                    host: host.into(),
                })
            }
            "v2ray-plugin" => Self::v2ray(&options, path),
            _ => Err(invalid(format!(
                "{path}.plugin: expected obfs-local or v2ray-plugin"
            ))),
        }
    }

    fn v2ray(options: &HashMap<String, String>, path: &str) -> DecodeResult<Self> {
        let get = |key: &str| options.get(key).map(String::as_str);
        let tls = options.contains_key("tls").then(|| ShadowsocksPluginTls {
            server_name: get("host").map(str::to_owned),
            certificate: get("certRaw")
                .map(|raw| {
                    PemData::Inline(format!(
                        "-----BEGIN CERTIFICATE-----\n{raw}\n-----END CERTIFICATE-----\n"
                    ))
                })
                .or_else(|| get("cert").map(|file| PemData::File(file.into()))),
        });
        match get("mode").unwrap_or("websocket") {
            "websocket" => {
                let host = get("host")
                    .unwrap_or("cloudfront.com")
                    .parse()
                    .map_err(|_| invalid(format!("{path}.plugin_opts: invalid WebSocket host")))?;
                let request_path = get("path").unwrap_or("/").to_owned();
                let mux = get("mux")
                    .unwrap_or("1")
                    .parse::<i64>()
                    .map_err(|_| invalid(format!("{path}.plugin_opts: invalid mux value")))?
                    > 0;
                Ok(Self::WebSocket {
                    host,
                    path: request_path,
                    tls,
                    mux,
                })
            }
            "quic" => Ok(Self::Quic(tls.ok_or_else(|| {
                invalid(format!("{path}.plugin_opts: QUIC requires tls"))
            })?)),
            _ => Err(invalid(format!(
                "{path}.plugin_opts: expected mode=websocket or mode=quic"
            ))),
        }
    }
}

fn parse_options(mut text: &str, path: &str) -> DecodeResult<HashMap<String, String>> {
    fn field(
        text: &mut &str,
        terminators: &[char],
        path: &str,
    ) -> DecodeResult<(String, Option<char>)> {
        let mut result = String::new();
        let mut bytes = text.char_indices();
        while let Some((offset, next)) = bytes.next() {
            if terminators.contains(&next) {
                *text = &text[offset + next.len_utf8()..];
                return Ok((result, Some(next)));
            }
            let next = if next == '\\' {
                bytes
                    .next()
                    .map(|(_, escaped)| escaped)
                    .ok_or_else(|| invalid(format!("{path}.plugin_opts: incomplete escape")))?
            } else {
                next
            };
            result.push(next);
        }
        *text = "";
        Ok((result, None))
    }

    let mut options = HashMap::new();
    while !text.is_empty() {
        let (key, end) = field(&mut text, &['=', ';'], path)?;
        if key.is_empty() {
            return Err(invalid(format!("{path}.plugin_opts: empty key")));
        }
        let value = if end == Some('=') {
            field(&mut text, &[';'], path)?.0
        } else {
            "1".to_owned()
        };
        options.entry(key).or_insert(value);
    }
    Ok(options)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugin_options_preserve_escapes_and_the_first_value() {
        let options =
            parse_options(r"tls;path=/a\;b\=c;path=/ignored;host=é.example;", "out").unwrap();
        assert_eq!(options["tls"], "1");
        assert_eq!(options["path"], "/a;b=c");
        assert_eq!(options["host"], "é.example");
        assert!(parse_options(r"host=bad\", "out").is_err());
    }
}
