use std::time::Duration;

use http_body_util::{BodyExt, Limited};
use hyper::{
    Method, Request, StatusCode,
    body::Incoming,
    header::{self, HeaderMap, HeaderValue},
};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::json;
use subtle::ConstantTimeEq;

use super::{
    Backend, Error, Runtime,
    response::{self, Reply},
    streaming::is_websocket,
};

const MAX_JSON: usize = 64 * 1024;

impl<B: Backend> Runtime<B> {
    pub(super) async fn handle(
        self: std::sync::Arc<Self>,
        mut request: Request<Incoming>,
    ) -> Result<Reply, std::convert::Infallible> {
        let origin = request.headers().get(header::ORIGIN).cloned();
        let allowed = origin.as_ref().and_then(|origin| self.allow_origin(origin));
        let preflight = request.method() == Method::OPTIONS
            && request
                .headers()
                .contains_key(header::ACCESS_CONTROL_REQUEST_METHOD);
        let private = request
            .headers()
            .get("access-control-request-private-network")
            .is_some_and(|header| header == "true");
        let mut reply = if preflight {
            response::empty(StatusCode::NO_CONTENT)
        } else {
            self.dispatch(&mut request)
                .await
                .unwrap_or_else(response::error)
        };
        if let Some(allowed) = allowed {
            cors_headers(
                reply.headers_mut(),
                allowed,
                preflight,
                private && self.options.access_control_allow_private_network,
            );
        }
        Ok(reply)
    }

    async fn dispatch(&self, request: &mut Request<Incoming>) -> Result<Reply, Error> {
        let path = request.uri().path().trim_end_matches('/').to_owned();
        let parts = path
            .strip_prefix('/')
            .unwrap_or(&path)
            .split('/')
            .collect::<Vec<_>>();
        if request.method() == Method::GET || request.method() == Method::HEAD {
            if request.uri().path() == "/ui" && self.dashboard.is_some() {
                return Ok(response::redirect(StatusCode::MOVED_PERMANENTLY, "/ui/"));
            }
            if let (Some(path), Some(ui)) =
                (request.uri().path().strip_prefix("/ui/"), &self.dashboard)
            {
                return ui.asset(path, request.method() == Method::HEAD).await;
            }
        }
        if !self.authorized(request) {
            return Err(Error::new(StatusCode::UNAUTHORIZED, "Unauthorized"));
        }

        let args =
            url::form_urlencoded::parse(request.uri().query().unwrap_or_default().as_bytes())
                .map(|(name, value)| (name.into_owned(), value.into_owned()))
                .collect::<Vec<_>>();
        let arg = |key: &str| {
            args.iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value.as_str())
        };
        match (request.method().clone(), parts.as_slice()) {
            (Method::GET, [""])
                if self.dashboard.is_some()
                    && request
                        .headers()
                        .get(header::CONTENT_TYPE)
                        .is_none_or(|header| header != "application/json") =>
            {
                Ok(response::redirect(StatusCode::TEMPORARY_REDIRECT, "/ui/"))
            }
            (Method::GET, [""]) => Ok(response::json(StatusCode::OK, json!({"hello":"clash"}))),
            (Method::GET, ["version"]) => Ok(response::json(
                StatusCode::OK,
                json!({"version":self.backend.version(),"premium":true,"meta":true}),
            )),
            (method, ["configs"]) => self.configs(method, request).await,
            (Method::GET, ["logs"]) => self.logs(request, arg("level").unwrap_or("info")),
            (Method::GET, ["memory"]) => self.memory(request),
            (Method::GET, ["traffic"]) => self.traffic(request),
            (method, ["connections", rest @ ..]) => {
                self.connections(method, rest, request, arg("interval"))
            }
            (method, [kind @ ("proxies" | "group"), rest @ ..]) => {
                self.proxies(
                    method,
                    kind == &"group",
                    rest,
                    request,
                    arg("url"),
                    arg("timeout"),
                )
                .await
            }
            (Method::GET, ["rules"]) => Ok(response::json(StatusCode::OK, self.backend.rules())),
            (Method::GET, ["dns", "query"]) => Ok(response::json(
                StatusCode::OK,
                self.backend
                    .dns_query(arg("name").unwrap_or(""), arg("type").unwrap_or("A"))
                    .await?,
            )),
            (Method::POST, ["cache", kind @ ("fakeip" | "dns"), "flush"]) => {
                let backend = self.backend.clone();
                let fake_ip = *kind == "fakeip";
                self.complete(async move { backend.flush(fake_ip).await })
                    .await?;
                Ok(response::empty(StatusCode::NO_CONTENT))
            }
            (Method::POST, ["upgrade", "ui"]) => self.upgrade_dashboard().await,
            (method, path) => remaining(method, path),
        }
    }

    async fn configs(
        &self,
        method: Method,
        request: &mut Request<Incoming>,
    ) -> Result<Reply, Error> {
        #[derive(Deserialize)]
        struct Change {
            #[serde(default)]
            mode: String,
        }
        match method {
            Method::GET => Ok(response::json(StatusCode::OK, self.backend.configs())),
            Method::PUT => Ok(response::empty(StatusCode::NO_CONTENT)),
            Method::PATCH => {
                let change: Change = read_json(request).await?;
                if !change.mode.is_empty() {
                    let backend = self.backend.clone();
                    self.complete(async move { backend.set_mode(&change.mode).await })
                        .await?;
                }
                Ok(response::empty(StatusCode::NO_CONTENT))
            }
            _ => Ok(method_not_allowed()),
        }
    }

    fn connections(
        &self,
        method: Method,
        parts: &[&str],
        request: &mut Request<Incoming>,
        interval: Option<&str>,
    ) -> Result<Reply, Error> {
        match (method, parts) {
            (Method::GET, []) if is_websocket(request) => {
                let interval = interval
                    .map(str::parse::<u64>)
                    .transpose()
                    .map_err(|_| bad_request())?
                    .unwrap_or(1000);
                if interval == 0 {
                    return Err(bad_request());
                }
                self.connection_stream(request, Duration::from_millis(interval))
            }
            (Method::GET, []) => Ok(response::json(StatusCode::OK, self.snapshot())),
            (Method::DELETE, []) => {
                self.backend.close(None);
                Ok(response::empty(StatusCode::NO_CONTENT))
            }
            (Method::DELETE, [id]) => {
                self.backend.close(Some(&decode(id)?));
                Ok(response::empty(StatusCode::NO_CONTENT))
            }
            (_, [] | [_]) => Ok(method_not_allowed()),
            _ => Err(Error::not_found()),
        }
    }

    async fn proxies(
        &self,
        method: Method,
        group: bool,
        parts: &[&str],
        request: &mut Request<Incoming>,
        url: Option<&str>,
        timeout: Option<&str>,
    ) -> Result<Reply, Error> {
        let Some((name, rest)) = parts.split_first() else {
            return Ok(match method {
                Method::GET if group => {
                    response::json(StatusCode::OK, json!({"proxies":self.backend.groups()}))
                }
                Method::GET => {
                    response::json(StatusCode::OK, json!({"proxies":self.backend.proxies()}))
                }
                _ => method_not_allowed(),
            });
        };
        let name = decode(name)?;
        let proxy = self.backend.proxy(&name).ok_or_else(Error::not_found)?;
        if group && proxy.get("all").is_none() {
            return Err(Error::not_found());
        }
        match (method, rest) {
            (Method::GET, []) => Ok(response::json(StatusCode::OK, proxy)),
            (Method::PUT, []) if !group => {
                #[derive(Deserialize)]
                struct Selection {
                    #[serde(default)]
                    name: String,
                }
                let selected: Selection = read_json(request).await?;
                let backend = self.backend.clone();
                self.complete(async move { backend.select(&name, &selected.name).await })
                    .await?;
                Ok(response::empty(StatusCode::NO_CONTENT))
            }
            (Method::GET, ["delay"]) => {
                let millis = parse_delay(timeout, group)?;
                let url = url.filter(|url| !url.starts_with("http://") && !url.is_empty());
                let delays = self.backend.delay(&name, group, url, millis).await?;
                let result = if group {
                    json!(delays)
                } else {
                    json!({"delay":delays.values().next()})
                };
                Ok(response::json(StatusCode::OK, result))
            }
            (_, [] | ["delay"]) => Ok(method_not_allowed()),
            _ => Err(Error::not_found()),
        }
    }

    async fn complete(
        &self,
        update: impl Future<Output = Result<(), Error>> + Send + 'static,
    ) -> Result<(), Error> {
        self.tasks
            .spawn(update)
            .await
            .map_err(std::io::Error::other)?
    }

    fn authorized(&self, request: &Request<Incoming>) -> bool {
        let secret = self.options.secret.as_bytes();
        if secret.is_empty() {
            return true;
        }
        if is_websocket(request)
            && let Some((_, token)) =
                url::form_urlencoded::parse(request.uri().query().unwrap_or_default().as_bytes())
                    .find(|(key, value)| key == "token" && !value.is_empty())
        {
            return bool::from(secret.ct_eq(token.as_bytes()));
        }
        request
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|value| value.as_bytes().strip_prefix(b"Bearer "))
            .is_some_and(|token| bool::from(secret.ct_eq(token)))
    }

    fn allow_origin(&self, origin: &HeaderValue) -> Option<HeaderValue> {
        let allowed = &self.options.access_control_allow_origin;
        if allowed.is_empty() || allowed.iter().any(|candidate| candidate == "*") {
            return Some(HeaderValue::from_static("*"));
        }
        let text = origin.to_str().ok()?;
        allowed
            .iter()
            .any(|candidate| {
                candidate.split_once('*').map_or_else(
                    || candidate.eq_ignore_ascii_case(text),
                    |(prefix, tail)| {
                        let origin = text.to_ascii_lowercase();
                        origin.starts_with(&prefix.to_ascii_lowercase())
                            && origin.ends_with(&tail.to_ascii_lowercase())
                    },
                )
            })
            .then(|| origin.clone())
    }
}

fn parse_delay(timeout: Option<&str>, group: bool) -> Result<Duration, Error> {
    let value = timeout.ok_or_else(bad_request)?;
    let millis = if group {
        i64::from(value.parse::<i32>().map_err(|_| bad_request())?)
    } else {
        i64::from(value.parse::<i16>().map_err(|_| bad_request())?)
    };
    Ok(Duration::from_millis(u64::try_from(millis).unwrap_or(0)))
}

fn remaining(method: Method, path: &[&str]) -> Result<Reply, Error> {
    match (method, path) {
        (Method::GET, ["providers", "proxies"]) => {
            Ok(response::json(StatusCode::OK, json!({"providers":{}})))
        }
        (Method::GET, ["providers", "rules"]) => {
            Ok(response::json(StatusCode::OK, json!({"providers":[]})))
        }
        (Method::POST, ["script"]) => Err(Error::invalid("not implemented")),
        (Method::PATCH, ["script"]) => Ok(response::empty(StatusCode::NO_CONTENT)),
        (_, ["providers", "proxies" | "rules", _, ..] | ["profile", "tracing"]) => {
            Err(Error::not_found())
        }
        (
            _,
            ["logs" | "memory" | "traffic" | "version" | "rules" | "script"]
            | ["dns", "query"]
            | ["cache", "dns" | "fakeip", "flush"]
            | ["upgrade", "ui"]
            | ["providers", "proxies" | "rules"],
        ) => Ok(method_not_allowed()),
        _ => Err(Error::not_found()),
    }
}

fn cors_headers(headers: &mut HeaderMap, origin: HeaderValue, preflight: bool, private: bool) {
    headers.append(header::VARY, HeaderValue::from_static("Origin"));
    headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
    if preflight {
        headers.append(
            header::VARY,
            HeaderValue::from_static(
                "Access-Control-Request-Method, Access-Control-Request-Headers",
            ),
        );
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE"),
        );
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("Content-Type, Authorization"),
        );
        headers.insert(
            header::ACCESS_CONTROL_MAX_AGE,
            HeaderValue::from_static("300"),
        );
        if private {
            headers.insert(
                "access-control-allow-private-network",
                HeaderValue::from_static("true"),
            );
        }
    }
}

fn decode(value: &str) -> Result<String, Error> {
    percent_decode_str(value)
        .decode_utf8()
        .map(|value| value.into_owned())
        .map_err(|_| bad_request())
}

async fn read_json<D: DeserializeOwned>(request: &mut Request<Incoming>) -> Result<D, Error> {
    let bytes = Limited::new(request.body_mut(), MAX_JSON)
        .collect()
        .await
        .map_err(|_| bad_request())?
        .to_bytes();
    serde_json::from_slice(&bytes).map_err(|_| bad_request())
}

fn bad_request() -> Error {
    Error::invalid("Body invalid")
}

fn method_not_allowed() -> Reply {
    response::empty(StatusCode::METHOD_NOT_ALLOWED)
}
