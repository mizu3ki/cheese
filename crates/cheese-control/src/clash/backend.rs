use std::{collections::BTreeMap, future::Future, io, path::Path, time::Duration};

use hyper::StatusCode;
use serde::Serialize;
use serde_json::Value;
use tokio::sync::broadcast;

/// Failure returned by a runtime operation.
pub struct Error {
    pub(super) status: StatusCode,
    pub(super) message: String,
}

impl Error {
    /// Reports a malformed request or a value rejected by the runtime.
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    /// Reports that the named resource is absent.
    pub fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "Resource not found")
    }

    /// Reports a failed probe or temporarily unavailable operation.
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, message)
    }

    /// Reports an expired request deadline.
    pub fn timeout() -> Self {
        Self::new(StatusCode::GATEWAY_TIMEOUT, "Timeout")
    }

    pub(super) fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, error.to_string())
    }
}

/// Management operations supplied by the application that owns proxy state.
pub trait Backend: Send + Sync + 'static {
    /// Returns the application version string.
    fn version(&self) -> &str;
    /// Lists protocol-compatible configuration and mode fields.
    fn configs(&self) -> Value;
    /// Changes the active routing and DNS mode.
    fn set_mode(&self, mode: &str) -> impl Future<Output = Result<(), Error>> + Send;
    /// Lists the configured proxies and the compatibility view of the default outbound.
    fn proxies(&self) -> serde_json::Map<String, Value>;
    /// Describes a single proxy by tag.
    fn proxy(&self, tag: &str) -> Option<Value>;
    /// Lists outbound groups.
    fn groups(&self) -> Vec<Value>;
    /// Selects an outbound member of a manual group.
    fn select(&self, group: &str, member: &str) -> impl Future<Output = Result<(), Error>> + Send;
    /// Tests one proxy or all members of an outbound group through their configured paths.
    fn delay(
        &self,
        tag: &str,
        group: bool,
        url: Option<&str>,
        timeout: Duration,
    ) -> impl Future<Output = Result<BTreeMap<String, u16>, Error>> + Send;
    /// Lists the active route rules.
    fn rules(&self) -> Value;
    /// Returns a current snapshot of connection metadata and counters.
    fn connections(&self) -> Value;
    /// Returns cumulative payload bytes sent and received by clients.
    fn totals(&self) -> (u64, u64);
    /// Closes one connection, or all connections when no ID is provided.
    fn close(&self, id: Option<&str>);
    /// Subscribes to log events, when the application exposes logging.
    fn logs(&self) -> Option<broadcast::Receiver<Log>>;
    /// Resolves a diagnostic DNS request through the application.
    fn dns_query(
        &self,
        name: &str,
        kind: &str,
    ) -> impl Future<Output = Result<Value, Error>> + Send;
    /// Clears the FakeIP mappings or the DNS response cache.
    fn flush(&self, fake_ip: bool) -> impl Future<Output = Result<(), Error>> + Send;
    /// Downloads a Dashboard archive into the specified temporary file.
    fn download(
        &self,
        url: &str,
        detour: Option<&str>,
        file: &Path,
    ) -> impl Future<Output = io::Result<()>> + Send;
}

/// Diagnostic log event exposed through the Clash API.
#[derive(Clone, Serialize)]
pub struct Log {
    /// Clash log level name.
    #[serde(rename = "type")]
    pub level: &'static str,
    /// Log line formatted for the remote reader.
    pub payload: String,
}
