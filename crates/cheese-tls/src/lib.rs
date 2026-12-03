//! Certificate configuration and TLS handshakes over existing byte streams.

mod key_exchange;
mod utls;
pub use utls::Fingerprint as UtlsFingerprint;
pub use utls::quic::configure_chrome_quic;
mod verify;

use std::{
    future::Future,
    io,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

pub use rustls::{CipherSuite, ClientConfig, NamedGroup, ServerConfig};
use rustls::{CommonState, RootCertStore, crypto::aws_lc_rs};
pub use rustls::{pki_types::UnixTime, time_provider::TimeProvider};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{TlsAcceptor, TlsConnector, client, server};

/// Uses system roots by default. A supplied PEM bundle defines the trust roots
/// for this client configuration.
pub fn client_config(certificate_path: Option<&Path>) -> io::Result<ClientConfig> {
    client_config_with_time(certificate_path, None)
}

/// Builds a verifying TLS client configuration, optionally using a supplied
/// certificate file and clock. See [`client_config`] for trust-root selection.
pub fn client_config_with_time(
    certificate_path: Option<&Path>,
    clock: Option<Arc<dyn TimeProvider>>,
) -> io::Result<ClientConfig> {
    client_config_with_pem(certificate_path.map(Pem::File), clock, false)
}

/// A source of PEM-encoded certificate or private-key material.
#[derive(Clone, Copy)]
pub enum Pem<'a> {
    /// Read PEM data from the given file.
    File(&'a Path),
    /// Parse PEM data from the given bytes.
    Inline(&'a [u8]),
}

/// Builds a TLS client configuration with optional PEM roots and clock.
/// Setting `insecure` skips certificate chain and hostname validation.
pub fn client_config_with_pem(
    certificate: Option<Pem<'_>>,
    clock: Option<Arc<dyn TimeProvider>>,
    insecure: bool,
) -> io::Result<ClientConfig> {
    client_config_with_verification(certificate, clock, insecure, CertificatePins::default())
}

/// Alternative SHA-256 pins for the server's leaf certificate or public key.
/// When pins are configured, any matching pin authenticates the server.
#[derive(Clone, Debug, Default)]
pub struct CertificatePins {
    /// Hashes of the leaf certificate's DER bytes.
    pub certificate: Vec<[u8; 32]>,
    /// Hashes of the leaf certificate's DER-encoded SubjectPublicKeyInfo.
    pub public_key: Vec<[u8; 32]>,
}

impl CertificatePins {
    /// Returns whether both pin lists are empty.
    pub fn is_empty(&self) -> bool {
        self.certificate.is_empty() && self.public_key.is_empty()
    }
}

/// Builds a TLS client configuration with explicit trust and pinning settings
/// and the default protocol versions. See [`client_config_with_versions`]
/// for how the verification modes are selected.
pub fn client_config_with_verification(
    certificate: Option<Pem<'_>>,
    clock: Option<Arc<dyn TimeProvider>>,
    insecure: bool,
    pins: CertificatePins,
) -> io::Result<ClientConfig> {
    client_config_with_versions(certificate, clock, insecure, pins, Versions::default())
}

/// TLS protocol versions accepted by a client or server configuration.
#[derive(Clone, Copy, Debug, Default)]
pub enum Versions {
    /// Allow only TLS 1.2.
    Tls12,
    /// Allow only TLS 1.3.
    Tls13,
    /// Allow TLS 1.2 and TLS 1.3.
    #[default]
    Both,
}

impl Versions {
    fn protocols(self) -> &'static [&'static rustls::SupportedProtocolVersion] {
        const TLS12: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];
        const TLS13: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
        const BOTH: &[&rustls::SupportedProtocolVersion] =
            &[&rustls::version::TLS13, &rustls::version::TLS12];
        match self {
            Self::Tls12 => TLS12,
            Self::Tls13 => TLS13,
            Self::Both => BOTH,
        }
    }
}

/// Optional restrictions for TLS 1.2 cipher suites and key exchange groups.
#[derive(Clone, Debug, Default)]
pub struct CryptoOptions {
    /// Enabled TLS 1.2 suites. An empty list uses the provider's defaults.
    pub cipher_suites: Vec<CipherSuite>,
    /// Enabled key exchange groups. An empty list uses the provider's defaults.
    pub key_exchange: Vec<NamedGroup>,
    /// Optional client ECH configuration list. ECH requires TLS 1.3.
    pub ech: Option<EchConfig>,
    /// Optional uTLS-style ClientHello profile for stream TLS.
    pub utls: Option<UtlsFingerprint>,
}

/// Source of a PEM-encoded ECH configuration list for a TLS client.
#[derive(Clone, Debug)]
pub enum EchConfig {
    /// File containing an `ECH CONFIGS` block.
    File(PathBuf),
    /// Inline `ECH CONFIGS` block.
    Inline(String),
}

impl EchConfig {
    fn build(&self) -> io::Result<rustls::client::EchMode> {
        use base64::Engine;
        let contents = match self {
            Self::File(path) => std::borrow::Cow::Owned(
                std::fs::read_to_string(path).map_err(|error| file_error(path, error))?,
            ),
            Self::Inline(pem) => std::borrow::Cow::Borrowed(pem.as_str()),
        };
        let encoded = contents
            .trim()
            .strip_prefix("-----BEGIN ECH CONFIGS-----")
            .and_then(|contents| contents.strip_suffix("-----END ECH CONFIGS-----"))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "expected an ECH CONFIGS PEM block",
                )
            })?;
        let encoded = encoded.split_whitespace().collect::<String>();
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        rustls::client::EchConfig::new(bytes.into(), aws_lc_rs::hpke::ALL_SUPPORTED_SUITES)
            .map(Into::into)
            .map_err(io::Error::other)
    }
}

impl CryptoOptions {
    fn provider(&self) -> io::Result<Arc<rustls::crypto::CryptoProvider>> {
        let mut provider = aws_lc_rs::default_provider();
        if !self.cipher_suites.is_empty() {
            for suite in &self.cipher_suites {
                if !provider
                    .cipher_suites
                    .iter()
                    .any(|available| available.suite() == *suite)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("unsupported TLS cipher suite {suite:?}"),
                    ));
                }
            }
            provider.cipher_suites.retain(|suite| {
                suite.tls13().is_some() || self.cipher_suites.contains(&suite.suite())
            });
        }
        if !self.key_exchange.is_empty() {
            if self.key_exchange.contains(&NamedGroup::secp521r1) {
                provider.kx_groups.push(&key_exchange::P521);
            }
            for group in &self.key_exchange {
                if !provider
                    .kx_groups
                    .iter()
                    .any(|available| available.name() == *group)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("unsupported TLS key exchange group {group:?}"),
                    ));
                }
            }
            provider
                .kx_groups
                .retain(|group| self.key_exchange.contains(&group.name()));
        }
        Ok(Arc::new(provider))
    }
}

/// Builds a TLS client configuration with a selected version set and clock.
///
/// The default verifier uses system roots or replaces them with supplied PEM
/// roots. A nonempty pin set replaces chain and hostname validation with
/// leaf certificate or public-key matching. With empty pins, setting `insecure`
/// bypasses certificate validation. TLS handshake signatures are still
/// verified in both custom verification modes.
///
/// # Errors
///
/// Returns [`io::ErrorKind::InvalidInput`] if both custom roots and pins are
/// supplied. Configuration and trust-store loading errors are also returned.
pub fn client_config_with_versions(
    certificate: Option<Pem<'_>>,
    clock: Option<Arc<dyn TimeProvider>>,
    insecure: bool,
    pins: CertificatePins,
    versions: Versions,
) -> io::Result<ClientConfig> {
    client_config_with_crypto(
        certificate,
        clock,
        insecure,
        pins,
        versions,
        &CryptoOptions::default(),
    )
}

/// Builds a TLS client with an explicit cipher suite and key exchange policy.
pub fn client_config_with_crypto(
    certificate: Option<Pem<'_>>,
    clock: Option<Arc<dyn TimeProvider>>,
    insecure: bool,
    pins: CertificatePins,
    versions: Versions,
    crypto: &CryptoOptions,
) -> io::Result<ClientConfig> {
    if certificate.is_some() && !pins.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "certificate pins conflict with custom certificate roots",
        ));
    }
    let versions = if let Some(fingerprint) = crypto.utls {
        if crypto.ech.is_some()
            || !crypto.key_exchange.is_empty()
            || !crypto.cipher_suites.is_empty()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "uTLS presets cannot be combined with explicit ECH, curve preferences or cipher suites",
            ));
        }
        fingerprint.versions(versions)?
    } else {
        versions
    };
    let provider = crypto.provider()?;
    let builder = match clock {
        Some(clock) => ClientConfig::builder_with_details(provider.clone(), clock),
        None => ClientConfig::builder_with_provider(provider.clone()),
    };
    let builder = if let Some(ech) = &crypto.ech {
        if matches!(versions, Versions::Tls12) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ECH requires TLS 1.3",
            ));
        }
        builder.with_ech(ech.build()?)
    } else {
        builder.with_protocol_versions(versions.protocols())
    }
    .map_err(io::Error::other)?;
    let mut config = if insecure || !pins.is_empty() {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verify::Custom { provider, pins }))
            .with_no_client_auth()
    } else {
        let roots = match certificate {
            Some(pem) => {
                let mut roots = RootCertStore::empty();
                for cert in certificates(pem)? {
                    roots
                        .add(cert)
                        .map_err(|error| pem.context(io::Error::other(error)))?;
                }
                roots
            }
            None => {
                let native = rustls_native_certs::load_native_certs();
                let mut roots = RootCertStore::empty();
                roots.add_parsable_certificates(native.certs);
                if roots.is_empty() {
                    return Err(io::Error::other(
                        "no usable certificates in the system trust store",
                    ));
                }
                roots
            }
        };
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    if let Some(fingerprint) = crypto.utls {
        fingerprint.apply(&mut config);
    }
    Ok(config)
}

/// Builds a TLS server configuration from a PEM certificate chain and private-key file.
pub fn server_config(certificate_path: &Path, key_path: &Path) -> io::Result<ServerConfig> {
    server_config_with_time(certificate_path, key_path, None)
}

/// Builds a TLS server configuration from PEM file paths with an optional clock.
pub fn server_config_with_time(
    certificate_path: &Path,
    key_path: &Path,
    clock: Option<Arc<dyn TimeProvider>>,
) -> io::Result<ServerConfig> {
    server_config_with_pem(Pem::File(certificate_path), Pem::File(key_path), clock)
}

/// Builds a TLS server configuration from file or inline PEM material using the
/// default TLS versions. The certificate chain must match the private key.
pub fn server_config_with_pem(
    certificate: Pem<'_>,
    key: Pem<'_>,
    clock: Option<Arc<dyn TimeProvider>>,
) -> io::Result<ServerConfig> {
    server_config_with_versions(certificate, key, clock, Versions::default())
}

/// Builds a TLS server configuration with the chosen versions and optional clock.
/// The server presents the supplied certificate chain and does not request
/// client certificates. Invalid PEM data or inconsistent key material returns an error.
pub fn server_config_with_versions(
    certificate: Pem<'_>,
    key: Pem<'_>,
    clock: Option<Arc<dyn TimeProvider>>,
    versions: Versions,
) -> io::Result<ServerConfig> {
    server_config_with_client_auth(certificate, key, clock, versions, ClientAuth::default())
}

/// Client certificate policy for a TLS listener.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ClientAuthMode {
    /// Do not request a certificate.
    #[default]
    None,
    /// Request proof of a private key when the client offers a certificate.
    Request,
    /// Require a certificate and proof of its private key.
    RequireAny,
    /// Verify certificates offered by clients.
    VerifyIfGiven,
    /// Require and verify client certificates.
    RequireAndVerify,
}

/// Certificate verification settings applied when requesting a client certificate.
#[derive(Default)]
pub struct ClientAuth<'a> {
    /// Whether certificates are requested, required, or validated.
    pub mode: ClientAuthMode,
    /// Trusted client certificate authorities for verified modes.
    pub roots: Option<Pem<'a>>,
    /// Alternative permitted client leaf public-key hashes.
    pub public_key_pins: &'a [[u8; 32]],
}

/// Builds a TLS server with optional client certificate authentication.
pub fn server_config_with_client_auth(
    certificate: Pem<'_>,
    key: Pem<'_>,
    clock: Option<Arc<dyn TimeProvider>>,
    versions: Versions,
    auth: ClientAuth<'_>,
) -> io::Result<ServerConfig> {
    server_config_with_crypto(
        certificate,
        key,
        clock,
        versions,
        auth,
        &CryptoOptions::default(),
    )
}

/// Builds a TLS server with optional client authentication and custom crypto policy.
pub fn server_config_with_crypto(
    certificate: Pem<'_>,
    key: Pem<'_>,
    clock: Option<Arc<dyn TimeProvider>>,
    versions: Versions,
    auth: ClientAuth<'_>,
    crypto: &CryptoOptions,
) -> io::Result<ServerConfig> {
    if crypto.ech.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "server-side ECH is unavailable",
        ));
    }
    let certificates = certificates(certificate)?;
    let key = private_key(key)?;
    let provider = crypto.provider()?;
    let builder = match clock {
        Some(clock) => ServerConfig::builder_with_details(provider.clone(), clock),
        None => ServerConfig::builder_with_provider(provider.clone()),
    }
    .with_protocol_versions(versions.protocols())
    .map_err(io::Error::other)?;
    let builder = if auth.mode == ClientAuthMode::None && auth.public_key_pins.is_empty() {
        builder.with_no_client_auth()
    } else {
        use rustls::server::{WebPkiClientVerifier, danger::ClientCertVerifier};
        let required = !matches!(
            auth.mode,
            ClientAuthMode::Request | ClientAuthMode::VerifyIfGiven
        );
        let verifier: Arc<dyn ClientCertVerifier> = if !auth.public_key_pins.is_empty()
            || matches!(
                auth.mode,
                ClientAuthMode::Request | ClientAuthMode::RequireAny
            ) {
            Arc::new(verify::PeerClient {
                custom: verify::Custom {
                    provider,
                    pins: CertificatePins {
                        certificate: Vec::new(),
                        public_key: auth.public_key_pins.to_vec(),
                    },
                },
                required,
            })
        } else {
            let roots = auth.roots.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "verified TLS client authentication requires a CA bundle",
                )
            })?;
            let mut store = RootCertStore::empty();
            for cert in crate::certificates(roots)? {
                store.add(cert).map_err(io::Error::other)?;
            }
            let builder = WebPkiClientVerifier::builder_with_provider(Arc::new(store), provider);
            let builder = if required {
                builder
            } else {
                builder.allow_unauthenticated()
            };
            builder.build().map_err(io::Error::other)?
        };
        builder.with_client_cert_verifier(verifier)
    };
    builder
        .with_single_cert(certificates, key)
        .map_err(io::Error::other)
}

/// Installs the certificate chain and private key offered by a TLS client.
pub fn set_client_identity(
    config: &mut ClientConfig,
    certificate: Pem<'_>,
    key: Pem<'_>,
) -> io::Result<()> {
    let provider = config.crypto_provider();
    let certified = rustls::sign::CertifiedKey::from_der(
        certificates(certificate)?,
        private_key(key)?,
        provider,
    )
    .map_err(io::Error::other)?;
    config.client_auth_cert_resolver = Arc::new(rustls::sign::SingleCertAndKey::from(certified));
    Ok(())
}

fn private_key(key: Pem<'_>) -> io::Result<PrivateKeyDer<'static>> {
    match key {
        Pem::File(path) => PrivateKeyDer::from_pem_file(path),
        Pem::Inline(pem) => PrivateKeyDer::from_pem_slice(pem),
    }
    .map_err(|error| key.context(pem_error(error)))
}

/// A reusable TLS connector with a configured server name.
pub struct Client {
    connector: TlsConnector,
    name: ServerName<'static>,
    timeout: Option<Duration>,
}

impl Client {
    /// Creates a connector for a DNS name or IP address. An invalid name returns
    /// [`io::ErrorKind::InvalidInput`]. The supplied configuration determines
    /// how the server is authenticated.
    pub fn new(config: ClientConfig, server_name: &str) -> io::Result<Self> {
        let name = ServerName::try_from(server_name.to_owned())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS server name"))?;
        Ok(Self {
            connector: TlsConnector::from(Arc::new(config)),
            name,
            timeout: None,
        })
    }

    /// Sets a deadline for the TLS negotiation on each connected stream.
    pub fn with_handshake_timeout(mut self, duration: Option<Duration>) -> Self {
        self.timeout = duration;
        self
    }

    /// Returns the configured deadline, if one was supplied.
    pub fn handshake_timeout(&self) -> Option<Duration> {
        self.timeout
    }

    /// Performs the TLS client handshake over an existing bidirectional stream and
    /// returns the protected stream. The caller controls any handshake deadline.
    pub async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
    ) -> io::Result<client::TlsStream<S>> {
        let stream = handshake(self.timeout, self.connector.connect(self.name.clone(), stream)).await.inspect_err(|error| {
            tracing::debug!(side = "client", server_name = %self.name.to_str(), %error, "TLS handshake failed");
        })?;
        log_handshake(
            "client",
            Some(self.name.to_str().as_ref()),
            stream.get_ref().1,
        );
        Ok(stream)
    }
}

/// A reusable TLS acceptor for already accepted byte streams.
pub struct Server {
    acceptor: TlsAcceptor,
    timeout: Option<Duration>,
}

impl Server {
    /// Creates a TLS acceptor from the supplied server configuration.
    pub fn new(config: ServerConfig) -> Self {
        Self {
            acceptor: TlsAcceptor::from(Arc::new(config)),
            timeout: None,
        }
    }

    /// Sets a deadline for the TLS negotiation on each accepted stream.
    pub fn with_handshake_timeout(mut self, duration: Option<Duration>) -> Self {
        self.timeout = duration;
        self
    }

    /// Returns the configured deadline, if one was supplied.
    pub fn handshake_timeout(&self) -> Option<Duration> {
        self.timeout
    }

    /// Performs the TLS server handshake over an accepted stream and returns the
    /// protected stream. The caller controls any handshake deadline.
    pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
    ) -> io::Result<server::TlsStream<S>> {
        let stream = handshake(self.timeout, self.acceptor.accept(stream))
            .await
            .inspect_err(|error| {
                tracing::debug!(side = "server", %error, "TLS handshake failed");
            })?;
        let connection = stream.get_ref().1;
        log_handshake("server", connection.server_name(), connection);
        Ok(stream)
    }
}

async fn handshake<T>(
    deadline: Option<Duration>,
    operation: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    match deadline {
        Some(duration) => tokio::time::timeout(duration, operation).await?,
        None => operation.await,
    }
}

fn log_handshake(side: &str, server_name: Option<&str>, state: &CommonState) {
    tracing::debug!(
        side, server_name,
        version = ?state.protocol_version(),
        alpn = state.alpn_protocol().and_then(|value| std::str::from_utf8(value).ok()),
        "TLS handshake completed"
    );
}

impl Pem<'_> {
    fn context(self, error: io::Error) -> io::Error {
        match self {
            Self::File(path) => file_error(path, error),
            Self::Inline(_) => error,
        }
    }
}

fn certificates(pem: Pem<'_>) -> io::Result<Vec<CertificateDer<'static>>> {
    let certs = match pem {
        Pem::File(path) => {
            CertificateDer::pem_file_iter(path).and_then(Iterator::collect::<Result<Vec<_>, _>>)
        }
        Pem::Inline(bytes) => CertificateDer::pem_slice_iter(bytes).collect::<Result<Vec<_>, _>>(),
    }
    .map_err(|error| pem.context(pem_error(error)))?;
    if certs.is_empty() {
        return Err(pem.context(io::Error::new(
            io::ErrorKind::InvalidData,
            "no PEM certificates",
        )));
    }
    Ok(certs)
}

fn pem_error(error: rustls_pki_types::pem::Error) -> io::Error {
    match error {
        rustls_pki_types::pem::Error::Io(error) => error,
        error => io::Error::new(io::ErrorKind::InvalidData, error),
    }
}

fn file_error(path: &Path, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{}: {error}", path.display()))
}
