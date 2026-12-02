//! Certificate configuration and TLS handshakes over existing byte streams.

mod verify;

use std::{io, path::Path, sync::Arc};

pub use rustls::{ClientConfig, ServerConfig};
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
    if certificate.is_some() && !pins.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "certificate pins conflict with custom certificate roots",
        ));
    }
    let provider = Arc::new(aws_lc_rs::default_provider());
    let builder = match clock {
        Some(clock) => ClientConfig::builder_with_details(provider.clone(), clock),
        None => ClientConfig::builder_with_provider(provider.clone()),
    };
    let builder = builder
        .with_protocol_versions(versions.protocols())
        .map_err(io::Error::other)?;
    if insecure || !pins.is_empty() {
        return Ok(builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verify::Custom { provider, pins }))
            .with_no_client_auth());
    }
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
    Ok(builder.with_root_certificates(roots).with_no_client_auth())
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
    let certificates = certificates(certificate)?;
    let key = match key {
        Pem::File(path) => PrivateKeyDer::from_pem_file(path),
        Pem::Inline(pem) => PrivateKeyDer::from_pem_slice(pem),
    }
    .map_err(|error| key.context(pem_error(error)))?;
    let provider = Arc::new(aws_lc_rs::default_provider());
    let builder = match clock {
        Some(clock) => ServerConfig::builder_with_details(provider, clock),
        None => ServerConfig::builder_with_provider(provider),
    };
    builder
        .with_protocol_versions(versions.protocols())
        .map_err(io::Error::other)?
        .with_no_client_auth()
        .with_single_cert(certificates, key)
        .map_err(io::Error::other)
}

/// A reusable TLS connector with a configured server name.
pub struct Client {
    connector: TlsConnector,
    name: ServerName<'static>,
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
        })
    }

    /// Performs the TLS client handshake over an existing bidirectional stream and
    /// returns the protected stream. The caller controls any handshake deadline.
    pub async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
    ) -> io::Result<client::TlsStream<S>> {
        let stream = self.connector.connect(self.name.clone(), stream).await.inspect_err(|error| {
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
pub struct Server(TlsAcceptor);

impl Server {
    /// Creates a TLS acceptor from the supplied server configuration.
    pub fn new(config: ServerConfig) -> Self {
        Self(TlsAcceptor::from(Arc::new(config)))
    }

    /// Performs the TLS server handshake over an accepted stream and returns the
    /// protected stream. The caller controls any handshake deadline.
    pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
    ) -> io::Result<server::TlsStream<S>> {
        let stream = self.0.accept(stream).await.inspect_err(|error| {
            tracing::debug!(side = "server", %error, "TLS handshake failed");
        })?;
        let connection = stream.get_ref().1;
        log_handshake("server", connection.server_name(), connection);
        Ok(stream)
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
