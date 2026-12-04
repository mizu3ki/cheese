// Adapted from cheese-naive's tunnel tests to exercise it as a standalone dependency.
use std::{future, net::SocketAddr, sync::Arc};

use cheese_naive::{
    BoxStream, Carrier, Client, ClientConfig, Credentials, Dial, DialOptions, QuicOptions,
    QuicServer, Server, UdpCarrier,
};
use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
use rustls::pki_types::PrivatePkcs8KeyDer;
use time::{Duration as CertificateDuration, OffsetDateTime};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{Duration, timeout},
};

const NAME: &str = "naive.fixture.test";
const LOCAL: &str = "127.0.0.1:0";

fn tls() -> (rustls::ServerConfig, Arc<[u8]>) {
    let now = OffsetDateTime::now_utc();
    let mut ca = CertificateParams::new(Vec::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.not_before = now - CertificateDuration::days(1);
    ca.not_after = now + CertificateDuration::days(30);
    let ca_key = KeyPair::generate().unwrap();
    let trusted = ca.self_signed(&ca_key).unwrap().pem();
    let issuer = Issuer::new(ca, ca_key);
    let mut leaf = CertificateParams::new(vec![NAME.into()]).unwrap();
    leaf.extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    leaf.not_before = now - CertificateDuration::days(1);
    leaf.not_after = now + CertificateDuration::days(7);
    let key = KeyPair::generate().unwrap();
    let certificate = leaf.signed_by(&key, &issuer).unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![certificate.der().clone()],
        PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
    )
    .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    (config, trusted.into_bytes().into())
}

fn credentials() -> Credentials {
    Credentials::new("fixture".into(), "password".into()).unwrap()
}

fn server() -> Server {
    Server::new(vec![credentials()], |request| async move {
        assert_eq!(request.target.as_str(), "example.test:443");
        assert_eq!(request.user, "fixture");
        let (origin, mut echo) = tokio::io::duplex(16 * 1024);
        tokio::spawn(async move {
            let mut payload = Vec::new();
            echo.read_to_end(&mut payload).await.unwrap();
            echo.write_all(&payload).await.unwrap();
            echo.shutdown().await.unwrap();
        });
        Ok(Box::new(origin) as BoxStream)
    })
    .unwrap()
}

async fn round_trip(carrier: Carrier, peer: SocketAddr, roots: Arc<[u8]>) {
    let client = Client::new(
        carrier,
        ClientConfig {
            server_name: NAME.into(),
            port: peer.port(),
            credentials: credentials(),
            roots: Some(roots),
        },
    )
    .unwrap();
    timeout(Duration::from_secs(12), async {
        let mut stream = client
            .connect(
                &"example.test:443".parse().unwrap(),
                DialOptions {
                    socket_timeout: Duration::from_secs(3),
                    handshake_timeout: Duration::from_secs(5),
                    route_revision: None,
                },
            )
            .await
            .unwrap();
        let payload = vec![b'c'; 160 * 1024];
        stream.write_all(&payload).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        stream.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, payload);
    })
    .await
    .expect("NaiveProxy tunnel timed out");
}

#[tokio::test]
async fn http2_connect_through_supplied_socket() {
    let (tls, roots) = tls();
    let listener = TcpListener::bind(LOCAL).await.unwrap();
    let peer = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (stream, peer) = listener.accept().await.unwrap();
        let stream = tokio_rustls::TlsAcceptor::from(Arc::new(tls))
            .accept(stream)
            .await
            .unwrap();
        server().serve_h2(stream, peer).await.unwrap();
    });
    let dial: Dial<std::net::TcpStream> =
        Arc::new(move |_| Box::pin(async move { TcpStream::connect(peer).await?.into_std() }));
    round_trip(Carrier::Http2(dial), peer, roots).await;
    task.abort();
}

#[tokio::test]
async fn http3_connect_through_supplied_socket() {
    let (tls, roots) = tls();
    let socket = std::net::UdpSocket::bind(LOCAL).unwrap();
    let peer = socket.local_addr().unwrap();
    let listener = QuicServer::new(socket, tls, server(), Duration::from_secs(4)).unwrap();
    let (stop, shutdown) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(listener.serve(async {
        let _ = shutdown.await;
    }));
    let dial: Dial<UdpCarrier> = Arc::new(move |_| {
        Box::pin(async move {
            let socket = std::net::UdpSocket::bind(LOCAL)?;
            socket.connect(peer)?;
            socket.set_nonblocking(true)?;
            let relay = tokio::spawn(future::pending::<()>()).abort_handle();
            Ok(UdpCarrier { socket, relay })
        })
    });
    round_trip(Carrier::Http3(dial, QuicOptions::default()), peer, roots).await;
    stop.send(()).unwrap();
    task.await.unwrap();
}
