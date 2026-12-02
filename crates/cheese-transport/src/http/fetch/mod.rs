mod http3;
mod tcp;

use std::{io, net::SocketAddr, pin::pin, sync::Arc};

use async_compression::tokio::bufread::GzipDecoder;
use futures_util::{Stream, TryStreamExt};
use hyper::{HeaderMap, Request, StatusCode, Version, body::Bytes, header};
use percent_encoding::percent_decode_str;
use tokio::io::{self as async_io, AsyncWrite, AsyncWriteExt};
use tokio_util::io::StreamReader;
use url::{Host, Position, Url};

use super::basic;
use crate::{stream::StreamDialer, tcp::Destination, udp};

const MAX_REQUESTS: usize = 10;

/// Fetches URLs through one TCP dialer and keeps connections between requests.
pub struct FetchClient<D> {
    tcp: tcp::Client,
    http3: http3::Client,
    dialer: Arc<D>,
}

impl<D: StreamDialer + 'static> FetchClient<D> {
    /// Creates a client with reusable connection pools. HTTP/3 is available when
    /// `D` also implements [`udp::DatagramDialer`].
    pub fn new(dialer: D) -> Self {
        let dialer = Arc::new(dialer);
        Self {
            tcp: tcp::Client::new(dialer.clone()),
            http3: http3::Client::default(),
            dialer,
        }
    }

    /// Streams a GET response using the configured TCP dialer.
    pub async fn fetch(&self, url: &str, output: &mut (impl AsyncWrite + Unpin)) -> io::Result<()> {
        let mut redirects = Redirects::new(parse_tcp_url(url)?);
        loop {
            let response = self
                .tcp
                .request(&redirects.url, redirects.referer.as_deref(), output)
                .await;
            if redirects.advance(response)? {
                return Ok(());
            }
        }
    }

    /// Waits for one HTTP HEAD response through the supplied TCP dialer.
    pub async fn probe(&self, url: &str) -> io::Result<()> {
        self.tcp.probe(&parse_tcp_url(url)?).await
    }

    /// Streams a GET response for an explicit http3:// URL via the configured UDP path.
    pub async fn fetch_http3(
        &self,
        url: &str,
        output: &mut (impl AsyncWrite + Unpin),
    ) -> io::Result<()>
    where
        D: udp::DatagramDialer,
    {
        let url = parse_http3_url(url)?;
        follow_redirects(url, output, async |url, referer, output| {
            if url.scheme() != "https" {
                return Err(invalid("HTTP/3 redirects must use HTTPS"));
            }
            self.http3
                .request(url, referer, output, self.dialer.as_ref())
                .await
        })
        .await
    }
}

/// Protocol requested for an individual fetch, including each redirect.
#[derive(Clone, Copy)]
pub enum FetchProtocol {
    /// Plain HTTP over a byte stream.
    Http,
    /// HTTPS over a TLS-protected byte stream.
    Https,
    /// HTTP/3 over QUIC using a datagram path.
    Http3,
}

/// Selects a policy and connection pool before each request, including redirects.
pub async fn fetch_routed<D>(
    input: &str,
    output: &mut (impl AsyncWrite + Unpin),
    select: impl AsyncFn(FetchProtocol, &Destination) -> io::Result<Arc<FetchClient<D>>>,
) -> io::Result<()>
where
    D: StreamDialer + udp::DatagramDialer + 'static,
{
    let http3 = is_http3(input);
    let url = if http3 {
        parse_http3_url(input)?
    } else {
        parse_tcp_url(input)?
    };
    follow_redirects(url, output, async |url, referer, output| {
        let protocol = match (http3, url.scheme()) {
            (true, "https") => FetchProtocol::Http3,
            (true, _) => return Err(invalid("HTTP/3 redirects must use HTTPS")),
            (false, "https") => FetchProtocol::Https,
            (false, _) => FetchProtocol::Http,
        };
        let target = destination(url)?;
        let client = select(protocol, &target).await?;
        match protocol {
            FetchProtocol::Http3 => {
                client
                    .http3
                    .request(url, referer, output, client.dialer.as_ref())
                    .await
            }
            _ => client.tcp.request(url, referer, output).await,
        }
    })
    .await
}

/// Checks for an explicit, case-insensitive `http3` scheme before parsing a URL.
pub fn is_http3(url: &str) -> bool {
    url.split_once(':')
        .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("http3"))
}

fn parse_tcp_url(url: &str) -> io::Result<Url> {
    if url.starts_with("//") {
        Url::parse(&format!("http:{url}"))
    } else {
        Url::parse(url)
    }
    .map_err(invalid)
}

fn parse_http3_url(url: &str) -> io::Result<Url> {
    let authority_and_path = url
        .split_once("://")
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("http3"))
        .map(|(_, rest)| rest)
        .ok_or_else(|| invalid("expected an http3:// URL"))?;
    Url::parse(&format!("https://{authority_and_path}")).map_err(invalid)
}

async fn follow_redirects<W: AsyncWrite + Unpin>(
    url: Url,
    output: &mut W,
    mut request: impl AsyncFnMut(&Url, Option<&str>, &mut W) -> io::Result<Option<Url>>,
) -> io::Result<()> {
    let mut redirects = Redirects::new(url);
    loop {
        let response = request(&redirects.url, redirects.referer.as_deref(), output).await;
        if redirects.advance(response)? {
            return Ok(());
        }
    }
}

struct Redirects {
    url: Url,
    referer: Option<String>,
    attempt: usize,
}

impl Redirects {
    fn new(url: Url) -> Self {
        Self {
            url,
            referer: None,
            attempt: 1,
        }
    }

    fn advance(&mut self, response: io::Result<Option<Url>>) -> io::Result<bool> {
        let redirect = response.inspect_err(|error| {
            tracing::debug!(attempt = self.attempt, scheme = self.url.scheme(), host = self.url.host_str(),
                port = self.url.port_or_known_default(), %error, "fetch request failed");
        })?;
        let Some(redirect) = redirect else {
            return Ok(true);
        };
        tracing::debug!(
            attempt = self.attempt,
            host = self.url.host_str(),
            target_scheme = redirect.scheme(),
            target_host = redirect.host_str(),
            target_port = redirect.port_or_known_default(),
            "fetch following redirect"
        );
        if self.attempt == MAX_REQUESTS {
            return Err(invalid(
                "stopped after 10 HTTP requests while following redirects",
            ));
        }
        self.referer = redirect_referer(&self.url, &redirect);
        self.url = redirect;
        self.attempt += 1;
        Ok(false)
    }
}

fn log_response(url: &Url, status: StatusCode, version: Version) {
    tracing::debug!(
        scheme = url.scheme(),
        host = url.host_str(),
        port = url.port_or_known_default(),
        status = status.as_u16(),
        ?version,
        "fetch response received"
    );
}

fn tls_name(url: &Url) -> &str {
    url[Position::BeforeHost..Position::AfterHost].trim_matches(['[', ']'])
}

fn destination(url: &Url) -> io::Result<Destination> {
    match url.scheme() {
        "http" | "https" => {}
        scheme => return Err(invalid(format!("unsupported URL scheme: {scheme}"))),
    }
    let port = url
        .port_or_known_default()
        .filter(|port| *port != 0)
        .ok_or_else(|| invalid("invalid URL port"))?;
    Ok(
        match url.host().ok_or_else(|| invalid("URL has no host"))? {
            Host::Domain(host) => Destination::Domain(host.to_owned(), port),
            Host::Ipv4(ip) => Destination::Ip(SocketAddr::new(ip.into(), port)),
            Host::Ipv6(ip) => Destination::Ip(SocketAddr::new(ip.into(), port)),
        },
    )
}

fn url_without_userinfo(url: &Url, end: Position) -> String {
    format!("{}://{}", url.scheme(), &url[Position::BeforeHost..end])
}

fn redirect_referer(previous: &Url, next: &Url) -> Option<String> {
    if previous.scheme() == "https" && next.scheme() == "http" {
        return None;
    }
    Some(url_without_userinfo(previous, Position::AfterFragment))
}

fn request<B>(url: &Url, referer: Option<&str>, body: B) -> io::Result<Request<B>> {
    let mut request = Request::get(url_without_userinfo(url, Position::AfterQuery))
        .header(header::USER_AGENT, "curl/7.88.0")
        .header(header::ACCEPT_ENCODING, "gzip");
    if let Some(referer) = referer {
        request = request.header(header::REFERER, referer);
    }
    if !url.username().is_empty() || url.password().is_some() {
        let value = basic::encode_authorization(
            percent_decode_str(url.username()),
            percent_decode_str(url.password().unwrap_or_default()),
        )?;
        request = request.header(header::AUTHORIZATION, value);
    }
    request.body(body).map_err(invalid)
}

fn redirect(url: &Url, status: StatusCode, headers: &HeaderMap) -> io::Result<Option<Url>> {
    if matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    ) && let Some(location) = headers.get(header::LOCATION)
        && !location.is_empty()
    {
        let redirect = url
            .join(location.to_str().map_err(invalid)?)
            .map_err(invalid)?;
        return Ok(Some(redirect));
    }
    Ok(None)
}

async fn write_body(
    status: StatusCode,
    headers: &HeaderMap,
    body: impl Stream<Item = io::Result<Bytes>>,
    output: &mut (impl AsyncWrite + Unpin),
) -> io::Result<()> {
    let mut body = pin!(body);
    let gzip = headers
        .get(header::CONTENT_ENCODING)
        .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"gzip"));
    if gzip && !matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED) {
        let mut decoder = GzipDecoder::new(StreamReader::new(body));
        decoder.multiple_members(true);
        async_io::copy(&mut decoder, output).await?;
    } else {
        while let Some(data) = body.try_next().await? {
            output.write_all(&data).await?;
        }
    }
    Ok(())
}

fn invalid(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sends_the_previous_url_as_referer_except_on_https_downgrade() {
        let urls = [
            "https://alice:secret@first.test/start?q=1#section",
            "https://second.test/next",
            "http://second.test/downgrade",
            "http://second.test/final",
        ]
        .map(|url| Url::parse(url).unwrap());
        let expected = [
            None,
            Some("https://first.test/start?q=1#section"),
            None,
            Some("http://second.test/downgrade"),
        ];
        let mut hops = 0;
        follow_redirects(
            urls[0].clone(),
            &mut async_io::sink(),
            async |url, referer, _| {
                assert_eq!(url, &urls[hops]);
                let request = request(url, referer, ())?;
                assert_eq!(
                    request
                        .headers()
                        .get(header::REFERER)
                        .map(|value| value.to_str().unwrap()),
                    expected[hops],
                );
                hops += 1;
                Ok(urls.get(hops).cloned())
            },
        )
        .await
        .unwrap();
        assert_eq!(hops, urls.len());
    }

    #[test]
    fn keeps_url_credentials_out_of_the_request_target_and_cross_host_redirects() {
        let url = Url::parse("https://a%6Cice:pa%3Ass@example.test/start#fragment").unwrap();
        let initial = request(&url, None, ()).unwrap();
        assert_eq!(initial.uri(), "https://example.test/start");
        assert_eq!(
            initial.headers()[header::AUTHORIZATION],
            "Basic YWxpY2U6cGE6c3M="
        );
        assert!(initial.headers()[header::AUTHORIZATION].is_sensitive());
        assert_eq!(initial.headers()[header::ACCEPT_ENCODING], "gzip");

        let relative = request(&url.join("/next").unwrap(), None, ()).unwrap();
        assert_eq!(
            relative.headers()[header::AUTHORIZATION],
            initial.headers()[header::AUTHORIZATION]
        );
        let other = request(&url.join("//other.test/next").unwrap(), None, ()).unwrap();
        assert!(!other.headers().contains_key(header::AUTHORIZATION));
    }
}
