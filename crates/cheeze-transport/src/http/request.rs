use std::net::{IpAddr, SocketAddr};

use hyper::{
    Request, Uri,
    header::{self, HeaderMap, HeaderName, HeaderValue},
};

use crate::tcp::Destination;

pub(super) fn target(uri: &Uri, tunnel: bool) -> Option<Destination> {
    let default_port = if tunnel {
        if uri.scheme().is_some() || uri.path_and_query().is_some() {
            return None;
        }
        None
    } else {
        if uri.scheme_str() != Some("http") {
            return None;
        }
        Some(80)
    };
    let authority = uri.authority()?;
    let host = authority.host();
    if authority.as_str().contains('@') || host.is_empty() {
        return None;
    }
    let port = if authority.as_str() == host {
        default_port?
    } else {
        authority.port_u16()?
    };
    if port == 0 {
        return None;
    }
    if let Some(ip) = host.strip_prefix('[') {
        let ip = ip.strip_suffix(']')?.parse::<std::net::Ipv6Addr>().ok()?;
        return Some(Destination::Ip(SocketAddr::new(ip.into(), port)));
    }
    Some(match host.parse::<IpAddr>() {
        Ok(ip) => Destination::Ip(SocketAddr::new(ip, port)),
        Err(_) => Destination::Domain(host.to_owned(), port),
    })
}

pub(super) fn prepare_forward<B>(request: &mut Request<B>) -> Result<(), ()> {
    let host = request.uri().authority().ok_or(())?.as_str();
    let host = HeaderValue::from_str(host).map_err(|_| ())?;
    let uri = request
        .uri()
        .path_and_query()
        .cloned()
        .map_or_else(|| Uri::from_static("/"), Uri::from);
    *request.uri_mut() = uri;
    let headers = request.headers_mut();
    strip_hop_headers(headers);
    headers.insert(header::HOST, host);
    headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
    Ok(())
}

pub(crate) fn strip_hop_headers(headers: &mut HeaderMap) {
    let nominated: Vec<_> = headers
        .get_all(header::CONNECTION)
        .iter()
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
        .filter_map(|name| HeaderName::from_bytes(name.trim_ascii()).ok())
        .collect();
    if headers.contains_key(header::TRANSFER_ENCODING) {
        headers.remove(header::CONTENT_LENGTH);
    }
    for name in nominated {
        headers.remove(name);
    }
    for name in [
        header::CONNECTION,
        HeaderName::from_static("proxy-connection"),
        HeaderName::from_static("keep-alive"),
        header::PROXY_AUTHENTICATE,
        HeaderName::from_static("proxy-authentication-info"),
        header::PROXY_AUTHORIZATION,
        header::TE,
        header::TRAILER,
        header::TRANSFER_ENCODING,
        header::UPGRADE,
    ] {
        headers.remove(name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uses_connect_authority_including_ipv6_and_requires_an_explicit_port() {
        let uri = "[::1]:443".parse().unwrap();
        let Some(Destination::Ip(address)) = target(&uri, true) else {
            panic!("expected an IPv6 destination");
        };
        assert_eq!(address, "[::1]:443".parse().unwrap());

        for uri in ["example.test", "example.test:0", "http://example.test:80/"] {
            assert!(target(&uri.parse().unwrap(), true).is_none(), "{uri}");
        }
    }

    #[test]
    fn rewrites_absolute_targets_and_removes_proxy_headers() {
        let mut request = Request::builder()
            .uri("http://example.test:8080/path?q=1")
            .header(header::HOST, "discard.example")
            .header(header::CONNECTION, "x-one, X-Two")
            .header("x-one", "private")
            .header("x-two", "private")
            .header("x-end-to-end", "keep")
            .header(header::PROXY_AUTHORIZATION, "Basic credentials")
            .header(header::TRANSFER_ENCODING, "chunked")
            .header(header::CONTENT_LENGTH, "42")
            .body(())
            .unwrap();
        prepare_forward(&mut request).unwrap();
        assert_eq!(request.uri(), "/path?q=1");
        let headers = request.headers();
        assert_eq!(headers[header::HOST], "example.test:8080");
        assert_eq!(headers["x-end-to-end"], "keep");
        for name in [
            "x-one",
            "x-two",
            "proxy-authorization",
            "transfer-encoding",
            "content-length",
        ] {
            assert!(!headers.contains_key(name), "{name}");
        }
    }
}
