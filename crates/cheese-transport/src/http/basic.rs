use std::io;

use base64::{Engine, engine::general_purpose::STANDARD};
use hyper::header::{self, HeaderMap, HeaderValue};

use crate::auth::{Credentials, authenticate};

pub(super) fn authenticate_request<'a>(
    headers: &HeaderMap,
    users: &'a [Credentials],
) -> Option<&'a str> {
    let mut values = headers.get_all(header::PROXY_AUTHORIZATION).iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    let mut parts = value.split_ascii_whitespace();
    if !parts.next()?.eq_ignore_ascii_case("Basic") {
        return None;
    }
    let encoded = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let decoded = STANDARD.decode(encoded).ok()?;
    let separator = decoded.iter().position(|byte| *byte == b':')?;
    authenticate(users, &decoded[..separator], &decoded[separator + 1..])
}

pub(super) fn authorization(credentials: &Credentials) -> io::Result<HeaderValue> {
    credentials.validate_http_basic()?;
    encode_authorization(credentials.username.bytes(), credentials.password.bytes())
}

pub(super) fn encode_authorization(
    username: impl Iterator<Item = u8>,
    password: impl Iterator<Item = u8>,
) -> io::Result<HeaderValue> {
    let message = username.chain(*b":").chain(password).collect::<Vec<_>>();
    let mut value = HeaderValue::from_str(&format!("Basic {}", STANDARD.encode(message)))
        .map_err(io::Error::other)?;
    value.set_sensitive(true);
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authenticates_basic_with_a_colon_in_the_password() {
        let users = [Credentials {
            username: "alice".into(),
            password: "test:password".into(),
        }];
        let mut headers = HeaderMap::new();
        let value = authorization(&users[0]).unwrap();
        assert!(value.is_sensitive());
        headers.insert(header::PROXY_AUTHORIZATION, value.clone());
        assert_eq!(authenticate_request(&headers, &users), Some("alice"));
        headers.append(header::PROXY_AUTHORIZATION, value);
        assert_eq!(authenticate_request(&headers, &users), None);
        assert!(!format!("{:?}", users[0]).contains("test:password"));
    }
}
