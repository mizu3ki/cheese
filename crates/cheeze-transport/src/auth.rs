use std::{fmt, io};

use subtle::ConstantTimeEq;

/// Username/password credentials shared by SOCKS5 and HTTP Basic authentication.
///
/// The password is omitted from the `Debug` representation.
#[derive(Clone)]
pub struct Credentials {
    /// Username presented to the proxy.
    pub username: String,
    /// Password presented to the proxy.
    pub password: String,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Credentials")
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

impl Credentials {
    /// Requires both credentials to be between 1 and 255 bytes, inclusive.
    /// Returns [`io::ErrorKind::InvalidInput`] when either length is out of range.
    pub fn validate_socks5(&self) -> io::Result<()> {
        for (name, value) in [("username", &self.username), ("password", &self.password)] {
            if !(1..=255).contains(&value.len()) {
                return Err(invalid(format!("{name} must be 1 to 255 bytes for SOCKS5")));
            }
        }
        Ok(())
    }

    /// Requires a nonempty username with no colon or ASCII control characters.
    /// The password may be empty or contain colons, but cannot contain ASCII
    /// control characters. Invalid credentials return [`io::ErrorKind::InvalidInput`].
    pub fn validate_http_basic(&self) -> io::Result<()> {
        if self.username.is_empty()
            || self.username.contains(':')
            || self.username.bytes().any(|byte| byte.is_ascii_control())
        {
            return Err(invalid("invalid HTTP Basic username"));
        }
        if self.password.bytes().any(|byte| byte.is_ascii_control()) {
            return Err(invalid("invalid HTTP Basic password"));
        }
        Ok(())
    }
}

pub(crate) fn authenticate<'a>(
    users: &'a [Credentials],
    username: &[u8],
    password: &[u8],
) -> Option<&'a str> {
    users.iter().find_map(|user| {
        (user.username.as_bytes() == username
            && bool::from(user.password.as_bytes().ct_eq(password)))
        .then_some(user.username.as_str())
    })
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}
