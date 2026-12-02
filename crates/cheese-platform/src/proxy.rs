use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ptr::{null, null_mut},
};

use windows_sys::Win32::{
    Foundation::GlobalFree,
    Networking::WinInet::{
        INTERNET_OPTION_PER_CONNECTION_OPTION, INTERNET_OPTION_REFRESH,
        INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_PER_CONN_AUTOCONFIG_URL,
        INTERNET_PER_CONN_FLAGS, INTERNET_PER_CONN_FLAGS_UI, INTERNET_PER_CONN_OPTION_LISTW,
        INTERNET_PER_CONN_OPTIONW, INTERNET_PER_CONN_OPTIONW_0, INTERNET_PER_CONN_PROXY_BYPASS,
        INTERNET_PER_CONN_PROXY_SERVER, InternetQueryOptionW, InternetSetOptionW,
        PROXY_TYPE_DIRECT, PROXY_TYPE_PROXY,
    },
};

/// The owning guard for the current user's WinINet proxy settings.
pub struct SystemProxy {
    saved: Settings,
}

struct Settings {
    flags: u32,
    server: Vec<u16>,
    bypass: Vec<u16>,
    pac: Vec<u16>,
}

impl SystemProxy {
    /// Sets the HTTP and HTTPS proxy, restoring the previous WinINet settings on drop.
    pub fn enable(mut address: SocketAddr) -> io::Result<Self> {
        if address.ip().is_unspecified() {
            address.set_ip(if address.is_ipv4() {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            } else {
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            });
        }
        let guard = Self {
            saved: Settings::query()?,
        };
        Settings {
            flags: PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY,
            server: wide(&format!("http={address};https={address}")),
            bypass: wide("<local>"),
            pac: wide(""),
        }
        .set()?;
        Ok(guard)
    }
}

impl Drop for SystemProxy {
    fn drop(&mut self) {
        if let Err(error) = self.saved.set() {
            tracing::warn!(%error, "restore WinINet proxy settings");
        }
    }
}

impl Settings {
    fn query() -> io::Result<Self> {
        match Self::query_options(INTERNET_PER_CONN_FLAGS_UI) {
            Ok(settings) => Ok(settings),
            Err(_) => Self::query_options(INTERNET_PER_CONN_FLAGS),
        }
    }

    fn query_options(flags_kind: u32) -> io::Result<Self> {
        let mut options = [
            option(flags_kind, INTERNET_PER_CONN_OPTIONW_0 { dwValue: 0 }),
            option(
                INTERNET_PER_CONN_PROXY_SERVER,
                INTERNET_PER_CONN_OPTIONW_0 {
                    pszValue: null_mut(),
                },
            ),
            option(
                INTERNET_PER_CONN_PROXY_BYPASS,
                INTERNET_PER_CONN_OPTIONW_0 {
                    pszValue: null_mut(),
                },
            ),
            option(
                INTERNET_PER_CONN_AUTOCONFIG_URL,
                INTERNET_PER_CONN_OPTIONW_0 {
                    pszValue: null_mut(),
                },
            ),
        ];
        let mut request = request(&mut options);
        let mut size = request.dwSize;
        // SAFETY: The query list and initialized out-buffers are live for the synchronous call.
        let status = unsafe {
            InternetQueryOptionW(
                null(),
                INTERNET_OPTION_PER_CONNECTION_OPTION,
                (&raw mut request).cast(),
                &mut size,
            )
        };
        let error = (status == 0).then(io::Error::last_os_error);
        // SAFETY: The selected option tags determine the active union fields.
        let settings = unsafe {
            Self {
                flags: options[0].Value.dwValue,
                server: take_wide(options[1].Value.pszValue),
                bypass: take_wide(options[2].Value.pszValue),
                pac: take_wide(options[3].Value.pszValue),
            }
        };
        error.map_or(Ok(settings), Err)
    }

    fn set(&self) -> io::Result<()> {
        let mut options = [
            option(
                INTERNET_PER_CONN_FLAGS,
                INTERNET_PER_CONN_OPTIONW_0 {
                    dwValue: self.flags,
                },
            ),
            option(
                INTERNET_PER_CONN_PROXY_SERVER,
                INTERNET_PER_CONN_OPTIONW_0 {
                    pszValue: self.server.as_ptr().cast_mut(),
                },
            ),
            option(
                INTERNET_PER_CONN_PROXY_BYPASS,
                INTERNET_PER_CONN_OPTIONW_0 {
                    pszValue: self.bypass.as_ptr().cast_mut(),
                },
            ),
            option(
                INTERNET_PER_CONN_AUTOCONFIG_URL,
                INTERNET_PER_CONN_OPTIONW_0 {
                    pszValue: self.pac.as_ptr().cast_mut(),
                },
            ),
        ];
        let request = request(&mut options);
        // SAFETY: WinINet reads a valid option list and terminated strings from this buffer.
        if unsafe {
            InternetSetOptionW(
                null(),
                INTERNET_OPTION_PER_CONNECTION_OPTION,
                (&raw const request).cast(),
                request.dwSize,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        for option in [INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_OPTION_REFRESH] {
            // SAFETY: These notifications require a null input buffer and no session handle.
            if unsafe { InternetSetOptionW(null(), option, null(), 0) } == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

unsafe fn take_wide(input: *mut u16) -> Vec<u16> {
    if input.is_null() {
        return vec![0];
    }
    let mut length = 0;
    // SAFETY: WinINet returns NUL-terminated UTF-16 in a GlobalFree-owned allocation.
    unsafe {
        while *input.add(length) != 0 {
            length += 1;
        }
        let value = std::slice::from_raw_parts(input, length + 1).to_vec();
        GlobalFree(input.cast());
        value
    }
}

fn option(kind: u32, value: INTERNET_PER_CONN_OPTIONW_0) -> INTERNET_PER_CONN_OPTIONW {
    INTERNET_PER_CONN_OPTIONW {
        dwOption: kind,
        Value: value,
    }
}

fn request(options: &mut [INTERNET_PER_CONN_OPTIONW]) -> INTERNET_PER_CONN_OPTION_LISTW {
    INTERNET_PER_CONN_OPTION_LISTW {
        dwSize: size_of::<INTERNET_PER_CONN_OPTION_LISTW>() as u32,
        pszConnection: null_mut(),
        dwOptionCount: options.len() as u32,
        dwOptionError: 0,
        pOptions: options.as_mut_ptr(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "changes the current Windows user's proxy settings temporarily"]
    fn restores_wininet_proxy() {
        let before = Settings::query().unwrap();
        {
            let address: SocketAddr = "127.0.0.1:21786".parse().unwrap();
            let _proxy = SystemProxy::enable(address).unwrap();
            let active = Settings::query().unwrap();
            assert!(active.flags & PROXY_TYPE_PROXY != 0);
            let address: Vec<_> = address.to_string().encode_utf16().collect();
            assert!(
                active
                    .server
                    .windows(address.len())
                    .any(|value| value == address)
            );
        }
        let after = Settings::query().unwrap();
        assert_eq!(after.flags, before.flags, "proxy flags changed");
        assert!(after.server == before.server, "proxy address changed");
        assert!(after.bypass == before.bypass, "proxy bypass list changed");
        assert!(after.pac == before.pac, "proxy PAC changed");
    }
}
