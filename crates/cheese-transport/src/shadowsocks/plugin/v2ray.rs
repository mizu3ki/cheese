use std::{io, sync::Arc};

use bytes::{Buf, Bytes, BytesMut};
use cheese_v2ray::{StreamIo, Transport};
use hyper::header::{HOST, HeaderMap, HeaderValue};
use tokio::time::timeout;

use crate::{
    stream::{DialOptions, Open, StreamDialer},
    tcp::{Destination, Session},
};

use super::{
    super::invalid,
    framing::{self, Decoded, Framing, frame_payload},
};

/// SIP003 `v2ray-plugin` WebSocket client carrier.
pub struct WebSocket {
    lower: Arc<dyn StreamDialer>,
    transport: Transport,
    encrypted: bool,
    mux: bool,
    retain_tcp_control: bool,
}

impl WebSocket {
    /// Creates a plugin carrier from its HTTP Host and path. An enabled `mux`
    /// wraps each connection with the plugin's single-stream VMess mux format.
    pub fn new(
        lower: Arc<dyn StreamDialer>,
        host: HeaderValue,
        path: String,
        encrypted: bool,
        mux: bool,
    ) -> Self {
        let mut headers = HeaderMap::new();
        headers.insert(HOST, host);
        Self {
            lower,
            transport: Transport::WebSocket {
                path,
                headers,
                max_early_data: 0,
                early_data_header: None,
            },
            encrypted,
            mux,
            retain_tcp_control: false,
        }
    }

    /// Retains the underlying native TCP handle when the outbound uses TCP Brutal.
    #[must_use]
    pub fn with_tcp_control(mut self, enabled: bool) -> Self {
        self.retain_tcp_control = enabled;
        self
    }
}

impl StreamDialer for WebSocket {
    fn open_stream<'a>(&'a self, target: &'a Destination, options: DialOptions) -> Open<'a> {
        Box::pin(async move {
            let mut session = self.lower.open_stream(target, options).await?;
            if self.retain_tcp_control {
                session.retain_tcp_control()?;
            }
            let bound = session.bound_addr();
            let control = session.tcp_control.clone();
            let authority = match target {
                Destination::Ip(address) => address.to_string(),
                Destination::Domain(host, port) => format!("{host}:{port}"),
            };
            let (stream, _) = timeout(
                options.handshake_timeout,
                self.transport.connect(
                    StreamIo::new(session),
                    &authority,
                    Bytes::new(),
                    self.encrypted,
                ),
            )
            .await??;
            let mut session = Session::from_stream(stream, bound);
            session.tcp_control = control;
            Ok(if self.mux {
                framing::wrap(session, Mux { opened: false })
            } else {
                session
            })
        })
    }
}

struct Mux {
    opened: bool,
}

impl Framing for Mux {
    fn encode(&mut self, data: &[u8], wire: &mut Vec<u8>) -> io::Result<()> {
        if self.opened {
            wire.extend([0, 4, 0, 0, 2, 1]); // Keep session 0 with data.
        } else {
            const MUX_HOST: &[u8] = b"v1.mux.cool";
            let length = 5 + 4 + MUX_HOST.len() as u16;
            wire.extend(length.to_be_bytes());
            wire.extend([0, 0, 1, 1, 1]); // New TCP session 0 with data.
            wire.extend(666u16.to_be_bytes());
            wire.extend([2, MUX_HOST.len() as u8]);
            wire.extend(MUX_HOST);
            self.opened = true;
        }
        wire.extend((data.len() as u16).to_be_bytes());
        wire.extend_from_slice(data);
        Ok(())
    }

    fn decode(&mut self, wire: &mut BytesMut) -> io::Result<Decoded> {
        if wire.len() < 6 {
            return Ok(Decoded::NeedInput);
        }
        let length = usize::from(u16::from_be_bytes([wire[0], wire[1]]));
        if length < 4 {
            return Err(invalid("invalid v2ray-plugin mux header length"));
        }
        let header = 2 + length;
        match wire[4] {
            3 => return Ok(Decoded::Eof),
            2 | 4 => {}
            _ => return Err(invalid("invalid v2ray-plugin mux response status")),
        }
        let flags = wire[5];
        if flags & 2 != 0 {
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        if wire.len() < header {
            return Ok(Decoded::NeedInput);
        }
        if flags & 1 == 0 {
            wire.advance(header);
            return Ok(Decoded::Data(Bytes::new()));
        }
        if wire.len() < header + 2 {
            return Ok(Decoded::NeedInput);
        }
        let length = usize::from(u16::from_be_bytes([wire[header], wire[header + 1]]));
        Ok(frame_payload(wire, header + 2, length))
    }
}
