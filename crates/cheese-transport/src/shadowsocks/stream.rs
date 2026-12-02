use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker, ready},
    time::Duration,
};

use bytes::{Buf, Bytes};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::{
    ClientKeys, Clock, Identity, SaltCache, Server,
    crypto::{Cipher, Key, Method, TAG},
    invalid, legacy, random,
};
use crate::{
    address::{encode_address, read_address},
    tcp::{Destination, Session},
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) async fn connect(
    mut stream: Session,
    keys: &ClientKeys,
    target: &Destination,
    clock: Clock,
) -> io::Result<Session> {
    let key = keys.key();
    let mut request = Vec::new();
    encode_address(&mut request, target)?;
    if key.method == Method::None {
        stream.write_all(&request).await?;
        stream.flush().await?;
        return Ok(stream);
    }

    if let Some(iv_len) = key.method.legacy_iv_len() {
        return legacy::connect(stream, key, iv_len, &mut request).await;
    }

    let salt = random(key.method.key_len())?;
    let mut sealer = Record::new(key, &salt)?;
    let mut message = salt.clone();
    let response = if key.method.modern() {
        for pair in keys.keys.windows(2) {
            message.extend(pair[0].block(pair[1].hash(), Some(&salt), true));
        }
        // An immediate header supports server-first protocols. SIP022 requires
        // nonzero padding when it carries no application bytes.
        let length = 1 + usize::from(super::random_array::<1>()?[0]);
        request.extend((length as u16).to_be_bytes());
        request.extend(random(length)?);
        let mut fixed = clock.header(false)?;
        fixed.extend((request.len() as u16).to_be_bytes());
        sealer.seal(&fixed, &mut message)?;
        sealer.seal(&request, &mut message)?;
        Response::Modern(salt, clock.clone())
    } else {
        keys.salts.lock().unwrap().insert(&salt, key.method)?;
        sealer.frame(&request, &mut message)?;
        Response::Classic(keys.salts.clone())
    };
    stream.write_all(&message).await?;
    stream.flush().await?;
    let read = Input::new(ReadStage::Response(key.clone(), response), Bytes::new());
    let write = Output::new(sealer, Vec::new(), None, clock);
    Ok(wrap(stream, read, write, key.method))
}

pub(super) async fn accept(
    mut stream: Session,
    server: &Server,
) -> io::Result<(Session, Destination, Option<String>)> {
    let method = server.key.method;
    if method == Method::None {
        let target = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_target(&mut stream)).await??;
        return Ok((stream, target, None));
    }

    let initialization = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        if method.modern() {
            accept_modern(&mut stream, server).await
        } else {
            accept_classic(&mut stream, server).await
        }
    })
    .await;
    let initialization = match initialization {
        Ok(result) => result,
        Err(error) => Err(error.into()),
    };
    let (salt, opener, user, request) = match initialization {
        Ok(value) => value,
        Err(error) => {
            if method.modern() {
                finish_rejected(stream).await;
            }
            return Err(error);
        }
    };

    let mut request = request.as_slice();
    let target = if method.modern() {
        let atyp = request.read_u8().await?;
        let target = read_address(&mut request, atyp).await?;
        let padding = usize::from(request.read_u16().await?);
        if padding > 900 || padding > request.len() || request.is_empty() {
            return Err(invalid("invalid Shadowsocks 2022 request padding"));
        }
        request.advance(padding);
        target
    } else {
        // A classic target may span multiple independently authenticated records.
        let mut stream = finish_accept(stream, opener, &user, salt, request, server)?;
        let target = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_target(&mut stream)).await??;
        return Ok((stream, target, user.name.clone()));
    };
    let stream = finish_accept(stream, opener, &user, salt, request, server)?;
    Ok((stream, target, user.name.clone()))
}

async fn read_target(stream: &mut Session) -> io::Result<Destination> {
    let atyp = stream.read_u8().await?;
    read_address(stream, atyp).await
}

async fn finish_rejected(mut stream: Session) {
    // Send FIN before dropping a rejected handshake. Draining the peer with a
    // deadline avoids a reset tied to header length.
    let _ = tokio::time::timeout(Duration::from_secs(1), async {
        stream.shutdown().await?;
        tokio::io::copy(&mut stream, &mut tokio::io::sink()).await
    })
    .await;
}

type Handshake = (Vec<u8>, Record, Identity, Vec<u8>);

async fn accept_modern(stream: &mut Session, server: &Server) -> io::Result<Handshake> {
    let method = server.key.method;
    let salt_len = method.key_len();
    let header_len = if server.has_identity_headers() { 16 } else { 0 };
    let mut packet = vec![0; salt_len + header_len + 11 + TAG];
    stream.read_exact(&mut packet).await?;
    let (salt, packet) = packet.split_at_mut(salt_len);
    let (identity, fixed) = packet.split_at_mut(header_len);
    let user = server.identify(identity, Some(salt), None)?;
    let mut opener = Record::new(&user.key, salt)?;
    let fixed = opener.open(fixed)?;
    server.clock.check_header(fixed, false)?;
    let length = u16::from_be_bytes(fixed[9..11].try_into().unwrap());
    let mut request = vec![0; usize::from(length) + TAG];
    stream.read_exact(&mut request).await?;
    let plaintext_len = opener.open(&mut request)?.len();
    request.truncate(plaintext_len);
    server.salts.lock().unwrap().insert(salt, method)?;
    Ok((salt.to_vec(), opener, user, request))
}

async fn accept_classic(stream: &mut Session, server: &Server) -> io::Result<Handshake> {
    let method = server.key.method;
    let mut salt = vec![0; method.key_len()];
    stream.read_exact(&mut salt).await?;
    let mut encrypted = [0; 2 + TAG];
    stream.read_exact(&mut encrypted).await?;
    let (user, (mut opener, length)) = server.classic_user(|key| {
        let mut opener = Record::new(key, &salt)?;
        let length = frame_length(opener.open(&mut encrypted.clone())?, method)?;
        Ok((opener, length))
    })?;
    let mut frame = vec![0; length + TAG];
    stream.read_exact(&mut frame).await?;
    let length = opener.open(&mut frame)?.len();
    frame.truncate(length);
    server.salts.lock().unwrap().insert(&salt, method)?;
    Ok((salt, opener, user, frame))
}

fn finish_accept(
    stream: Session,
    opener: Record,
    user: &Identity,
    request_salt: Vec<u8>,
    read_ahead: &[u8],
    server: &Server,
) -> io::Result<Session> {
    let key = &user.key;
    let response_salt = random(key.method.key_len())?;
    if !key.method.modern() {
        server
            .salts
            .lock()
            .unwrap()
            .insert(&response_salt, key.method)?;
    }
    let sealer = Record::new(key, &response_salt)?;
    let read = Input::new(
        ReadStage::Length(opener),
        Bytes::copy_from_slice(read_ahead),
    );
    let write = Output::new(
        sealer,
        response_salt,
        key.method.modern().then_some(request_salt),
        server.clock.clone(),
    );
    Ok(wrap(stream, read, write, key.method))
}

struct Record {
    cipher: Cipher,
    nonce: [u8; 24],
}

impl Record {
    fn new(key: &Key, salt: &[u8]) -> io::Result<Self> {
        Ok(Self {
            cipher: key.cipher(salt)?,
            nonce: [0; 24],
        })
    }

    fn advance(&mut self) {
        for byte in &mut self.nonce {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                break;
            }
        }
    }

    fn seal(&mut self, message: &[u8], output: &mut Vec<u8>) -> io::Result<()> {
        let offset = output.len();
        output.extend(message);
        let tag = self.cipher.seal(&self.nonce, &mut output[offset..])?;
        output.extend(tag);
        self.advance();
        Ok(())
    }

    fn frame(&mut self, message: &[u8], output: &mut Vec<u8>) -> io::Result<()> {
        self.seal(&(message.len() as u16).to_be_bytes(), output)?;
        self.seal(message, output)
    }

    fn open<'a>(&mut self, bytes: &'a mut [u8]) -> io::Result<&'a mut [u8]> {
        let plaintext = self.cipher.open(&self.nonce, bytes)?;
        self.advance();
        Ok(plaintext)
    }
}

fn wrap(carrier: Session, read: Input, write: Output, method: Method) -> Session {
    let bound = carrier.bound_addr();
    let control = carrier.tcp_control.clone();
    let mut session = Session::from_stream(
        CryptStream {
            carrier,
            read,
            write,
            method,
        },
        bound,
    );
    session.tcp_control = control;
    session
}

struct CryptStream {
    carrier: Session,
    read: Input,
    write: Output,
    method: Method,
}

enum ReadStage {
    Response(Key, Response),
    FirstClassicLength(Record, Arc<Mutex<SaltCache>>, Vec<u8>),
    Length(Record),
    Payload(Record, usize),
    Closed,
}

enum Response {
    Classic(Arc<Mutex<SaltCache>>),
    Modern(Vec<u8>, Clock),
}

impl ReadStage {
    fn len(&self) -> usize {
        match self {
            Self::Response(key, Response::Modern(..)) => 2 * key.method.key_len() + 11 + TAG,
            Self::Response(key, ..) => key.method.key_len(),
            Self::Length(_) | Self::FirstClassicLength(..) => 2 + TAG,
            Self::Payload(_, length) => length + TAG,
            Self::Closed => 0,
        }
    }

    fn finish(self, buffer: &mut [u8], method: Method) -> io::Result<(Self, Option<Bytes>)> {
        Ok(match self {
            Self::Response(key, Response::Modern(request_salt, clock)) => {
                let (salt, fixed) = buffer.split_at_mut(method.key_len());
                let mut opener = Record::new(&key, salt)?;
                let header = opener.open(fixed)?;
                clock.check_header(header, true)?;
                let (echo, length) = header[9..].split_at(method.key_len());
                if !bool::from(echo.ct_eq(&request_salt)) {
                    return Err(invalid("Shadowsocks response does not match request"));
                }
                (Self::Payload(opener, frame_length(length, method)?), None)
            }
            Self::Response(key, Response::Classic(cache)) => (
                Self::FirstClassicLength(Record::new(&key, buffer)?, cache, buffer.to_vec()),
                None,
            ),
            Self::FirstClassicLength(mut opener, cache, salt) => {
                let length = frame_length(opener.open(buffer)?, method)?;
                cache.lock().unwrap().insert(&salt, method)?;
                (Self::Payload(opener, length), None)
            }
            Self::Length(mut opener) => {
                let length = frame_length(opener.open(buffer)?, method)?;
                (Self::Payload(opener, length), None)
            }
            Self::Payload(mut opener, _) => {
                let bytes = Bytes::copy_from_slice(opener.open(buffer)?);
                (Self::Length(opener), Some(bytes))
            }
            Self::Closed => (Self::Closed, None),
        })
    }
}

fn frame_length(bytes: &[u8], method: Method) -> io::Result<usize> {
    let length = usize::from(u16::from_be_bytes(bytes.try_into().unwrap()));
    if length > method.chunk_limit() {
        return Err(invalid("invalid Shadowsocks payload length"));
    }
    Ok(length)
}

struct Input {
    stage: ReadStage,
    data: Bytes,
    wire: Vec<u8>,
    filled: usize,
}

impl Input {
    fn new(stage: ReadStage, data: Bytes) -> Self {
        let wire = vec![0; stage.len()];
        Self {
            stage,
            data,
            wire,
            filled: 0,
        }
    }
}

struct Output {
    sealer: Record,
    clock: Clock,
    salt: Vec<u8>,
    request_salt: Option<Vec<u8>>,
    pending: PendingWrite,
}

#[derive(Default)]
pub(super) struct PendingWrite {
    pub(super) wire: Vec<u8>,
    sent: usize,
    waiting_writer: Option<Waker>,
}

impl Output {
    fn new(sealer: Record, salt: Vec<u8>, request_salt: Option<Vec<u8>>, clock: Clock) -> Self {
        Self {
            sealer,
            clock,
            salt,
            request_salt,
            pending: PendingWrite::default(),
        }
    }
}

impl PendingWrite {
    pub(super) fn drain(
        &mut self,
        cx: &mut Context<'_>,
        carrier: &mut Session,
    ) -> Poll<io::Result<()>> {
        while self.sent < self.wire.len() {
            let count = ready!(Pin::new(&mut *carrier).poll_write(cx, &self.wire[self.sent..]))?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sent += count;
        }
        self.wire.clear();
        self.sent = 0;
        Poll::Ready(Ok(()))
    }

    pub(super) fn drain_from_writer(
        &mut self,
        cx: &mut Context<'_>,
        carrier: &mut Session,
    ) -> Poll<io::Result<()>> {
        let result = self.drain(cx, carrier);
        self.waiting_writer = result.is_pending().then(|| cx.waker().clone());
        result
    }

    pub(super) fn drain_from_reader(
        &mut self,
        cx: &mut Context<'_>,
        carrier: &mut Session,
    ) -> io::Result<()> {
        // A read after write_all may need to finish an accepted record. Keep
        // the writer's wakeup registered when the two halves run in separate tasks.
        let waiter = self.waiting_writer.take();
        let result = match &waiter {
            Some(waker) => self.drain(&mut Context::from_waker(waker), carrier),
            None => self.drain(cx, carrier),
        };
        match result {
            Poll::Ready(result) => {
                if let Some(waker) = waiter {
                    waker.wake();
                }
                result
            }
            Poll::Pending => {
                self.waiting_writer = waiter;
                Ok(())
            }
        }
    }
}

impl Output {
    fn enqueue(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.pending.wire.append(&mut self.salt);
        if let Some(request_salt) = self.request_salt.take() {
            let mut fixed = self.clock.header(true)?;
            fixed.extend(request_salt);
            fixed.extend((bytes.len() as u16).to_be_bytes());
            self.sealer.seal(&fixed, &mut self.pending.wire)?;
            self.sealer.seal(bytes, &mut self.pending.wire)
        } else {
            self.sealer.frame(bytes, &mut self.pending.wire)
        }
    }
}

impl AsyncRead for CryptStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        this.write
            .pending
            .drain_from_reader(cx, &mut this.carrier)?;
        let input = &mut this.read;
        loop {
            if !input.data.is_empty() {
                let count = input.data.len().min(output.remaining());
                output.put_slice(&input.data.split_to(count));
                return Poll::Ready(Ok(()));
            }
            if matches!(input.stage, ReadStage::Closed) {
                return Poll::Ready(Ok(()));
            }
            let mut wire = ReadBuf::new(&mut input.wire[input.filled..]);
            ready!(Pin::new(&mut this.carrier).poll_read(cx, &mut wire))?;
            let count = wire.filled().len();
            if count == 0 {
                let clean = input.filled == 0
                    && !matches!(
                        input.stage,
                        ReadStage::Payload(..) | ReadStage::FirstClassicLength(..)
                    );
                input.stage = ReadStage::Closed;
                return Poll::Ready(if clean {
                    Ok(())
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                });
            }
            input.filled += count;
            if input.filled == input.wire.len() {
                let stage = std::mem::replace(&mut input.stage, ReadStage::Closed);
                let (next, data) = stage.finish(&mut input.wire, this.method)?;
                input.wire.resize(next.len(), 0);
                input.stage = next;
                input.data = data.unwrap_or_default();
                input.filled = 0;
            }
        }
    }
}

impl AsyncWrite for CryptStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.write.pending.drain_from_writer(cx, &mut this.carrier))?;
        let count = data.len().min(this.method.chunk_limit());
        if count != 0 {
            this.write.enqueue(&data[..count])?;
            if let Poll::Ready(result) = this.write.pending.drain(cx, &mut this.carrier) {
                result?;
            }
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.write.pending.drain_from_writer(cx, &mut this.carrier))?;
        Pin::new(&mut this.carrier).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.write.pending.drain_from_writer(cx, &mut this.carrier))?;
        Pin::new(&mut this.carrier).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWORD: &str = "MDEyMzQ1Njc4OWFiY2RlZg==";

    fn session(stream: tokio::io::DuplexStream) -> Session {
        Session::from_stream(stream, ([127, 0, 0, 1], 0).into())
    }

    #[tokio::test]
    async fn modern_server_first_response_crosses_frame_boundary() {
        let method = Method::Aes128Gcm2022;
        let keys = ClientKeys::new(method, PASSWORD).unwrap();
        let server = Server::new(method, PASSWORD, Vec::new()).unwrap();
        let destination = Destination::Domain("example.test".into(), 443);
        let (client, incoming) = tokio::io::duplex(64);
        let payload = vec![0x61; 2 * method.chunk_limit() + 12];
        let (received, ()) = tokio::join!(
            async {
                let mut stream = connect(session(client), &keys, &destination, Clock::default())
                    .await
                    .unwrap();
                let mut received = Vec::new();
                stream.read_to_end(&mut received).await.unwrap();
                received
            },
            async {
                let (mut stream, target, name) = accept(session(incoming), &server).await.unwrap();
                assert_eq!(target, destination);
                assert_eq!(name, None);
                stream.write_all(&payload).await.unwrap();
                stream.shutdown().await.unwrap();
            }
        );
        assert_eq!(received, payload);
    }

    #[tokio::test]
    async fn encrypted_empty_tcp_records_do_not_signal_eof() {
        let method = Method::Aes128Gcm2022;
        let key = Key::new(method, PASSWORD).unwrap();
        let salt = [0; 16];
        let mut writer = Record::new(&key, &salt).unwrap();
        let mut wire = Vec::new();
        writer.frame(b"", &mut wire).unwrap();
        writer.frame(b"response", &mut wire).unwrap();
        let (mut peer, receiver) = tokio::io::duplex(1024);
        peer.write_all(&wire).await.unwrap();
        peer.shutdown().await.unwrap();
        let reader = Input::new(
            ReadStage::Length(Record::new(&key, &salt).unwrap()),
            Bytes::new(),
        );
        let unused = Output::new(writer, Vec::new(), None, Clock::default());
        let mut receiver = wrap(session(receiver), reader, unused, method);
        let mut data = Vec::new();
        receiver.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"response");
    }

    #[tokio::test]
    async fn modern_replayed_handshake_is_rejected() {
        let method = Method::Aes128Gcm2022;
        let keys = ClientKeys::new(method, PASSWORD).unwrap();
        let server = Server::new(method, PASSWORD, Vec::new()).unwrap();
        let destination = Destination::Ip(([127, 0, 0, 1], 443).into());
        let (client, mut recorder) = tokio::io::duplex(4096);
        let mut stream = connect(session(client), &keys, &destination, Clock::default())
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
        let mut request = Vec::new();
        recorder.read_to_end(&mut request).await.unwrap();
        let replay = async |request: &[u8]| {
            let (mut replay, incoming) = tokio::io::duplex(4096);
            replay.write_all(request).await.unwrap();
            replay.shutdown().await.unwrap();
            accept(session(incoming), &server)
                .await
                .map(|(_, target, _)| target)
        };
        assert_eq!(replay(&request).await.unwrap(), destination);
        assert_eq!(
            replay(&request).await.unwrap_err().to_string(),
            "replayed Shadowsocks salt"
        );

        *request.last_mut().unwrap() ^= 1;
        assert_eq!(
            replay(&request).await.unwrap_err().to_string(),
            "invalid Shadowsocks authentication tag"
        );
    }
}
