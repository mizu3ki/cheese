use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use aws_lc_rs::{
    cipher::{
        AES_128, AES_192, AES_256, DecryptionContext, EncryptionContext, StreamingDecryptingKey,
        StreamingEncryptingKey, UnboundCipherKey,
    },
    iv::FixedLength,
};
use chacha20::{
    ChaCha20, XChaCha20,
    cipher::{KeyIvInit, StreamCipher},
};
use md5::{Digest, Md5};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::tcp::Session;

use super::{
    crypto::{Key, Method},
    invalid, random,
    stream::PendingWrite,
};

const WRITE_CHUNK: usize = 16 * 1024;

type Apply = Box<dyn FnMut(&mut [u8]) -> io::Result<()> + Send>;

fn cipher(key: &Key, iv: &[u8], encrypt: bool) -> io::Result<Apply> {
    let failure = || invalid("invalid legacy Shadowsocks key or IV");
    match key.method {
        Method::ChaCha20Stream => {
            let mut cipher = ChaCha20::new_from_slices(&key.bytes, iv).map_err(|_| failure())?;
            Ok(Box::new(move |body| {
                cipher
                    .try_apply_keystream(body)
                    .map_err(|_| invalid("Shadowsocks ChaCha20 counter exhausted"))
            }))
        }
        Method::XChaCha20Stream => {
            let mut cipher = XChaCha20::new_from_slices(&key.bytes, iv).map_err(|_| failure())?;
            Ok(Box::new(move |body| {
                cipher
                    .try_apply_keystream(body)
                    .map_err(|_| invalid("Shadowsocks XChaCha20 counter exhausted"))
            }))
        }
        Method::Rc4Md5 => {
            use rc4::{KeyInit, StreamCipher as _};
            let mut digest = Md5::new();
            digest.update(&key.bytes);
            digest.update(iv);
            let mut cipher = rc4::Rc4::<rc4::consts::U16>::new(&digest.finalize());
            Ok(Box::new(move |body| {
                cipher.apply_keystream(body);
                Ok(())
            }))
        }
        _ => aes_cipher(key, iv, encrypt),
    }
}

fn aes_cipher(key: &Key, iv: &[u8], encrypt: bool) -> io::Result<Apply> {
    let (algorithm, cfb) = match key.method {
        Method::Aes128Ctr => (&AES_128, false),
        Method::Aes192Ctr => (&AES_192, false),
        Method::Aes256Ctr => (&AES_256, false),
        Method::Aes128Cfb => (&AES_128, true),
        Method::Aes192Cfb => (&AES_192, true),
        Method::Aes256Cfb => (&AES_256, true),
        _ => return Err(invalid("method has no legacy Shadowsocks cipher")),
    };
    let failure = || invalid("invalid legacy Shadowsocks AES key or IV");
    let iv = FixedLength::from(<&[u8; 16]>::try_from(iv).map_err(|_| failure())?);
    let key = UnboundCipherKey::new(algorithm, &key.bytes).map_err(|_| failure())?;
    let mut scratch = Vec::new();
    if encrypt {
        let context = EncryptionContext::Iv128(iv);
        let mut key = if cfb {
            StreamingEncryptingKey::less_safe_cfb128(key, context)
        } else {
            StreamingEncryptingKey::less_safe_ctr(key, context)
        }
        .map_err(|_| failure())?;
        Ok(Box::new(move |body| {
            scratch.resize(body.len() + 16, 0);
            let result = key.update(body, &mut scratch).map_err(|_| failure())?;
            copy_result(body, result.written())
        }))
    } else {
        let context = DecryptionContext::Iv128(iv);
        let mut key = if cfb {
            StreamingDecryptingKey::cfb128(key, context)
        } else {
            StreamingDecryptingKey::ctr(key, context)
        }
        .map_err(|_| failure())?;
        Ok(Box::new(move |body| {
            scratch.resize(body.len() + 16, 0);
            let result = key.update(body, &mut scratch).map_err(|_| failure())?;
            copy_result(body, result.written())
        }))
    }
}

fn copy_result(body: &mut [u8], output: &[u8]) -> io::Result<()> {
    if body.len() != output.len() {
        return Err(invalid("legacy Shadowsocks stream cipher buffered input"));
    }
    body.copy_from_slice(output);
    Ok(())
}

pub(super) fn encode_packet(key: &Key, iv_len: usize, mut body: Vec<u8>) -> io::Result<Vec<u8>> {
    let mut wire = random(iv_len)?;
    cipher(key, &wire, true)?(&mut body)?;
    wire.append(&mut body);
    Ok(wire)
}

pub(super) fn open_packet<'a>(
    key: &Key,
    iv_len: usize,
    packet: &'a mut [u8],
) -> io::Result<&'a [u8]> {
    let (iv, body) = packet
        .split_at_mut_checked(iv_len)
        .ok_or_else(|| invalid("truncated legacy Shadowsocks packet"))?;
    cipher(key, iv, false)?(body)?;
    Ok(body)
}

pub(super) async fn connect(
    mut socket: Session,
    key: &Key,
    iv_len: usize,
    header: &mut [u8],
) -> io::Result<Session> {
    let mut wire = random(iv_len)?;
    let mut encrypt = cipher(key, &wire, true)?;
    encrypt(header)?;
    wire.extend_from_slice(header);
    socket.write_all(&wire).await?;
    socket.flush().await?;
    let bound = socket.bound_addr();
    let control = socket.tcp_control.clone();
    let mut session = Session::from_stream(
        LegacyStream {
            socket,
            key: key.clone(),
            iv: vec![0; iv_len],
            received: 0,
            decrypt: None,
            encrypt,
            pending: PendingWrite::default(),
        },
        bound,
    );
    session.tcp_control = control;
    Ok(session)
}

struct LegacyStream {
    socket: Session,
    key: Key,
    iv: Vec<u8>,
    received: usize,
    decrypt: Option<Apply>,
    encrypt: Apply,
    pending: PendingWrite,
}

impl AsyncRead for LegacyStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        this.pending.drain_from_reader(cx, &mut this.socket)?;
        while this.received < this.iv.len() {
            let mut iv = ReadBuf::new(&mut this.iv[this.received..]);
            ready!(Pin::new(&mut this.socket).poll_read(cx, &mut iv))?;
            if iv.filled().is_empty() {
                return Poll::Ready(if this.received == 0 {
                    Ok(())
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                });
            }
            this.received += iv.filled().len();
        }
        if this.decrypt.is_none() {
            this.decrypt = Some(cipher(&this.key, &this.iv, false)?);
        }
        let before = output.filled().len();
        ready!(Pin::new(&mut this.socket).poll_read(cx, output))?;
        this.decrypt.as_mut().unwrap()(&mut output.filled_mut()[before..])?;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for LegacyStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.pending.drain_from_writer(cx, &mut this.socket))?;
        let count = data.len().min(WRITE_CHUNK);
        if count == 0 {
            return Poll::Ready(Ok(0));
        }
        this.pending.wire.extend_from_slice(&data[..count]);
        (this.encrypt)(&mut this.pending.wire)?;
        if let Poll::Ready(result) = this.pending.drain(cx, &mut this.socket) {
            result?;
        }
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.pending.drain_from_writer(cx, &mut this.socket))?;
        Pin::new(&mut this.socket).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.pending.drain_from_writer(cx, &mut this.socket))?;
        Pin::new(&mut this.socket).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xchacha20_matches_independent_wire_vector_at_each_write_boundary() {
        // Produced using Go's x/crypto/chacha20 with the Shadowsocks MD5 key derivation.
        let expected = [
            0xd1, 0x73, 0xc3, 0x14, 0x69, 0x64, 0x8f, 0xb7, 0x37, 0x65, 0xea, 0x46, 0x39, 0x15,
            0x9c, 0x81, 0xb1, 0xbc, 0x25, 0x31, 0x65, 0x25, 0x86, 0xca, 0xeb, 0xd1, 0x39, 0x6a,
            0x87, 0x35, 0xec, 0x2a, 0xd7, 0x7f, 0x92, 0x07, 0x71,
        ];
        let key = Key::new(Method::XChaCha20Stream, "loopback-test").unwrap();
        let iv: [u8; 24] = std::array::from_fn(|index| index as u8);
        let header = [1, 127, 0, 0, 1, 1, 187];
        let plaintext = [header.as_slice(), b"independent Shadowsocks vector"].concat();
        let mut encoded = plaintext.clone();
        let mut encrypt = cipher(&key, &iv, true).unwrap();
        encrypt(&mut encoded[..header.len()]).unwrap();
        encrypt(&mut encoded[header.len()..]).unwrap();
        assert_eq!(encoded, expected);
        let mut packet = [iv.as_slice(), expected.as_slice()].concat();
        assert_eq!(open_packet(&key, iv.len(), &mut packet).unwrap(), plaintext);
    }
}
