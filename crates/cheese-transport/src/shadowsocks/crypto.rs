use std::{io, str::FromStr};

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit as AesKeyInit};
use aws_lc_rs::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use chacha20poly1305::{XChaCha20Poly1305, aead::AeadInOut};
use hkdf::Hkdf;
use md5::{Digest, Md5};
use sha1::Sha1;

use super::invalid;

pub(super) const TAG: usize = 16;
pub(super) type Block = [u8; 16];

/// Encryption methods for Shadowsocks AEAD, Shadowsocks 2022, and legacy outbounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    /// Unencrypted Shadowsocks with address framing.
    None,
    /// Classic AES-128-GCM.
    Aes128Gcm,
    /// Classic AES-192-GCM.
    Aes192Gcm,
    /// Classic AES-256-GCM.
    Aes256Gcm,
    /// Classic ChaCha20-IETF-Poly1305.
    ChaCha20,
    /// Classic XChaCha20-IETF-Poly1305.
    XChaCha20,
    /// Legacy AES-128-CTR for outbound compatibility.
    Aes128Ctr,
    /// Legacy AES-192-CTR for outbound compatibility.
    Aes192Ctr,
    /// Legacy AES-256-CTR for outbound compatibility.
    Aes256Ctr,
    /// Legacy AES-128-CFB for outbound compatibility.
    Aes128Cfb,
    /// Legacy AES-192-CFB for outbound compatibility.
    Aes192Cfb,
    /// Legacy AES-256-CFB for outbound compatibility.
    Aes256Cfb,
    /// Legacy RC4 with IV-derived MD5 key for outbound compatibility.
    Rc4Md5,
    /// Legacy unauthenticated IETF ChaCha20 for outbound compatibility.
    ChaCha20Stream,
    /// Legacy unauthenticated XChaCha20 for outbound compatibility.
    XChaCha20Stream,
    /// Shadowsocks 2022 with AES-128-GCM.
    Aes128Gcm2022,
    /// Shadowsocks 2022 with AES-256-GCM.
    Aes256Gcm2022,
    /// Shadowsocks 2022 with ChaCha20-Poly1305.
    ChaCha20_2022,
}

impl FromStr for Method {
    type Err = io::Error;

    fn from_str(method: &str) -> io::Result<Self> {
        Ok(match method {
            "none" => Self::None,
            "aes-128-gcm" => Self::Aes128Gcm,
            "aes-192-gcm" => Self::Aes192Gcm,
            "aes-256-gcm" => Self::Aes256Gcm,
            "chacha20-ietf-poly1305" => Self::ChaCha20,
            "xchacha20-ietf-poly1305" => Self::XChaCha20,
            "aes-128-ctr" => Self::Aes128Ctr,
            "aes-192-ctr" => Self::Aes192Ctr,
            "aes-256-ctr" => Self::Aes256Ctr,
            "aes-128-cfb" => Self::Aes128Cfb,
            "aes-192-cfb" => Self::Aes192Cfb,
            "aes-256-cfb" => Self::Aes256Cfb,
            "rc4-md5" => Self::Rc4Md5,
            "chacha20-ietf" => Self::ChaCha20Stream,
            "xchacha20" => Self::XChaCha20Stream,
            "2022-blake3-aes-128-gcm" => Self::Aes128Gcm2022,
            "2022-blake3-aes-256-gcm" => Self::Aes256Gcm2022,
            "2022-blake3-chacha20-poly1305" => Self::ChaCha20_2022,
            _ => return Err(invalid("unsupported Shadowsocks method")),
        })
    }
}

impl Method {
    pub(super) fn modern(self) -> bool {
        matches!(
            self,
            Self::Aes128Gcm2022 | Self::Aes256Gcm2022 | Self::ChaCha20_2022
        )
    }

    pub(super) fn identity(self) -> bool {
        matches!(self, Self::Aes128Gcm2022 | Self::Aes256Gcm2022)
    }

    pub(super) fn key_len(self) -> usize {
        match self {
            Self::None => 0,
            Self::Aes128Gcm
            | Self::Aes128Gcm2022
            | Self::Aes128Ctr
            | Self::Aes128Cfb
            | Self::Rc4Md5 => 16,
            Self::Aes192Gcm | Self::Aes192Ctr | Self::Aes192Cfb => 24,
            _ => 32,
        }
    }

    pub(super) fn legacy_iv_len(self) -> Option<usize> {
        match self {
            Self::Aes128Ctr
            | Self::Aes192Ctr
            | Self::Aes256Ctr
            | Self::Aes128Cfb
            | Self::Aes192Cfb
            | Self::Aes256Cfb
            | Self::Rc4Md5 => Some(16),
            Self::ChaCha20Stream => Some(12),
            Self::XChaCha20Stream => Some(24),
            _ => None,
        }
    }

    pub(super) fn chunk_limit(self) -> usize {
        if self.modern() {
            u16::MAX.into()
        } else {
            0x3fff
        }
    }
}

/// A validated master key for one Shadowsocks method.
#[derive(Clone)]
pub(super) struct Key {
    pub(super) method: Method,
    pub(super) bytes: Vec<u8>,
}

impl Key {
    pub(super) fn new(method: Method, password: &str) -> io::Result<Self> {
        let len = method.key_len();
        let bytes = if method.modern() {
            use base64::Engine as _;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(password)
                .map_err(|_| invalid("invalid Shadowsocks 2022 base64 key"))?;
            if bytes.len() != len {
                return Err(invalid("incorrect Shadowsocks 2022 key length"));
            }
            bytes
        } else {
            if len > 0 && password.is_empty() {
                return Err(invalid("Shadowsocks requires a password"));
            }
            // EVP_BytesToKey with MD5 and one iteration, as specified by SIP004.
            let mut bytes = Vec::with_capacity(32);
            let mut previous = Vec::new();
            while bytes.len() < len {
                let mut digest = Md5::new();
                digest.update(&previous);
                digest.update(password);
                previous = digest.finalize().to_vec();
                bytes.extend_from_slice(&previous);
            }
            bytes.truncate(len);
            bytes
        };
        Ok(Self { method, bytes })
    }

    pub(super) fn cipher(&self, salt: &[u8]) -> io::Result<Cipher> {
        let len = self.bytes.len();
        let mut bytes = [0; 32];
        if self.method.modern() {
            bytes = self.derive("shadowsocks 2022 session subkey", salt);
        } else {
            Hkdf::<Sha1>::new(Some(salt), &self.bytes)
                .expand(b"ss-subkey", &mut bytes[..len])
                .map_err(|_| invalid("invalid Shadowsocks derived key"))?;
        }
        if self.method == Method::XChaCha20 {
            return Self::xchacha(&bytes[..len]);
        }
        let algorithm = match self.method {
            Method::Aes128Gcm | Method::Aes128Gcm2022 => &aead::AES_128_GCM,
            Method::Aes192Gcm => &aead::AES_192_GCM,
            Method::Aes256Gcm | Method::Aes256Gcm2022 => &aead::AES_256_GCM,
            Method::ChaCha20 | Method::ChaCha20_2022 => &aead::CHACHA20_POLY1305,
            _ => return Err(invalid("method has no Shadowsocks AEAD cipher")),
        };
        let key = UnboundKey::new(algorithm, &bytes[..len])
            .map_err(|_| invalid("invalid Shadowsocks derived key"))?;
        Ok(Cipher::Standard(LessSafeKey::new(key)))
    }

    pub(super) fn xchacha_packet(&self) -> io::Result<Cipher> {
        Self::xchacha(&self.bytes)
    }

    fn xchacha(bytes: &[u8]) -> io::Result<Cipher> {
        use chacha20poly1305::KeyInit as _;
        let key = XChaCha20Poly1305::new_from_slice(bytes)
            .map_err(|_| invalid("invalid Shadowsocks derived key"))?;
        Ok(Cipher::Extended(key))
    }

    pub(super) fn hash(&self) -> Block {
        blake3::hash(&self.bytes).as_bytes()[..16]
            .try_into()
            .unwrap()
    }

    fn derive(&self, context: &str, salt: &[u8]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_derive_key(context);
        hasher.update(&self.bytes);
        hasher.update(salt);
        *hasher.finalize().as_bytes()
    }

    pub(super) fn block(&self, input: Block, salt: Option<&[u8]>, encrypt: bool) -> Block {
        let derived;
        let key = match salt {
            Some(salt) => {
                derived = self.derive("shadowsocks 2022 identity subkey", salt);
                &derived[..self.bytes.len()]
            }
            None => &self.bytes,
        };
        let mut block = input.into();
        if key.len() == 16 {
            let aes = aes::Aes128::new_from_slice(key).unwrap();
            if encrypt {
                aes.encrypt_block(&mut block)
            } else {
                aes.decrypt_block(&mut block)
            }
        } else {
            let aes = aes::Aes256::new_from_slice(key).unwrap();
            if encrypt {
                aes.encrypt_block(&mut block)
            } else {
                aes.decrypt_block(&mut block)
            }
        }
        block.into()
    }
}

pub(super) enum Cipher {
    Standard(LessSafeKey),
    Extended(XChaCha20Poly1305),
}

impl Cipher {
    pub(super) fn seal(&self, nonce: &[u8; 24], bytes: &mut [u8]) -> io::Result<Block> {
        match self {
            Self::Standard(key) => key
                .seal_in_place_separate_tag(
                    Nonce::assume_unique_for_key(nonce[..12].try_into().unwrap()),
                    Aad::empty(),
                    bytes,
                )
                .map(|tag| tag.as_ref().try_into().unwrap())
                .map_err(|_| invalid("cannot encrypt Shadowsocks record")),
            Self::Extended(key) => key
                .encrypt_inout_detached(nonce.into(), &[], bytes.into())
                .map(Into::into)
                .map_err(|_| invalid("cannot encrypt Shadowsocks record")),
        }
    }

    pub(super) fn open<'a>(
        &self,
        nonce: &[u8; 24],
        bytes: &'a mut [u8],
    ) -> io::Result<&'a mut [u8]> {
        let failure = || invalid("invalid Shadowsocks authentication tag");
        match self {
            Self::Standard(key) => key
                .open_in_place(
                    Nonce::assume_unique_for_key(nonce[..12].try_into().unwrap()),
                    Aad::empty(),
                    bytes,
                )
                .map_err(|_| failure()),
            Self::Extended(key) => {
                let length = bytes.len().checked_sub(TAG).ok_or_else(failure)?;
                let (payload, tag) = bytes.split_at_mut(length);
                let tag: &Block = (&*tag).try_into().unwrap();
                key.decrypt_inout_detached(nonce.into(), &[], payload.into(), tag.into())
                    .map_err(|_| failure())?;
                Ok(payload)
            }
        }
    }
}
