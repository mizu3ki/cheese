// SPDX-License-Identifier: MPL-2.0
// Adapted from aimalygin/xray-rust, commit 19145fb60105d99afa363a6e5012a63a156bd527.

#[derive(Clone, Copy, Debug)]
pub(crate) struct UtlsClientHelloProfile {
    pub cipher_suites: &'static [u16],
    pub supported_versions: &'static [u16],
    pub supported_groups: &'static [u16],
    pub key_shares: &'static [UtlsKeyShare],
    pub signature_algorithms: &'static [u16],
    pub delegated_credentials_algorithms: &'static [u16],
    pub alpn_protocols: &'static [&'static [u8]],
    pub certificate_compression_algorithms: &'static [u16],
    pub record_size_limit: Option<u16>,
    pub application_settings: &'static [UtlsApplicationSettings],
    pub extensions: &'static [UtlsExtension],
    pub padding_length: Option<usize>,
    pub encrypted_client_hello: Option<UtlsEchGrease>,
    /// The trust anchor IDs of a `trust_anchors` extension
    /// (draft-ietf-tls-trust-anchor-ids), sent as they are: uTLS writes the
    /// same fixed list into every hello of the profile. Empty for a profile
    /// without the extension.
    pub trust_anchor_ids: &'static [&'static [u8]],
    /// For a profile whose uTLS spec runs `ShuffleChromeTLSExtensions`, the
    /// spec's extensions in the order it lists them, before the shuffle uTLS
    /// draws anew for every hello. `extensions` then holds the order of the
    /// zero-seed draw the oracle fixtures record, and the two GREASE
    /// extensions, padding and pre_shared_key stay where the spec has them.
    /// Empty for a profile whose order is fixed.
    pub unshuffled_extensions: &'static [u16],
}

/// What a profile's ECH GREASE extension draws from, per connection.
///
/// uTLS varies two fields and holds the rest of the extension fixed, so both
/// are candidate lists rather than values: `GREASEEncryptedClientHelloExtension`
/// picks an index into each with `crypto/rand` when the extension is built.
#[derive(Clone, Copy, Debug)]
pub(crate) struct UtlsEchGrease {
    /// HPKE AEAD ids, each paired with HKDF-SHA256 — uTLS never varies the KDF.
    pub aead_ids: &'static [u16],
    /// Extension body lengths. uTLS draws a pre-encryption payload length and
    /// the AEAD tag adds 16; these are the resulting body lengths.
    pub lengths: &'static [usize],
}

/// `BoringGREASEECH`, the scheme BoringSSL — and so Chrome — uses by default,
/// on TCP for the Chrome profiles and on QUIC for ChromeParrot alike.
///
/// One cipher suite, so the AEAD really is fixed here: AES-128-GCM is what
/// Chrome always sends, not a simplification on our part.
///
/// uTLS draws the payload length from `{128, 160, 192, 224}` for every hello,
/// which is `{186, 218, 250, 282}` once the tag and the outer header are added,
/// and so does every hello here (`HelloDraws`). The oracle fixtures are made
/// one per candidate: `clienthello_shape.go -ech-payload-length` forces each
/// in turn, and the byte-exact comparisons hold a hello of each length to its
/// own fixture. The longer three push Chrome 120's hello past BoringSSL's
/// padding window, which `utls_shaping` follows as uTLS does.
pub(crate) const ECH_GREASE_BORING: UtlsEchGrease = UtlsEchGrease {
    aead_ids: &[HPKE_AEAD_AES_128_GCM],
    lengths: &[186, 218, 250, 282],
};

/// Firefox's own GREASE scheme (`u_parrots.go`).
///
/// Two cipher suites, drawn per connection, and a single payload length of 223
/// — so the length is genuinely fixed while the AEAD is genuinely a coin flip.
/// Sending AES-128-GCM every time would make a handful of connections from one
/// client conclusive: real Firefox picks ChaCha20 half the time.
pub(crate) const ECH_GREASE_FIREFOX: UtlsEchGrease = UtlsEchGrease {
    aead_ids: &[HPKE_AEAD_AES_128_GCM, HPKE_AEAD_CHACHA20_POLY1305],
    lengths: &[281],
};

pub(crate) const HPKE_AEAD_AES_128_GCM: u16 = 0x0001;
pub(crate) const HPKE_AEAD_CHACHA20_POLY1305: u16 = 0x0003;

#[derive(Clone, Copy, Debug)]
pub(crate) struct UtlsKeyShare {
    pub group: u16,
    pub key_exchange_len: usize,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct UtlsApplicationSettings {
    pub extension_type: u16,
    pub protocols: &'static [&'static [u8]],
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct UtlsExtension {
    pub extension_type: u16,
    pub payload_len: usize,
}

const GREASE: u16 = 0x0a0a;
const GREASE_SECOND: u16 = 0x1a1a;

const CHROME_133_SPEC: &[u16] = &[
    GREASE,
    0x0000,
    0x0017,
    0xff01,
    0x000a,
    0x000b,
    0x0023,
    0x0010,
    0x0005,
    0x000d,
    0x0012,
    0x0033,
    0x002d,
    0x002b,
    0x001b,
    0x44cd,
    0xfe0d,
    GREASE_SECOND,
];
const CHROME_155_SPEC: &[u16] = &[
    GREASE,
    0x0000,
    0x0017,
    0xff01,
    0x000a,
    0x000b,
    0x0023,
    0x0010,
    0x0005,
    0x000d,
    0x0012,
    0x0033,
    0x002d,
    0x002b,
    0x001b,
    0x44cd,
    0xca34,
    0xfe0d,
    GREASE_SECOND,
];

const PROFILE_0_CIPHERS: &[u16] = &[
    0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
    0x009c, 0x009d, 0x002f, 0x0035,
];
const PROFILE_0_VERSIONS: &[u16] = &[0x0a0a, 0x0304, 0x0303];
const PROFILE_0_GROUPS: &[u16] = &[0x0a0a, 0x11ec, 0x001d, 0x0017, 0x0018];
const PROFILE_0_KEY_SHARES: &[UtlsKeyShare] = &[
    UtlsKeyShare {
        group: 0x0a0a,
        key_exchange_len: 1,
    },
    UtlsKeyShare {
        group: 0x11ec,
        key_exchange_len: 1216,
    },
    UtlsKeyShare {
        group: 0x001d,
        key_exchange_len: 32,
    },
];
const PROFILE_0_SIGALGS: &[u16] = &[
    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
];
const PROFILE_0_DELEGATED_CREDENTIALS: &[u16] = &[];
const PROFILE_0_ALPN: &[&[u8]] = &[b"h2", b"http/1.1"];
const PROFILE_0_CERT_COMP: &[u16] = &[0x0002];
const PROFILE_0_APP_0_PROTOCOLS: &[&[u8]] = &[b"h2"];
const PROFILE_0_APPS: &[UtlsApplicationSettings] = &[UtlsApplicationSettings {
    extension_type: 0x44cd,
    protocols: PROFILE_0_APP_0_PROTOCOLS,
}];
const PROFILE_0_EXTENSIONS: &[UtlsExtension] = &[
    UtlsExtension {
        extension_type: GREASE,
        payload_len: 0,
    },
    UtlsExtension {
        extension_type: 0xfe0d,
        payload_len: 186,
    },
    UtlsExtension {
        extension_type: 0x002d,
        payload_len: 2,
    },
    UtlsExtension {
        extension_type: 0x44cd,
        payload_len: 5,
    },
    UtlsExtension {
        extension_type: 0x000d,
        payload_len: 18,
    },
    UtlsExtension {
        extension_type: 0x002b,
        payload_len: 7,
    },
    UtlsExtension {
        extension_type: 0x0023,
        payload_len: 0,
    },
    UtlsExtension {
        extension_type: 0x0033,
        payload_len: 1263,
    },
    UtlsExtension {
        extension_type: 0x0000,
        payload_len: 16,
    },
    UtlsExtension {
        extension_type: 0x0005,
        payload_len: 5,
    },
    UtlsExtension {
        extension_type: 0x0010,
        payload_len: 14,
    },
    UtlsExtension {
        extension_type: 0x0017,
        payload_len: 0,
    },
    UtlsExtension {
        extension_type: 0xff01,
        payload_len: 1,
    },
    UtlsExtension {
        extension_type: 0x000b,
        payload_len: 2,
    },
    UtlsExtension {
        extension_type: 0x001b,
        payload_len: 3,
    },
    UtlsExtension {
        extension_type: 0x0012,
        payload_len: 0,
    },
    UtlsExtension {
        extension_type: 0x000a,
        payload_len: 12,
    },
    UtlsExtension {
        extension_type: GREASE_SECOND,
        payload_len: 1,
    },
];
const PROFILE_0: UtlsClientHelloProfile = UtlsClientHelloProfile {
    cipher_suites: PROFILE_0_CIPHERS,
    supported_versions: PROFILE_0_VERSIONS,
    supported_groups: PROFILE_0_GROUPS,
    key_shares: PROFILE_0_KEY_SHARES,
    signature_algorithms: PROFILE_0_SIGALGS,
    delegated_credentials_algorithms: PROFILE_0_DELEGATED_CREDENTIALS,
    alpn_protocols: PROFILE_0_ALPN,
    certificate_compression_algorithms: PROFILE_0_CERT_COMP,
    record_size_limit: None,
    application_settings: PROFILE_0_APPS,
    extensions: PROFILE_0_EXTENSIONS,
    padding_length: None,
    encrypted_client_hello: Some(ECH_GREASE_BORING),
    trust_anchor_ids: &[],
    unshuffled_extensions: CHROME_133_SPEC,
};

const PROFILE_1_CIPHERS: &[u16] = &[
    0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009, 0xc013,
    0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
];
const PROFILE_1_VERSIONS: &[u16] = &[0x0304, 0x0303];
const PROFILE_1_GROUPS: &[u16] = &[0x11ec, 0x001d, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101];
const PROFILE_1_KEY_SHARES: &[UtlsKeyShare] = &[
    UtlsKeyShare {
        group: 0x11ec,
        key_exchange_len: 1216,
    },
    UtlsKeyShare {
        group: 0x001d,
        key_exchange_len: 32,
    },
    UtlsKeyShare {
        group: 0x0017,
        key_exchange_len: 65,
    },
];
const PROFILE_1_SIGALGS: &[u16] = &[
    0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201,
];
const PROFILE_1_DELEGATED_CREDENTIALS: &[u16] = &[0x0403, 0x0503, 0x0603, 0x0203];
const PROFILE_1_ALPN: &[&[u8]] = &[b"h2", b"http/1.1"];
const PROFILE_1_CERT_COMP: &[u16] = &[0x0001, 0x0002, 0x0003];
const PROFILE_1_APPS: &[UtlsApplicationSettings] = &[];
const PROFILE_1_EXTENSIONS: &[UtlsExtension] = &[
    UtlsExtension {
        extension_type: 0x0000,
        payload_len: 16,
    },
    UtlsExtension {
        extension_type: 0x0017,
        payload_len: 0,
    },
    UtlsExtension {
        extension_type: 0xff01,
        payload_len: 1,
    },
    UtlsExtension {
        extension_type: 0x000a,
        payload_len: 16,
    },
    UtlsExtension {
        extension_type: 0x000b,
        payload_len: 2,
    },
    UtlsExtension {
        extension_type: 0x0010,
        payload_len: 14,
    },
    UtlsExtension {
        extension_type: 0x0005,
        payload_len: 5,
    },
    UtlsExtension {
        extension_type: 0x0022,
        payload_len: 10,
    },
    UtlsExtension {
        extension_type: 0x0012,
        payload_len: 0,
    },
    UtlsExtension {
        extension_type: 0x0033,
        payload_len: 1327,
    },
    UtlsExtension {
        extension_type: 0x002b,
        payload_len: 5,
    },
    UtlsExtension {
        extension_type: 0x000d,
        payload_len: 24,
    },
    UtlsExtension {
        extension_type: 0x001c,
        payload_len: 2,
    },
    UtlsExtension {
        extension_type: 0x001b,
        payload_len: 7,
    },
    UtlsExtension {
        extension_type: 0xfe0d,
        payload_len: 281,
    },
];
const PROFILE_1: UtlsClientHelloProfile = UtlsClientHelloProfile {
    cipher_suites: PROFILE_1_CIPHERS,
    supported_versions: PROFILE_1_VERSIONS,
    supported_groups: PROFILE_1_GROUPS,
    key_shares: PROFILE_1_KEY_SHARES,
    signature_algorithms: PROFILE_1_SIGALGS,
    delegated_credentials_algorithms: PROFILE_1_DELEGATED_CREDENTIALS,
    alpn_protocols: PROFILE_1_ALPN,
    certificate_compression_algorithms: PROFILE_1_CERT_COMP,
    record_size_limit: Some(0x4001),
    application_settings: PROFILE_1_APPS,
    extensions: PROFILE_1_EXTENSIONS,
    padding_length: None,
    encrypted_client_hello: Some(ECH_GREASE_FIREFOX),
    trust_anchor_ids: &[],
    unshuffled_extensions: &[],
};

const PROFILE_2_CIPHERS: &[u16] = &[
    0x0a0a, 0x1302, 0x1303, 0x1301, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a, 0xc009,
    0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a,
];
const PROFILE_2_VERSIONS: &[u16] = &[0x0a0a, 0x0304, 0x0303];
const PROFILE_2_GROUPS: &[u16] = &[0x0a0a, 0x11ec, 0x001d, 0x0017, 0x0018, 0x0019];
const PROFILE_2_KEY_SHARES: &[UtlsKeyShare] = &[
    UtlsKeyShare {
        group: 0x0a0a,
        key_exchange_len: 1,
    },
    UtlsKeyShare {
        group: 0x11ec,
        key_exchange_len: 1216,
    },
    UtlsKeyShare {
        group: 0x001d,
        key_exchange_len: 32,
    },
];
const PROFILE_2_SIGALGS: &[u16] = &[
    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
];
const PROFILE_2_DELEGATED_CREDENTIALS: &[u16] = &[];
const PROFILE_2_ALPN: &[&[u8]] = &[b"h2", b"http/1.1"];
const PROFILE_2_CERT_COMP: &[u16] = &[0x0001];
const PROFILE_2_APPS: &[UtlsApplicationSettings] = &[];
const PROFILE_2_EXTENSIONS: &[UtlsExtension] = &[
    UtlsExtension {
        extension_type: GREASE,
        payload_len: 0,
    },
    UtlsExtension {
        extension_type: 0x0000,
        payload_len: 16,
    },
    UtlsExtension {
        extension_type: 0x0017,
        payload_len: 0,
    },
    UtlsExtension {
        extension_type: 0xff01,
        payload_len: 1,
    },
    UtlsExtension {
        extension_type: 0x000a,
        payload_len: 14,
    },
    UtlsExtension {
        extension_type: 0x000b,
        payload_len: 2,
    },
    UtlsExtension {
        extension_type: 0x0010,
        payload_len: 14,
    },
    UtlsExtension {
        extension_type: 0x0005,
        payload_len: 5,
    },
    UtlsExtension {
        extension_type: 0x000d,
        payload_len: 22,
    },
    UtlsExtension {
        extension_type: 0x0012,
        payload_len: 0,
    },
    UtlsExtension {
        extension_type: 0x0033,
        payload_len: 1263,
    },
    UtlsExtension {
        extension_type: 0x002d,
        payload_len: 2,
    },
    UtlsExtension {
        extension_type: 0x002b,
        payload_len: 7,
    },
    UtlsExtension {
        extension_type: 0x001b,
        payload_len: 3,
    },
    UtlsExtension {
        extension_type: GREASE_SECOND,
        payload_len: 1,
    },
];
const PROFILE_2: UtlsClientHelloProfile = UtlsClientHelloProfile {
    cipher_suites: PROFILE_2_CIPHERS,
    supported_versions: PROFILE_2_VERSIONS,
    supported_groups: PROFILE_2_GROUPS,
    key_shares: PROFILE_2_KEY_SHARES,
    signature_algorithms: PROFILE_2_SIGALGS,
    delegated_credentials_algorithms: PROFILE_2_DELEGATED_CREDENTIALS,
    alpn_protocols: PROFILE_2_ALPN,
    certificate_compression_algorithms: PROFILE_2_CERT_COMP,
    record_size_limit: None,
    application_settings: PROFILE_2_APPS,
    extensions: PROFILE_2_EXTENSIONS,
    padding_length: None,
    encrypted_client_hello: None,
    trust_anchor_ids: &[],
    unshuffled_extensions: &[],
};

const PROFILE_3_CIPHERS: &[u16] = &[
    0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc024, 0xc023,
    0xc00a, 0xc009, 0xc028, 0xc027, 0xc014, 0xc013, 0x009d, 0x009c, 0x003d, 0x003c, 0x0035, 0x002f,
    0xc008, 0xc012, 0x000a,
];
const PROFILE_3_VERSIONS: &[u16] = &[0x0a0a, 0x0304, 0x0303, 0x0302, 0x0301];
const PROFILE_3_GROUPS: &[u16] = &[0x0a0a, 0x001d, 0x0017, 0x0018, 0x0019];
const PROFILE_3_KEY_SHARES: &[UtlsKeyShare] = &[
    UtlsKeyShare {
        group: 0x0a0a,
        key_exchange_len: 1,
    },
    UtlsKeyShare {
        group: 0x001d,
        key_exchange_len: 32,
    },
];
const PROFILE_3_SIGALGS: &[u16] = &[
    0x0403, 0x0804, 0x0401, 0x0503, 0x0203, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
];
const PROFILE_3_DELEGATED_CREDENTIALS: &[u16] = &[];
const PROFILE_3_ALPN: &[&[u8]] = &[b"h2", b"http/1.1"];
const PROFILE_3_CERT_COMP: &[u16] = &[];
const PROFILE_3_APPS: &[UtlsApplicationSettings] = &[];
const PROFILE_3_EXTENSIONS: &[UtlsExtension] = &[
    UtlsExtension {
        extension_type: GREASE,
        payload_len: 0,
    },
    UtlsExtension {
        extension_type: 0x0000,
        payload_len: 16,
    },
    UtlsExtension {
        extension_type: 0x0017,
        payload_len: 0,
    },
    UtlsExtension {
        extension_type: 0xff01,
        payload_len: 1,
    },
    UtlsExtension {
        extension_type: 0x000a,
        payload_len: 12,
    },
    UtlsExtension {
        extension_type: 0x000b,
        payload_len: 2,
    },
    UtlsExtension {
        extension_type: 0x0010,
        payload_len: 14,
    },
    UtlsExtension {
        extension_type: 0x0005,
        payload_len: 5,
    },
    UtlsExtension {
        extension_type: 0x000d,
        payload_len: 24,
    },
    UtlsExtension {
        extension_type: 0x0012,
        payload_len: 0,
    },
    UtlsExtension {
        extension_type: 0x0033,
        payload_len: 43,
    },
    UtlsExtension {
        extension_type: 0x002d,
        payload_len: 2,
    },
    UtlsExtension {
        extension_type: 0x002b,
        payload_len: 11,
    },
    UtlsExtension {
        extension_type: GREASE_SECOND,
        payload_len: 1,
    },
    UtlsExtension {
        extension_type: 0x0015,
        payload_len: 190,
    },
];
const PROFILE_3: UtlsClientHelloProfile = UtlsClientHelloProfile {
    cipher_suites: PROFILE_3_CIPHERS,
    supported_versions: PROFILE_3_VERSIONS,
    supported_groups: PROFILE_3_GROUPS,
    key_shares: PROFILE_3_KEY_SHARES,
    signature_algorithms: PROFILE_3_SIGALGS,
    delegated_credentials_algorithms: PROFILE_3_DELEGATED_CREDENTIALS,
    alpn_protocols: PROFILE_3_ALPN,
    certificate_compression_algorithms: PROFILE_3_CERT_COMP,
    record_size_limit: None,
    application_settings: PROFILE_3_APPS,
    extensions: PROFILE_3_EXTENSIONS,
    padding_length: Some(190),
    encrypted_client_hello: None,
    trust_anchor_ids: &[],
    unshuffled_extensions: &[],
};

const PROFILE_4_CIPHERS: &[u16] = &[
    0xc02b, 0xc02c, 0xcca9, 0xc02f, 0xc030, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
];
const PROFILE_4_VERSIONS: &[u16] = &[];
const PROFILE_4_GROUPS: &[u16] = &[0x001d, 0x0017, 0x0018];
const PROFILE_4_KEY_SHARES: &[UtlsKeyShare] = &[];
const PROFILE_4_SIGALGS: &[u16] = &[
    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
];
const PROFILE_4_DELEGATED_CREDENTIALS: &[u16] = &[];
const PROFILE_4_ALPN: &[&[u8]] = &[];
const PROFILE_4_CERT_COMP: &[u16] = &[];
const PROFILE_4_APPS: &[UtlsApplicationSettings] = &[];
const PROFILE_4_EXTENSIONS: &[UtlsExtension] = &[
    UtlsExtension {
        extension_type: 0x0000,
        payload_len: 16,
    },
    UtlsExtension {
        extension_type: 0x0017,
        payload_len: 0,
    },
    UtlsExtension {
        extension_type: 0xff01,
        payload_len: 1,
    },
    UtlsExtension {
        extension_type: 0x000a,
        payload_len: 8,
    },
    UtlsExtension {
        extension_type: 0x000b,
        payload_len: 2,
    },
    UtlsExtension {
        extension_type: 0x0005,
        payload_len: 5,
    },
    UtlsExtension {
        extension_type: 0x000d,
        payload_len: 20,
    },
];
const PROFILE_4: UtlsClientHelloProfile = UtlsClientHelloProfile {
    cipher_suites: PROFILE_4_CIPHERS,
    supported_versions: PROFILE_4_VERSIONS,
    supported_groups: PROFILE_4_GROUPS,
    key_shares: PROFILE_4_KEY_SHARES,
    signature_algorithms: PROFILE_4_SIGALGS,
    delegated_credentials_algorithms: PROFILE_4_DELEGATED_CREDENTIALS,
    alpn_protocols: PROFILE_4_ALPN,
    certificate_compression_algorithms: PROFILE_4_CERT_COMP,
    record_size_limit: None,
    application_settings: PROFILE_4_APPS,
    extensions: PROFILE_4_EXTENSIONS,
    padding_length: None,
    encrypted_client_hello: None,
    trust_anchor_ids: &[],
    unshuffled_extensions: &[],
};

const PROFILE_5_CIPHERS: &[u16] = &[
    0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
    0x009c, 0x009d, 0x002f, 0x0035,
];
const PROFILE_5_VERSIONS: &[u16] = &[0x0a0a, 0x0304, 0x0303, 0x0302, 0x0301];
const PROFILE_5_GROUPS: &[u16] = &[0x0a0a, 0x001d, 0x0017, 0x0018];
const PROFILE_5_KEY_SHARES: &[UtlsKeyShare] = &[
    UtlsKeyShare {
        group: 0x0a0a,
        key_exchange_len: 1,
    },
    UtlsKeyShare {
        group: 0x001d,
        key_exchange_len: 32,
    },
];
const PROFILE_5_SIGALGS: &[u16] = &[
    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
];
const PROFILE_5_DELEGATED_CREDENTIALS: &[u16] = &[];
const PROFILE_5_ALPN: &[&[u8]] = &[b"h2", b"http/1.1"];
const PROFILE_5_CERT_COMP: &[u16] = &[0x0002];
const PROFILE_5_APPS: &[UtlsApplicationSettings] = &[];
const PROFILE_5_EXTENSIONS: &[UtlsExtension] = &[
    UtlsExtension {
        extension_type: GREASE,
        payload_len: 0,
    },
    UtlsExtension {
        extension_type: 0x0000,
        payload_len: 16,
    },
    UtlsExtension {
        extension_type: 0x0017,
        payload_len: 0,
    },
    UtlsExtension {
        extension_type: 0xff01,
        payload_len: 1,
    },
    UtlsExtension {
        extension_type: 0x000a,
        payload_len: 10,
    },
    UtlsExtension {
        extension_type: 0x000b,
        payload_len: 2,
    },
    UtlsExtension {
        extension_type: 0x0023,
        payload_len: 0,
    },
    UtlsExtension {
        extension_type: 0x0010,
        payload_len: 14,
    },
    UtlsExtension {
        extension_type: 0x0005,
        payload_len: 5,
    },
    UtlsExtension {
        extension_type: 0x000d,
        payload_len: 18,
    },
    UtlsExtension {
        extension_type: 0x0012,
        payload_len: 0,
    },
    UtlsExtension {
        extension_type: 0x0033,
        payload_len: 43,
    },
    UtlsExtension {
        extension_type: 0x002d,
        payload_len: 2,
    },
    UtlsExtension {
        extension_type: 0x002b,
        payload_len: 11,
    },
    UtlsExtension {
        extension_type: 0x001b,
        payload_len: 3,
    },
    UtlsExtension {
        extension_type: GREASE_SECOND,
        payload_len: 1,
    },
    UtlsExtension {
        extension_type: 0x0015,
        payload_len: 209,
    },
];
const PROFILE_5: UtlsClientHelloProfile = UtlsClientHelloProfile {
    cipher_suites: PROFILE_5_CIPHERS,
    supported_versions: PROFILE_5_VERSIONS,
    supported_groups: PROFILE_5_GROUPS,
    key_shares: PROFILE_5_KEY_SHARES,
    signature_algorithms: PROFILE_5_SIGALGS,
    delegated_credentials_algorithms: PROFILE_5_DELEGATED_CREDENTIALS,
    alpn_protocols: PROFILE_5_ALPN,
    certificate_compression_algorithms: PROFILE_5_CERT_COMP,
    record_size_limit: None,
    application_settings: PROFILE_5_APPS,
    extensions: PROFILE_5_EXTENSIONS,
    padding_length: Some(209),
    encrypted_client_hello: None,
    trust_anchor_ids: &[],
    unshuffled_extensions: &[],
};

const PROFILE_7_CIPHERS: &[u16] = &[
    0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
    0x009c, 0x009d, 0x002f, 0x0035,
];
const PROFILE_7_VERSIONS: &[u16] = &[0x0a0a, 0x0304, 0x0303, 0x0302, 0x0301];
const PROFILE_7_GROUPS: &[u16] = &[0x0a0a, 0x001d, 0x0017, 0x0018];
const PROFILE_7_KEY_SHARES: &[UtlsKeyShare] = &[
    UtlsKeyShare {
        group: 0x0a0a,
        key_exchange_len: 1,
    },
    UtlsKeyShare {
        group: 0x001d,
        key_exchange_len: 32,
    },
];
const PROFILE_7_SIGALGS: &[u16] = &[
    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
];
const PROFILE_7_DELEGATED_CREDENTIALS: &[u16] = &[];
const PROFILE_7_ALPN: &[&[u8]] = &[b"h2", b"http/1.1"];
const PROFILE_7_CERT_COMP: &[u16] = &[0x0002];
const PROFILE_7_APP_0_PROTOCOLS: &[&[u8]] = &[b"h2"];
const PROFILE_7_APPS: &[UtlsApplicationSettings] = &[UtlsApplicationSettings {
    extension_type: 0x4469,
    protocols: PROFILE_7_APP_0_PROTOCOLS,
}];
const PROFILE_7_EXTENSIONS: &[UtlsExtension] = &[
    UtlsExtension {
        extension_type: GREASE,
        payload_len: 0,
    },
    UtlsExtension {
        extension_type: 0x0000,
        payload_len: 16,
    },
    UtlsExtension {
        extension_type: 0x0017,
        payload_len: 0,
    },
    UtlsExtension {
        extension_type: 0xff01,
        payload_len: 1,
    },
    UtlsExtension {
        extension_type: 0x000a,
        payload_len: 10,
    },
    UtlsExtension {
        extension_type: 0x000b,
        payload_len: 2,
    },
    UtlsExtension {
        extension_type: 0x0023,
        payload_len: 0,
    },
    UtlsExtension {
        extension_type: 0x0010,
        payload_len: 14,
    },
    UtlsExtension {
        extension_type: 0x0005,
        payload_len: 5,
    },
    UtlsExtension {
        extension_type: 0x000d,
        payload_len: 18,
    },
    UtlsExtension {
        extension_type: 0x0012,
        payload_len: 0,
    },
    UtlsExtension {
        extension_type: 0x0033,
        payload_len: 43,
    },
    UtlsExtension {
        extension_type: 0x002d,
        payload_len: 2,
    },
    UtlsExtension {
        extension_type: 0x002b,
        payload_len: 11,
    },
    UtlsExtension {
        extension_type: 0x001b,
        payload_len: 3,
    },
    UtlsExtension {
        extension_type: 0x4469,
        payload_len: 5,
    },
    UtlsExtension {
        extension_type: GREASE_SECOND,
        payload_len: 1,
    },
    UtlsExtension {
        extension_type: 0x0015,
        payload_len: 200,
    },
];
const PROFILE_7: UtlsClientHelloProfile = UtlsClientHelloProfile {
    cipher_suites: PROFILE_7_CIPHERS,
    supported_versions: PROFILE_7_VERSIONS,
    supported_groups: PROFILE_7_GROUPS,
    key_shares: PROFILE_7_KEY_SHARES,
    signature_algorithms: PROFILE_7_SIGALGS,
    delegated_credentials_algorithms: PROFILE_7_DELEGATED_CREDENTIALS,
    alpn_protocols: PROFILE_7_ALPN,
    certificate_compression_algorithms: PROFILE_7_CERT_COMP,
    record_size_limit: None,
    application_settings: PROFILE_7_APPS,
    extensions: PROFILE_7_EXTENSIONS,
    padding_length: Some(200),
    encrypted_client_hello: None,
    trust_anchor_ids: &[],
    unshuffled_extensions: &[],
};

const PROFILE_44_SIGALGS: &[u16] = &[
    GREASE, 0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
];
const PROFILE_44_TRUST_ANCHORS: &[&[u8]] = &[
    &[0x82, 0xdf, 0x13, 0x02, 0x01],
    &[0x82, 0xdf, 0x13, 0x02, 0x06],
    &[0x82, 0xdf, 0x13, 0x02, 0x0d],
    &[0x82, 0xdf, 0x13, 0x02, 0x0e],
    &[0x82, 0xdf, 0x13, 0x02, 0x0f],
    &[0x82, 0xdf, 0x13, 0x02, 0x12],
    &[0x82, 0xdf, 0x13, 0x02, 0x13],
    &[0x82, 0xdf, 0x13, 0x02, 0x14],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x07],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x08],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x09],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0a],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0b],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0c],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0d],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x12],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x13],
    &[0xd6, 0x79, 0x09, 0x01],
    &[0xd6, 0x79, 0x09, 0x04],
    &[0xd6, 0x79, 0x09, 0x05],
    &[0xd6, 0x79, 0x09, 0x06],
    &[0xd6, 0x79, 0x09, 0x07],
    &[0xd6, 0x79, 0x09, 0x08],
    &[0xd6, 0x79, 0x09, 0x0a],
    &[0xd6, 0x79, 0x09, 0x0b],
    &[0xd6, 0x79, 0x09, 0x0c],
    &[0xd6, 0x79, 0x09, 0x0d],
    &[0xd6, 0x79, 0x09, 0x0f],
];
const PROFILE_44_EXTENSIONS: &[UtlsExtension] = &[
    UtlsExtension {
        extension_type: GREASE,
        payload_len: 0,
    },
    UtlsExtension {
        extension_type: 0x002b,
        payload_len: 7,
    },
    UtlsExtension {
        extension_type: 0x0005,
        payload_len: 5,
    },
    UtlsExtension {
        extension_type: 0x0023,
        payload_len: 0,
    },
    UtlsExtension {
        extension_type: 0xff01,
        payload_len: 1,
    },
    UtlsExtension {
        extension_type: 0x0012,
        payload_len: 0,
    },
    UtlsExtension {
        extension_type: 0x001b,
        payload_len: 3,
    },
    UtlsExtension {
        extension_type: 0xca34,
        payload_len: 186,
    },
    UtlsExtension {
        extension_type: 0x002d,
        payload_len: 2,
    },
    UtlsExtension {
        extension_type: 0x0000,
        payload_len: 16,
    },
    UtlsExtension {
        extension_type: 0x000d,
        payload_len: 26,
    },
    UtlsExtension {
        extension_type: 0x0010,
        payload_len: 14,
    },
    UtlsExtension {
        extension_type: 0x0017,
        payload_len: 0,
    },
    UtlsExtension {
        extension_type: 0xfe0d,
        payload_len: 186,
    },
    UtlsExtension {
        extension_type: 0x000b,
        payload_len: 2,
    },
    UtlsExtension {
        extension_type: 0x44cd,
        payload_len: 5,
    },
    UtlsExtension {
        extension_type: 0x0033,
        payload_len: 1263,
    },
    UtlsExtension {
        extension_type: 0x000a,
        payload_len: 12,
    },
    UtlsExtension {
        extension_type: GREASE_SECOND,
        payload_len: 1,
    },
];
const PROFILE_44: UtlsClientHelloProfile = UtlsClientHelloProfile {
    signature_algorithms: PROFILE_44_SIGALGS,
    extensions: PROFILE_44_EXTENSIONS,
    trust_anchor_ids: PROFILE_44_TRUST_ANCHORS,
    unshuffled_extensions: CHROME_155_SPEC,
    ..PROFILE_0
};

pub(super) fn named(name: &str) -> Option<&'static UtlsClientHelloProfile> {
    Some(match name {
        ""
        | "chrome"
        | "chrome_psk"
        | "chrome_psk_shuffle"
        | "chrome_padding_psk_shuffle"
        | "chrome_pq"
        | "chrome_pq_psk" => &PROFILE_44,
        "firefox" => &PROFILE_1,
        "safari" => &PROFILE_2,
        "ios" => &PROFILE_3,
        "android" => &PROFILE_4,
        "edge" => &PROFILE_5,
        "qq" => &PROFILE_7,
        _ => return None,
    })
}
