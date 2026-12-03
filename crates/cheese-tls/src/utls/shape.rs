// SPDX-License-Identifier: MPL-2.0
// Adapted from aimalygin/xray-rust, commit 19145fb60105d99afa363a6e5012a63a156bd527.

//! Builds a rustls ClientHello plan from a uTLS preset.

use aws_lc_rs::{
    agreement,
    rand::{SecureRandom, SystemRandom},
};
use rustls::{
    CertificateCompressionAlgorithm, CipherSuite, Error as RustlsError, NamedGroup,
    ProtocolVersion,
    client::{
        ClientHelloAdvertisedCipherSuites, ClientHelloAdvertisedSupportedGroups,
        ClientHelloAdvertisedSupportedVersions, ClientHelloAlpnProtocols,
        ClientHelloCertificateCompressionAlgorithms, ClientHelloContext, ClientHelloExactExtension,
        ClientHelloExactExtensions, ClientHelloExtensionOrder, ClientHelloExtensionPlan,
        ClientHelloForcedExtensions, ClientHelloGreaseExtension, ClientHelloGreasePlan,
        ClientHelloKeySharePlan, ClientHelloPaddingPlan, ClientHelloPlan, ClientHelloRawExtension,
        ClientHelloRawExtensions, ClientHelloRawKeyShare, ClientHelloRawKeyShares,
        ClientHelloSupportedGroups, ClientHelloSupportedVersions,
    },
};

use super::profiles::{UtlsClientHelloProfile, UtlsEchGrease};

const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_STATUS_REQUEST: u16 = 0x0005;
const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const EXT_EC_POINT_FORMATS: u16 = 0x000b;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXT_ALPN: u16 = 0x0010;
const EXT_SIGNED_CERTIFICATE_TIMESTAMP: u16 = 0x0012;
const EXT_PADDING: u16 = 0x0015;
const EXT_PRE_SHARED_KEY: u16 = 0x0029;
const EXT_COOKIE: u16 = 0x002c;
const EXT_EXTENDED_MASTER_SECRET: u16 = 0x0017;
const EXT_CERTIFICATE_COMPRESSION: u16 = 0x001b;
const EXT_RECORD_SIZE_LIMIT: u16 = 0x001c;
const EXT_DELEGATED_CREDENTIALS: u16 = 0x0022;
const EXT_SESSION_TICKET: u16 = 0x0023;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 0x002d;
const EXT_KEY_SHARE: u16 = 0x0033;
const EXT_ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;
/// `trust_anchors`, draft-ietf-tls-trust-anchor-ids (uTLS's
/// `utlsExtensionTrustAnchors`).
const EXT_TRUST_ANCHORS: u16 = 0xca34;
const EXT_RENEGOTIATION_INFO: u16 = 0xff01;
const GROUP_X25519: u16 = 0x001d;
const GROUP_SECP256R1: u16 = 0x0017;
const GROUP_SECP384R1: u16 = 0x0018;
const GROUP_X25519_MLKEM768: u16 = 0x11ec;
const GROUP_X25519_MLKEM768_DRAFT: u16 = 0x6399;
const TLS_VERSION_1_3: u16 = 0x0304;
/// Length of the `enc` field in an ECH GREASE outer hello: uTLS sets its HPKE
/// KEM to `DHKEM_X25519_HKDF_SHA256`, whose encapsulated key is an X25519
/// public key.
const ENCAPSULATED_KEY_LEN: usize = 32;
const ZLIB_CERTIFICATE_COMPRESSION: u16 = 0x0001;
const BROTLI_CERTIFICATE_COMPRESSION: u16 = 0x0002;
const ZSTD_CERTIFICATE_COMPRESSION: u16 = 0x0003;
const STRUCTURED_OPTIONAL_EXTENSIONS: &[u16] = &[
    EXT_SERVER_NAME,
    EXT_STATUS_REQUEST,
    EXT_SUPPORTED_GROUPS,
    EXT_EC_POINT_FORMATS,
    EXT_ALPN,
    EXT_EXTENDED_MASTER_SECRET,
    EXT_CERTIFICATE_COMPRESSION,
    EXT_SESSION_TICKET,
    EXT_PSK_KEY_EXCHANGE_MODES,
    EXT_RENEGOTIATION_INFO,
];

/// BoringSSL's GREASE slots, as uTLS numbers its per-hello seeds
/// (`ssl_grease_cipher` … `ssl_grease_signature_algorithm`).
const GREASE_SEEDS: usize = 8;
const GREASE_CIPHER: usize = 0;
const GREASE_GROUP: usize = 1;
const GREASE_EXTENSION1: usize = 2;
const GREASE_EXTENSION2: usize = 3;
const GREASE_VERSION: usize = 4;
const GREASE_SIGNATURE_ALGORITHM: usize = 7;

/// What uTLS draws anew for every hello of a profile: the GREASE value of
/// each slot, the cipher suite and payload length of a GREASE ECH extension,
/// and for a Chrome profile whose spec runs `ShuffleChromeTLSExtensions`, the
/// extension order.
///
/// One draw serves the whole hello, a HelloRetryRequest's second flight
/// included, since the plan it shapes is built once per connection.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct HelloDraws {
    grease: [u16; GREASE_SEEDS],
    order: Option<Vec<u16>>,
    ech: Option<EchDraw>,
    /// Where a HelloRetryRequest's cookie goes, as a fraction of the places
    /// uTLS allows (`cookie_place`).
    cookie: u32,
}

/// The cipher suite and payload length a GREASE ECH extension takes:
/// `GREASEEncryptedClientHelloExtension.init` picks an index into each of its
/// candidate lists with `rand.Int(rand.Reader, len)` (`u_ech.go`), once per
/// extension and so once per hello, a HelloRetryRequest reusing it.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct EchDraw {
    aead_id: u16,
    length: usize,
}

impl EchDraw {
    pub(crate) fn draw(grease: &UtlsEchGrease) -> Result<Self, RustlsError> {
        Ok(Self {
            aead_id: draw_candidate(grease.aead_ids, "encrypted_client_hello AEAD")?,
            length: draw_candidate(grease.lengths, "encrypted_client_hello length")?,
        })
    }
}

impl HelloDraws {
    /// Fresh draws for one connection, as uTLS's `ApplyPreset` reads its
    /// GREASE seeds from `crypto/rand` and `ShuffleChromeTLSExtensions` its
    /// seed from `crypto/rand.Int`.
    pub(crate) fn draw(profile: &UtlsClientHelloProfile) -> Result<Self, RustlsError> {
        let mut seeds = [0; 2 * GREASE_SEEDS];
        fill_random(&mut seeds, "GREASE")?;
        let shuffle_seed = if profile.unshuffled_extensions.is_empty() {
            None
        } else {
            Some({
                let mut bytes = [0; 8];
                fill_random(&mut bytes, "the extension order")?;
                u64::from_le_bytes(bytes)
            })
        };
        let ech = profile
            .encrypted_client_hello
            .as_ref()
            .map(EchDraw::draw)
            .transpose()?;
        let mut cookie = [0; 4];
        fill_random(&mut cookie, "the cookie's place")?;
        Ok(Self {
            cookie: u32::from_le_bytes(cookie),
            ..Self::from_seeds(profile, seeds, shuffle_seed, ech)
        })
    }

    /// The draws uTLS makes from `seeds`, its sixteen bytes of GREASE seeds,
    /// `shuffle_seed`, the extension shuffle's seed, for a profile that
    /// shuffles, and `ech`, its GREASE ECH extension's picks.
    fn from_seeds(
        profile: &UtlsClientHelloProfile,
        seeds: [u8; 2 * GREASE_SEEDS],
        shuffle_seed: Option<u64>,
        ech: Option<EchDraw>,
    ) -> Self {
        let mut seed = [0u16; GREASE_SEEDS];
        for (slot, bytes) in seed.iter_mut().zip(seeds.as_chunks::<2>().0) {
            *slot = u16::from_le_bytes(*bytes);
        }
        // The two GREASE extensions of one hello must differ.
        if boring_grease(seed[GREASE_EXTENSION1]) == boring_grease(seed[GREASE_EXTENSION2]) {
            seed[GREASE_EXTENSION2] ^= 0x1010;
        }
        let order = shuffle_seed
            .filter(|_| !profile.unshuffled_extensions.is_empty())
            .map(|seed| chrome_shuffled_extensions(profile, seed));
        Self {
            grease: seed.map(boring_grease),
            order,
            ech,
            cookie: 0,
        }
    }

    fn grease(&self, slot: usize) -> u16 {
        self.grease[slot]
    }

    /// The place among `extensions` uTLS's `p.Intn(extensions - 2)` gives a
    /// HelloRetryRequest's cookie: evenly over all but the last two.
    fn cookie_place(&self, extensions: usize) -> usize {
        let places = extensions.saturating_sub(2) as u64;
        ((u64::from(self.cookie) * places) >> 32) as usize
    }

    /// The profile's extension types in this hello's order, GREASE
    /// extensions included.
    fn extension_types(&self, profile: &UtlsClientHelloProfile) -> Vec<u16> {
        match &self.order {
            Some(order) => order.clone(),
            None => profile
                .extensions
                .iter()
                .map(|extension| extension.extension_type)
                .collect(),
        }
    }

    /// `values` with every GREASE value replaced by `slot`'s.
    fn regrease(&self, values: &[u16], slot: usize) -> Vec<u16> {
        values
            .iter()
            .map(|value| {
                if is_grease_value(*value) {
                    self.grease(slot)
                } else {
                    *value
                }
            })
            .collect()
    }
}

/// `getBoringGREASEValue`: `0x?a?a` from the high nibble of the seed's low
/// byte.
fn boring_grease(seed: u16) -> u16 {
    let value = (seed & 0xf0) | 0x0a;
    value | (value << 8)
}

/// `ShuffleChromeTLSExtensions` on the profile's spec order with `seed`: Go's
/// `rand.New(rand.NewSource(seed)).Shuffle`, skipping every swap that would
/// move a GREASE, padding or pre_shared_key extension, and then the
/// extensions this hello does not carry (padding a long hello leaves out,
/// pre_shared_key without a ticket).
fn chrome_shuffled_extensions(profile: &UtlsClientHelloProfile, seed: u64) -> Vec<u16> {
    let mut order = chrome_shuffle(profile.unshuffled_extensions, seed);
    order.retain(|extension_type| profile_has_extension(profile, *extension_type));
    order
}

fn chrome_shuffle(spec: &[u16], seed: u64) -> Vec<u16> {
    let mut order = spec.to_vec();
    let mut rng = fastrand::Rng::with_seed(seed);
    for i in (1..order.len()).rev() {
        let j = rng.usize(..=i);
        if !stays_in_place(order[i]) && !stays_in_place(order[j]) {
            order.swap(i, j);
        }
    }
    order
}

/// The extensions `ShuffleChromeTLSExtensions` never moves.
fn stays_in_place(extension_type: u16) -> bool {
    is_grease_value(extension_type)
        || extension_type == EXT_PADDING
        || extension_type == EXT_PRE_SHARED_KEY
}

fn fill_random(bytes: &mut [u8], what: &str) -> Result<(), RustlsError> {
    SystemRandom::new()
        .fill(bytes)
        .map_err(|error| RustlsError::General(format!("{what} needs randomness: {error}")))
}

/// The plan for one hello of `profile`, with `draws` as this connection's
/// draws and `alpn_override`, when given, as the ALPN list Xray's
/// `WebsocketHandshakeContext` forces on an already shaped hello.
pub(crate) fn apply_utls_profile(
    mut plan: ClientHelloPlan,
    profile: &'static UtlsClientHelloProfile,
    context: ClientHelloContext<'_>,
    draws: &HelloDraws,
    alpn_override: Option<&[Vec<u8>]>,
) -> Result<ClientHelloPlan, RustlsError> {
    let versions = context
        .versions
        .iter()
        .map(|version| version.version)
        .collect::<Vec<_>>();
    let tls13 = versions.contains(&ProtocolVersion::TLSv1_3);
    let supported_versions = ClientHelloSupportedVersions::try_from(versions)?;
    let cipher_suites = advertised_cipher_suites(profile, context, supported_versions.as_slice())?;
    let advertised_versions = (!profile.supported_versions.is_empty())
        .then(|| advertised_supported_versions(profile, draws, supported_versions.as_slice()))
        .transpose()?;
    plan = plan
        .with_advertised_cipher_suites(cipher_suites)
        .with_supported_versions(supported_versions);

    if let Some(advertised_versions) = advertised_versions {
        plan = plan.with_advertised_supported_versions(advertised_versions);
    }
    if !profile.supported_groups.is_empty() {
        plan = plan.with_supported_groups(supported_groups(profile, context)?);
        plan = plan.with_advertised_supported_groups(advertised_supported_groups(profile, draws)?);
    }
    if tls13 {
        if !profile.key_shares.is_empty() {
            plan = plan.with_key_share_plan(key_share_plan(profile)?);
        }
        if let Some(raw_key_shares) = raw_key_shares(profile, draws)? {
            plan = plan.with_raw_key_shares(raw_key_shares);
        }
    }
    if !profile.alpn_protocols.is_empty() {
        plan = plan.with_alpn_protocols(alpn_protocols(profile)?);
    }
    if tls13 && profile_has_supported_certificate_compression(profile) {
        plan = plan.with_certificate_compression_algorithms(certificate_compression(profile)?);
    }

    // Xray's override appends ALPN to a profile that has none.
    let appended_alpn = alpn_override.is_some() && !profile_has_extension(profile, EXT_ALPN);
    let extensions = planned_extensions(profile, draws, appended_alpn);
    let forced_extensions = forced_extensions(profile);
    let extension_plan = extension_plan(profile, appended_alpn)?;
    let (exact_extensions, raw_extensions) = extension_payloads(profile, draws)?;

    plan = plan
        .with_forced_extensions(forced_extensions)
        .with_extensions(extension_plan)
        .with_extension_order(extension_order(profile, &extensions)?);

    if let Some(exact_extensions) = exact_extensions {
        plan = plan.with_exact_extensions(exact_extensions);
    }
    if let Some(raw_extensions) = raw_extensions {
        plan = plan.with_raw_extensions(raw_extensions);
    }
    if let Some(grease) = grease_plan(profile, draws, &extensions)? {
        plan = plan.with_grease(grease);
    }
    if let Some(protocols) = alpn_override {
        plan = plan.with_alpn_protocols(ClientHelloAlpnProtocols::try_from(protocols.to_vec())?);
    }
    if profile.padding_length.is_some() {
        plan = plan.with_padding(ClientHelloPaddingPlan::boringssl(
            boringssl_padding_offset(profile),
        )?);
    }

    Ok(plan)
}

/// What the hello uTLS sends on this connection has that this one does not,
/// in bytes: nothing, less the `supported_versions` rustls adds to a
/// TLS-1.2-era hello (one version, `0x0303`: seven bytes).
///
/// The cipher suite list is the profile's own, every suite of it, so it is as
/// long on both hellos, and so is every extension but that one -- the profile
/// records them as uTLS writes them, and the server name, the ALPN list or
/// override and the ECH GREASE draw go into both alike -- so shaped-rustls,
/// applying BoringSSL's padding rule to each ClientHello as it encodes it with
/// this added, pads as uTLS's own hello is padded and to its length: the
/// second ClientHello a HelloRetryRequest asks for as much as the first.
fn boringssl_padding_offset(profile: &UtlsClientHelloProfile) -> isize {
    const TLS12_SUPPORTED_VERSIONS_LEN: isize = 4 + 1 + 2;
    if profile_has_extension(profile, EXT_SUPPORTED_VERSIONS) {
        0
    } else {
        -TLS12_SUPPORTED_VERSIONS_LEN
    }
}

/// This hello's extensions in uTLS's order, GREASE ones included: the drawn
/// order, the ALPN extension Xray's override appends to a profile without
/// one, and the cookie a HelloRetryRequest may bring.
///
/// No uTLS spec carries a cookie extension. When a HelloRetryRequest brings
/// one, uTLS inserts it at `p.Intn(len(Extensions) - 2)`, anywhere but the last
/// two places (`handshake_client_tls13.go`). The place is drawn with the rest
/// of this hello's draws, and shaped-rustls leaves the entry out of a
/// ClientHello that carries no cookie, so only the second one a cookie asks
/// for shows it.
fn planned_extensions(
    profile: &UtlsClientHelloProfile,
    draws: &HelloDraws,
    appended_alpn: bool,
) -> Vec<u16> {
    let mut extensions = draws.extension_types(profile);
    if appended_alpn {
        extensions.push(EXT_ALPN);
    }
    if !extensions.contains(&EXT_COOKIE) {
        let place = draws.cookie_place(extensions.len());
        extensions.insert(place, EXT_COOKIE);
    }
    extensions
}

/// The profile's cipher suites, every one of them in uTLS's order, less the
/// GREASE value, which `grease_plan` puts back at its place.
///
/// Suites this provider does not implement -- the CBC and RSA key exchange
/// suites every browser profile still lists, Chrome's six and Firefox's eight
/// -- are advertised all the same. Leaving them out gave every profile a
/// cipher list, and so a JA3/JA4, that no browser sends. They are advertised
/// only: shaped-rustls negotiates nothing but a suite of the provider, and a
/// server that picks one of the others fails the handshake with
/// `SelectedUnofferedCipherSuite`, a TLS alert and an error, not a panic.
///
/// A profile with no suite the provider can negotiate at all is refused
/// instead, since every server's choice would fail. Plain TLS refuses such a
/// fingerprint before the handshake (`reject_unnegotiable_fingerprint`); this
/// keeps the plan itself from ever building that hello.
fn advertised_cipher_suites(
    profile: &UtlsClientHelloProfile,
    context: ClientHelloContext<'_>,
    supported_versions: &[ProtocolVersion],
) -> Result<ClientHelloAdvertisedCipherSuites, RustlsError> {
    let suites = profile
        .cipher_suites
        .iter()
        .copied()
        .filter(|suite| !is_grease_value(*suite))
        .collect::<Vec<_>>();
    if !suites
        .iter()
        .any(|suite| provider_supports_cipher_suite(*suite, context, supported_versions))
    {
        return Err(RustlsError::General(
            "the uTLS profile advertises no cipher suite this client implements".into(),
        ));
    }
    ClientHelloAdvertisedCipherSuites::try_from(
        suites
            .into_iter()
            .map(CipherSuite::from)
            .collect::<Vec<_>>(),
    )
}

fn provider_supports_cipher_suite(
    suite: u16,
    context: ClientHelloContext<'_>,
    supported_versions: &[ProtocolVersion],
) -> bool {
    let suite = CipherSuite::from(suite);
    context
        .crypto_provider
        .cipher_suites
        .iter()
        .any(|candidate| {
            let version = candidate.version().version;
            candidate.suite() == suite
                && supported_versions.contains(&version)
                && context
                    .versions
                    .iter()
                    .any(|enabled| enabled.version == version)
        })
}

/// Whether a handshake wearing this profile may negotiate TLS 1.3.
///
/// uTLS decides the same thing from the same place. `SetTLSVers` takes the
/// parrot's own `TLSVersMin`/`TLSVersMax` when it declares them, otherwise
/// reads the range off its `supported_versions` extension, and — when the
/// parrot carries no such extension — defaults to TLS 1.0-1.2
/// (`utls@v1.8.3-0.20260301010127-aa6edf4b11af/u_conn.go:696-732`). Every
/// parrot in `utls_profiles` either lists 0x0304 or lists nothing at all, so
/// this one test covers both branches.
///
/// The answer has to reach the rustls *config*, not just the ClientHello plan:
/// uTLS writes the ceiling into `config.MaxVersion` (`u_conn.go:748-752`) and
/// rustls reads its own config, not the plan, when it decides whether a TLS 1.2
/// ServerHello carrying the RFC 8446 §4.1.3 downgrade sentinel is an attack.
pub(crate) fn profile_offers_tls13(profile: &UtlsClientHelloProfile) -> bool {
    profile.supported_versions.contains(&TLS_VERSION_1_3)
}

fn advertised_supported_versions(
    profile: &UtlsClientHelloProfile,
    draws: &HelloDraws,
    enabled: &[ProtocolVersion],
) -> Result<ClientHelloAdvertisedSupportedVersions, RustlsError> {
    ClientHelloAdvertisedSupportedVersions::try_from(
        draws
            .regrease(profile.supported_versions, GREASE_VERSION)
            .into_iter()
            .filter(|version| {
                is_grease_value(*version) || enabled.contains(&ProtocolVersion::from(*version))
            })
            .map(ProtocolVersion::from)
            .collect::<Vec<_>>(),
    )
}

fn supported_groups(
    profile: &UtlsClientHelloProfile,
    context: ClientHelloContext<'_>,
) -> Result<ClientHelloSupportedGroups, RustlsError> {
    let mut groups = Vec::new();
    for group in profile.supported_groups {
        if let Some(group) = real_supported_group(*group)
            && !groups.contains(&group)
            && context.crypto_provider.kx_groups.iter().any(|supported| {
                supported.name() == group
                    && context
                        .versions
                        .iter()
                        .any(|version| supported.usable_for_version(version.version))
            })
        {
            groups.push(group);
        }
    }
    if groups.is_empty() {
        groups.push(NamedGroup::X25519);
    }
    ClientHelloSupportedGroups::try_from(groups)
}

fn advertised_supported_groups(
    profile: &UtlsClientHelloProfile,
    draws: &HelloDraws,
) -> Result<ClientHelloAdvertisedSupportedGroups, RustlsError> {
    ClientHelloAdvertisedSupportedGroups::try_from(
        draws
            .regrease(profile.supported_groups, GREASE_GROUP)
            .into_iter()
            .map(NamedGroup::from)
            .collect::<Vec<_>>(),
    )
}

fn key_share_plan(
    profile: &UtlsClientHelloProfile,
) -> Result<ClientHelloKeySharePlan, RustlsError> {
    let mut groups = Vec::new();
    for key_share in profile.key_shares {
        if let Some(group) = real_key_share_group(key_share.group) {
            groups.push(group);
        }
    }
    if groups.is_empty() {
        groups.push(NamedGroup::X25519);
    }
    ClientHelloKeySharePlan::try_from(groups)
}

/// The key shares rustls does not make: the GREASE share, one zero byte in
/// the group slot's GREASE value as uTLS writes it (the value supported_groups
/// carries), and a zero-filled share for each group rustls cannot offer.
///
/// Each goes in at its place in the profile's list: rustls inserts them in
/// turn after making the real shares, so every entry before that place is
/// already there.
fn raw_key_shares(
    profile: &UtlsClientHelloProfile,
    draws: &HelloDraws,
) -> Result<Option<ClientHelloRawKeyShares>, RustlsError> {
    let mut raw_key_shares = Vec::new();

    for (position, key_share) in profile.key_shares.iter().enumerate() {
        if is_grease_value(key_share.group) {
            raw_key_shares.push(ClientHelloRawKeyShare::new_at(
                position,
                NamedGroup::from(draws.grease(GREASE_GROUP)),
                vec![0],
            )?);
            continue;
        }

        if real_key_share_group(key_share.group).is_some() {
            continue;
        }

        raw_key_shares.push(ClientHelloRawKeyShare::new_at(
            position,
            NamedGroup::from(key_share.group),
            vec![0; key_share.key_exchange_len],
        )?);
    }

    if raw_key_shares.is_empty() {
        Ok(None)
    } else {
        ClientHelloRawKeyShares::try_from(raw_key_shares).map(Some)
    }
}

fn alpn_protocols(
    profile: &UtlsClientHelloProfile,
) -> Result<ClientHelloAlpnProtocols, RustlsError> {
    ClientHelloAlpnProtocols::try_from(
        profile
            .alpn_protocols
            .iter()
            .map(|protocol| protocol.to_vec())
            .collect::<Vec<_>>(),
    )
}

fn certificate_compression(
    profile: &UtlsClientHelloProfile,
) -> Result<ClientHelloCertificateCompressionAlgorithms, RustlsError> {
    ClientHelloCertificateCompressionAlgorithms::try_from(
        profile
            .certificate_compression_algorithms
            .iter()
            .filter_map(|algorithm| supported_certificate_compression(*algorithm))
            .collect::<Vec<_>>(),
    )
}

/// Restricts a rustls config to the certificate compression algorithms the
/// selected profile actually advertises and this build can decode.
pub(crate) fn retain_profile_certificate_decompressors(
    profile: &UtlsClientHelloProfile,
    decompressors: &mut Vec<&'static dyn rustls::compress::CertDecompressor>,
) {
    if profile
        .certificate_compression_algorithms
        .contains(&ZSTD_CERTIFICATE_COMPRESSION)
        && !decompressors
            .iter()
            .any(|decompressor| u16::from(decompressor.algorithm()) == ZSTD_CERTIFICATE_COMPRESSION)
    {
        decompressors.push(&ZstdCertificateDecompressor);
    }
    decompressors.retain(|decompressor| {
        let algorithm = u16::from(decompressor.algorithm());
        profile
            .certificate_compression_algorithms
            .contains(&algorithm)
            && supported_certificate_compression(algorithm).is_some()
    });
}

#[derive(Debug)]
struct ZstdCertificateDecompressor;

impl rustls::compress::CertDecompressor for ZstdCertificateDecompressor {
    fn decompress(
        &self,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<(), rustls::compress::DecompressionFailed> {
        match zstd::bulk::decompress_to_buffer(input, output) {
            Ok(written) if written == output.len() => Ok(()),
            _ => Err(rustls::compress::DecompressionFailed),
        }
    }

    fn algorithm(&self) -> CertificateCompressionAlgorithm {
        CertificateCompressionAlgorithm::Zstd
    }
}

/// Replaces the profile's own ALPN list with a configured one.
///
/// A profile that carries no ALPN extension needs more than a new list: the
/// extension is suppressed by the profile's extension plan, and rustls rejects
/// an extension order that omits an emitted extension, so appending ALPN to
/// the hello means un-suppressing *and* ordering it in the same breath.
///
/// Xray appends it last (`tls.go`'s `if !hasALPNExtension`) and the order
/// pinned here matches.
/// Builds the pinned extension order: the profile's own order, plus whatever
/// rustls emits on top of it.
///
/// GREASE is left out on purpose -- `grease_plan` re-inserts it by position,
/// counted against the non-GREASE extensions, so listing it here would place
/// it twice.
///
/// The order has to name every extension rustls emits, or rustls rejects it.
/// That is why `supported_versions` is appended for TLS-1.2-era profiles that
/// never declared it: rustls builds that extension into every ClientHello --
/// even a TLS-1.2-only one, where it carries just `0x0303` -- and neither the
/// extension plan (which calls it required) nor the finalizer (which may only
/// rewrite the legacy session id) can take it back out. Appending it keeps the
/// whole of uTLS' real order intact as a prefix and confines the one extension
/// we cannot suppress to the tail.
fn extension_order(
    profile: &UtlsClientHelloProfile,
    extensions: &[u16],
) -> Result<ClientHelloExtensionOrder, RustlsError> {
    let mut order = extensions
        .iter()
        .copied()
        .filter(|extension_type| !is_grease_value(*extension_type))
        .collect::<Vec<_>>();
    if !profile_has_extension(profile, EXT_SUPPORTED_VERSIONS) {
        order.push(EXT_SUPPORTED_VERSIONS);
    }

    ClientHelloExtensionOrder::try_from(order)
}

fn extension_plan(
    profile: &UtlsClientHelloProfile,
    appended_alpn: bool,
) -> Result<ClientHelloExtensionPlan, RustlsError> {
    let disabled = STRUCTURED_OPTIONAL_EXTENSIONS
        .iter()
        .copied()
        .filter(|extension_type| !profile_has_extension(profile, *extension_type))
        .filter(|extension_type| {
            *extension_type != EXT_CERTIFICATE_COMPRESSION
                || !profile_has_supported_certificate_compression(profile)
        })
        .filter(|extension_type| !appended_alpn || *extension_type != EXT_ALPN)
        .collect::<Vec<_>>();

    ClientHelloExtensionPlan::try_from(disabled)
}

fn forced_extensions(profile: &UtlsClientHelloProfile) -> ClientHelloForcedExtensions {
    let mut forced = ClientHelloForcedExtensions::new();
    if profile_has_extension(profile, EXT_RENEGOTIATION_INFO) {
        forced = forced.with_renegotiation_info_empty();
    }
    if profile_has_extension(profile, EXT_SESSION_TICKET) {
        forced = forced.with_session_ticket_request();
    }
    if profile_has_extension(profile, EXT_SIGNED_CERTIFICATE_TIMESTAMP) {
        forced = forced.with_signed_certificate_timestamp_empty();
    }
    forced
}

fn extension_payloads(
    profile: &UtlsClientHelloProfile,
    draws: &HelloDraws,
) -> Result<
    (
        Option<ClientHelloExactExtensions>,
        Option<ClientHelloRawExtensions>,
    ),
    RustlsError,
> {
    let mut exact_extensions = Vec::new();
    let mut raw_extensions = Vec::new();

    if profile_has_extension(profile, EXT_SIGNATURE_ALGORITHMS) {
        exact_extensions.push(ClientHelloExactExtension::new(
            EXT_SIGNATURE_ALGORITHMS,
            signature_algorithms_payload(
                &draws.regrease(profile.signature_algorithms, GREASE_SIGNATURE_ALGORITHM),
            )?,
        )?);
    }
    if profile_has_extension(profile, EXT_DELEGATED_CREDENTIALS) {
        push_exact_or_raw_extension(
            &mut exact_extensions,
            &mut raw_extensions,
            EXT_DELEGATED_CREDENTIALS,
            signature_algorithms_payload(profile.delegated_credentials_algorithms)?,
        )?;
    }
    if !profile_certificate_compression_is_fully_supported(profile)
        && profile_has_extension(profile, EXT_CERTIFICATE_COMPRESSION)
    {
        exact_extensions.push(ClientHelloExactExtension::new(
            EXT_CERTIFICATE_COMPRESSION,
            certificate_compression_payload(profile.certificate_compression_algorithms)?,
        )?);
    }
    if let Some(record_size_limit) = profile.record_size_limit {
        push_exact_or_raw_extension(
            &mut exact_extensions,
            &mut raw_extensions,
            EXT_RECORD_SIZE_LIMIT,
            record_size_limit.to_be_bytes().to_vec(),
        )?;
    }
    if profile.encrypted_client_hello.is_some() {
        let ech = draws.ech.ok_or_else(|| {
            RustlsError::General("encrypted_client_hello was not drawn for this hello".into())
        })?;
        exact_extensions.push(ClientHelloExactExtension::new(
            EXT_ENCRYPTED_CLIENT_HELLO,
            encrypted_client_hello_body(ech)?,
        )?);
    }
    if !profile.trust_anchor_ids.is_empty() {
        push_exact_or_raw_extension(
            &mut exact_extensions,
            &mut raw_extensions,
            EXT_TRUST_ANCHORS,
            trust_anchors_payload(profile.trust_anchor_ids)?,
        )?;
    }
    for application_settings in profile.application_settings {
        push_exact_or_raw_extension(
            &mut exact_extensions,
            &mut raw_extensions,
            application_settings.extension_type,
            application_settings_payload(application_settings.protocols)?,
        )?;
    }
    for extension in profile.extensions {
        if needs_placeholder_payload(profile, extension.extension_type) {
            push_exact_or_raw_extension(
                &mut exact_extensions,
                &mut raw_extensions,
                extension.extension_type,
                vec![0; extension.payload_len],
            )?;
        }
    }

    let exact_extensions = if exact_extensions.is_empty() {
        None
    } else {
        Some(ClientHelloExactExtensions::try_from(exact_extensions)?)
    };
    let raw_extensions = if raw_extensions.is_empty() {
        None
    } else {
        Some(ClientHelloRawExtensions::try_from(raw_extensions)?)
    };

    Ok((exact_extensions, raw_extensions))
}

fn needs_placeholder_payload(profile: &UtlsClientHelloProfile, extension: u16) -> bool {
    !(is_grease_value(extension)
        || is_structured_extension(profile, extension)
        || matches!(
            extension,
            EXT_SIGNATURE_ALGORITHMS
                | EXT_DELEGATED_CREDENTIALS
                | EXT_CERTIFICATE_COMPRESSION
                | EXT_RECORD_SIZE_LIMIT
                | EXT_ENCRYPTED_CLIENT_HELLO
        )
        || extension == EXT_TRUST_ANCHORS && !profile.trust_anchor_ids.is_empty()
        || profile
            .application_settings
            .iter()
            .any(|settings| settings.extension_type == extension))
}

/// Builds the ECH GREASE body uTLS's `GREASEEncryptedClientHelloExtension`
/// writes: an `ECHClientHelloOuter` carrying a freshly generated X25519 HPKE
/// encapsulated key and a random payload.
///
/// The drawn length is the whole body, and the payload is whatever the fixed
/// outer header leaves of it. Chrome's 186 leaves 144 -- uTLS
/// `BoringGREASEECH` draws 128 from `CandidatePayloadLens` and the AEAD tag
/// adds 16 -- and its 282 leaves 240, from 224; Firefox's 281 leaves 239, from
/// its own `{223}`.
///
/// Every field uTLS draws per connection is drawn here too: config id,
/// encapsulated key, and payload, next to the cipher suite and length `draw`
/// carries. Real ECH GREASE is indistinguishable from a real outer ECH
/// precisely because those are high-entropy, so filler would give a parser
/// that reads past the length prefixes something to match on. One draw covers
/// a HelloRetryRequest as well, because the plan this lands in is built once
/// per connection and reused for the second flight -- the reuse rule uTLS
/// states for the same fields.
pub(super) fn encrypted_client_hello_body(draw: EchDraw) -> Result<Vec<u8>, RustlsError> {
    const OUTER_TYPE: u8 = 0;
    const HPKE_KDF_HKDF_SHA256: u16 = 0x0001;

    let EchDraw { aead_id, length } = draw;
    // Type, KDF id, AEAD id, config id, and the two length prefixes, plus the
    // X25519 encapsulated key those prefixes bracket.
    const OUTER_HEADER_LEN: usize = 10 + ENCAPSULATED_KEY_LEN;
    // The payload is an AEAD ciphertext, so it can never be shorter than its
    // tag; `cipherLen` in uTLS adds exactly this to the drawn length.
    const AEAD_TAG_LEN: usize = 16;

    let payload_len = length
        .checked_sub(OUTER_HEADER_LEN)
        .filter(|payload_len| *payload_len >= AEAD_TAG_LEN)
        .ok_or_else(|| {
            RustlsError::General("encrypted_client_hello payload is too short".into())
        })?;
    let encoded_payload_len = u16::try_from(payload_len).map_err(|_| {
        RustlsError::General("encrypted_client_hello payload cannot exceed 65535 bytes".into())
    })?;

    let mut config_id = [0; 1];
    let mut encrypted_payload = vec![0; payload_len];
    fill_random(&mut config_id, "ECH config ID")?;
    fill_random(&mut encrypted_payload, "ECH payload")?;
    let private_key =
        agreement::EphemeralPrivateKey::generate(&agreement::X25519, &SystemRandom::new())
            .map_err(|_| RustlsError::General("could not generate an ECH GREASE key".into()))?;
    let encapsulated_key = private_key
        .compute_public_key()
        .map_err(|_| RustlsError::General("could not derive an ECH GREASE key".into()))?;

    let mut body = Vec::with_capacity(length);
    body.push(OUTER_TYPE);
    body.extend_from_slice(&HPKE_KDF_HKDF_SHA256.to_be_bytes());
    body.extend_from_slice(&aead_id.to_be_bytes());
    body.push(config_id[0]);
    body.extend_from_slice(&(ENCAPSULATED_KEY_LEN as u16).to_be_bytes());
    body.extend_from_slice(encapsulated_key.as_ref());
    body.extend_from_slice(&encoded_payload_len.to_be_bytes());
    body.extend_from_slice(&encrypted_payload);
    debug_assert_eq!(body.len(), length);
    Ok(body)
}

/// Picks one candidate uniformly, the way uTLS picks an index with
/// `rand.Int(rand.Reader, len)`.
///
/// The multiply-shift keeps the pick uniform without the modulo bias a `%` would
/// carry for a candidate count that is not a power of two.
fn draw_candidate<T: Copy>(candidates: &[T], what: &str) -> Result<T, RustlsError> {
    match candidates {
        [] => Err(RustlsError::General(format!("{what} has no candidates"))),
        [only] => Ok(*only),
        many => {
            let mut entropy = [0; 4];
            SystemRandom::new().fill(&mut entropy).map_err(|error| {
                RustlsError::General(format!("{what} needs randomness: {error}"))
            })?;
            let index =
                ((u64::from(u32::from_le_bytes(entropy)) * many.len() as u64) >> 32) as usize;
            Ok(many[index])
        }
    }
}

fn grease_plan(
    profile: &UtlsClientHelloProfile,
    draws: &HelloDraws,
    extensions: &[u16],
) -> Result<Option<ClientHelloGreasePlan>, RustlsError> {
    let has_grease = profile
        .cipher_suites
        .iter()
        .chain(profile.key_shares.iter().map(|key_share| &key_share.group))
        .chain(
            profile
                .extensions
                .iter()
                .map(|extension| &extension.extension_type),
        )
        .any(|value| is_grease_value(*value));
    if !has_grease {
        return Ok(None);
    }

    // The plan's own value goes only into the cipher suites: the GREASE key
    // share is a raw one with the group slot's value, and supported_versions
    // and supported_groups carry theirs in the advertised lists.
    let mut grease = ClientHelloGreasePlan::new(draws.grease(GREASE_CIPHER))?;
    // The advertised list is every other suite of the profile, so the GREASE
    // value goes back in at its own index in the profile.
    if let Some(grease_index) = profile
        .cipher_suites
        .iter()
        .position(|suite| is_grease_value(*suite))
    {
        grease = grease.with_cipher_suite_position(grease_index);
    }
    let mut non_grease_position = 0;
    let mut grease_extensions = 0;
    for &extension_type in extensions {
        if !is_grease_value(extension_type) {
            non_grease_position += 1;
            continue;
        }
        // uTLS fills the first GREASE extension from one slot and the second
        // from another, and takes no third.
        let slot = match grease_extensions {
            0 => GREASE_EXTENSION1,
            1 => GREASE_EXTENSION2,
            _ => {
                return Err(RustlsError::General(
                    "a uTLS profile carries at most two GREASE extensions".into(),
                ));
            }
        };
        grease_extensions += 1;
        let payload_len = profile
            .extensions
            .iter()
            .find(|extension| extension.extension_type == extension_type)
            .map_or(0, |extension| extension.payload_len);
        grease = grease.with_extension(ClientHelloGreaseExtension::new(
            draws.grease(slot),
            non_grease_position,
            vec![0; payload_len],
        )?)?;
    }

    Ok(Some(grease))
}

pub(crate) fn signature_algorithms_payload(algorithms: &[u16]) -> Result<Vec<u8>, RustlsError> {
    let byte_len = algorithms
        .len()
        .checked_mul(2)
        .ok_or_else(|| RustlsError::General("signature_algorithms payload is too large".into()))?;
    let byte_len = u16::try_from(byte_len).map_err(|_| {
        RustlsError::General("signature_algorithms payload cannot exceed 65535 bytes".into())
    })?;
    let mut payload = Vec::with_capacity(2 + usize::from(byte_len));
    payload.extend_from_slice(&byte_len.to_be_bytes());
    for algorithm in algorithms {
        payload.extend_from_slice(&algorithm.to_be_bytes());
    }
    Ok(payload)
}

fn certificate_compression_payload(algorithms: &[u16]) -> Result<Vec<u8>, RustlsError> {
    let byte_len = algorithms
        .len()
        .checked_mul(2)
        .ok_or_else(|| RustlsError::General("compress_certificate payload is too large".into()))?;
    let byte_len = u8::try_from(byte_len).map_err(|_| {
        RustlsError::General("compress_certificate payload cannot exceed 255 bytes".into())
    })?;
    let mut payload = Vec::with_capacity(1 + usize::from(byte_len));
    payload.push(byte_len);
    for algorithm in algorithms {
        payload.extend_from_slice(&algorithm.to_be_bytes());
    }
    Ok(payload)
}

/// uTLS's `TrustAnchorsExtension` body: the IDs, each behind a one-byte
/// length, behind a two-byte length of them all.
fn trust_anchors_payload(ids: &[&[u8]]) -> Result<Vec<u8>, RustlsError> {
    let list_len = ids.iter().try_fold(0usize, |total, id| {
        let id_len = u8::try_from(id.len())
            .ok()
            .filter(|len| *len > 0)
            .ok_or_else(|| RustlsError::General("a trust anchor ID takes 1 to 255 bytes".into()))?;
        total
            .checked_add(1 + usize::from(id_len))
            .ok_or_else(|| RustlsError::General("trust_anchors payload is too large".into()))
    })?;
    let list_len = u16::try_from(list_len).map_err(|_| {
        RustlsError::General("trust_anchors payload cannot exceed 65535 bytes".into())
    })?;
    let mut payload = Vec::with_capacity(2 + usize::from(list_len));
    payload.extend_from_slice(&list_len.to_be_bytes());
    for id in ids {
        payload.push(id.len() as u8);
        payload.extend_from_slice(id);
    }
    Ok(payload)
}

pub(crate) fn application_settings_payload(protocols: &[&[u8]]) -> Result<Vec<u8>, RustlsError> {
    let protocols_len = protocols.iter().try_fold(0usize, |total, protocol| {
        if protocol.len() > usize::from(u8::MAX) {
            return Err(RustlsError::General(
                "application_settings protocol name cannot exceed 255 bytes".into(),
            ));
        }
        total
            .checked_add(1 + protocol.len())
            .ok_or_else(|| RustlsError::General("application_settings payload is too large".into()))
    })?;
    let protocols_len = u16::try_from(protocols_len).map_err(|_| {
        RustlsError::General("application_settings payload cannot exceed 65535 bytes".into())
    })?;
    let mut payload = Vec::with_capacity(2 + usize::from(protocols_len));
    payload.extend_from_slice(&protocols_len.to_be_bytes());
    for protocol in protocols {
        payload.push(protocol.len() as u8);
        payload.extend_from_slice(protocol);
    }
    Ok(payload)
}

pub(crate) fn push_exact_or_raw_extension(
    exact_extensions: &mut Vec<ClientHelloExactExtension>,
    raw_extensions: &mut Vec<ClientHelloRawExtension>,
    extension_type: u16,
    payload: Vec<u8>,
) -> Result<(), RustlsError> {
    match ClientHelloRawExtension::new(extension_type, payload.clone()) {
        Ok(extension) => {
            raw_extensions.push(extension);
            Ok(())
        }
        Err(_) => {
            exact_extensions.push(ClientHelloExactExtension::new(extension_type, payload)?);
            Ok(())
        }
    }
}

fn is_structured_extension(profile: &UtlsClientHelloProfile, extension_type: u16) -> bool {
    matches!(
        extension_type,
        EXT_SERVER_NAME
            | EXT_STATUS_REQUEST
            | EXT_SUPPORTED_GROUPS
            | EXT_EC_POINT_FORMATS
            | EXT_ALPN
            | EXT_SIGNED_CERTIFICATE_TIMESTAMP
            | EXT_PADDING
            | EXT_EXTENDED_MASTER_SECRET
            | EXT_SESSION_TICKET
            | EXT_SUPPORTED_VERSIONS
            | EXT_PSK_KEY_EXCHANGE_MODES
            | EXT_KEY_SHARE
            | EXT_RENEGOTIATION_INFO
    ) || extension_type == EXT_CERTIFICATE_COMPRESSION
        && profile_has_supported_certificate_compression(profile)
}

fn profile_has_extension(profile: &UtlsClientHelloProfile, extension_type: u16) -> bool {
    profile
        .extensions
        .iter()
        .any(|extension| extension.extension_type == extension_type)
}

fn profile_has_supported_certificate_compression(profile: &UtlsClientHelloProfile) -> bool {
    profile
        .certificate_compression_algorithms
        .iter()
        .any(|algorithm| supported_certificate_compression(*algorithm).is_some())
}

fn profile_certificate_compression_is_fully_supported(profile: &UtlsClientHelloProfile) -> bool {
    !profile.certificate_compression_algorithms.is_empty()
        && profile
            .certificate_compression_algorithms
            .iter()
            .all(|algorithm| supported_certificate_compression(*algorithm).is_some())
}

fn supported_certificate_compression(algorithm: u16) -> Option<CertificateCompressionAlgorithm> {
    match algorithm {
        ZLIB_CERTIFICATE_COMPRESSION => Some(CertificateCompressionAlgorithm::Zlib),
        BROTLI_CERTIFICATE_COMPRESSION => Some(CertificateCompressionAlgorithm::Brotli),
        ZSTD_CERTIFICATE_COMPRESSION => Some(CertificateCompressionAlgorithm::Zstd),
        _ => None,
    }
}

fn real_supported_group(group: u16) -> Option<NamedGroup> {
    match group {
        GROUP_X25519 => Some(NamedGroup::X25519),
        GROUP_X25519_MLKEM768 => Some(NamedGroup::X25519MLKEM768),
        GROUP_X25519_MLKEM768_DRAFT => Some(NamedGroup::Unknown(GROUP_X25519_MLKEM768_DRAFT)),
        GROUP_SECP256R1 => Some(NamedGroup::secp256r1),
        GROUP_SECP384R1 => Some(NamedGroup::secp384r1),
        _ => None,
    }
}

fn real_key_share_group(group: u16) -> Option<NamedGroup> {
    match group {
        GROUP_X25519 => Some(NamedGroup::X25519),
        GROUP_X25519_MLKEM768 => Some(NamedGroup::X25519MLKEM768),
        GROUP_X25519_MLKEM768_DRAFT => Some(NamedGroup::Unknown(GROUP_X25519_MLKEM768_DRAFT)),
        GROUP_SECP256R1 => Some(NamedGroup::secp256r1),
        _ => None,
    }
}

fn is_grease_value(value: u16) -> bool {
    let [high, low] = value.to_be_bytes();
    high == low && high & 0x0f == 0x0a
}
