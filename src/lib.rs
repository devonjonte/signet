//! Signet — stateless post-quantum digital signatures in Rust (`BLINCS-128`, `PID = 0x5F`).
//!
//! **Pre-1.0 experimental software (unsupported):** wire formats and APIs may change before 1.0,
//! and no independent human cryptographic audit has been performed. See `SECURITY.md` for details.
//!
//! - **Sizes:** 32-byte verifying key ([`SignetId`]), 6,480-byte signature ([`Imprint`]), 32-byte
//!   persisted seed (`Signet::seed`).
//! - **Signing budget:** up to **10 billion ($10^{10}$)** signatures per key across all copies
//!   (`137.5` bits classical security at $10^{10}$; degrades gracefully to $\ge 96$ bits through
//!   $3.65 \times 10^{11}$ and $\ge 80$ bits through $9.01 \times 10^{11}$; cap aggregate signing
//!   rate × key lifespan; no counters required).
//! - **Threading & memory:** `Signet` and `Randomness` are `Send + Sync` and run strictly on the
//!   calling thread (zero background threads). Secret material is not zeroized on drop; it stays
//!   in process memory until exit.
//! - **Embedded `#![no_std]`:** disable default features (`default-features = false`) for
//!   [`CompactSignet`] (`<16 KiB` SRAM), or use standalone `signet-verify` for verify-only code.
//!
//! Because a cryptographic key is a transferable bearer authority rather than a person's
//! handwritten signature, this API calls the signing key a `Signet` (or [`CompactSignet`] in
//! `#![no_std]`), its 32-byte verifying key a [`SignetId`], and each 6,480-byte signature an
//! [`Imprint`]. Pass a protocol-specific [`Context`] label (up to 255 bytes via [`Context::new`],
//! or a raw 32-byte value via [`Context::from_ctx32`]) and the original message or stream.
//!
//! Enable Cargo feature **`glitch-hardening`** (off by default) on physically exposed hardware to
//! run two independent signing passes and compare them in constant time before self-verification.
//!
//! ```no_run
//! use std::io::ErrorKind;
//! use signet::{Context, Randomness, Signet, SignetId};
//!
//! const RELEASE_CTX: Context<'static> = Context::new(b"example.org release manifest v1");
//!
//! // Provision the per-host randomness state file once; rotate on every startup.
//! match Randomness::create("/var/lib/myapp/signet.salt") {
//!     Ok(()) => {}
//!     Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
//!     Err(e) => return Err(e.into()),
//! }
//! let randomness = Randomness::initialize("/var/lib/myapp/signet.salt")?;
//!
//! // First run: generate a key, store `seed` (32 B) privately, and distribute `expected_publisher`.
//! let publisher = Signet::generate(&randomness)?;
//! let seed = *publisher.seed();
//! let expected_publisher: SignetId = publisher.id();
//!
//! // Subsequent runs: reload the same signing key from its 32-byte seed.
//! let publisher = Signet::from_seed(&seed);
//!
//! let imprint = publisher.imprint(&randomness, RELEASE_CTX, b"hello, world");
//! expected_publisher.verify(RELEASE_CTX, b"hello, world", &imprint)?;
//!
//! // Streaming: `imprint_with` calls the closure twice (returning `StreamChanged` if the bytes
//! // differ); `verify_with` reads the stream once.
//! let streamed = publisher.imprint_with(&randomness, RELEASE_CTX, |sink| {
//!     sink.update(b"hello, ");
//!     sink.update(b"world");
//!     Ok::<(), std::io::Error>(())
//! })?;
//! expected_publisher.verify_with(RELEASE_CTX, &streamed, |sink| {
//!     std::io::copy(&mut &b"hello, world"[..], sink)?;
//!     Ok::<(), std::io::Error>(())
//! })?;
//!
//! // A valid imprint from a different key or context is rejected.
//! let other = Signet::generate(&randomness)?;
//! let other_imprint = other.imprint(&randomness, RELEASE_CTX, b"hello, world");
//! assert!(expected_publisher.verify(RELEASE_CTX, b"hello, world", &other_imprint).is_err());
//! assert!(expected_publisher.verify(Context::new(b"other-protocol"), b"hello, world", &imprint).is_err());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![cfg_attr(not(feature = "std"), no_std)]
#![deny(unsafe_code)]

mod coding;
mod compact;
mod content;
mod engine;
mod few_time;
mod one_time;
mod params;
#[cfg(feature = "std")]
mod randomness;

#[cfg(all(test, feature = "std"))]
mod test;

pub use compact::{CompactSignet, TOP_CACHE_LEN};
pub use content::Sink;
pub use params::{CTX32_LEN, IMPRINT_LEN, MAX_CONTEXT_LEN, PID, SEED_LEN, SIGNET_ID_LEN, SUITE_NAME};
#[cfg(feature = "std")]
pub use randomness::Randomness;

#[cfg(feature = "std")]
use content::hash_message_with_recheck;
use content::{hash_message_slice, hash_message_with};
use core::array::TryFromSliceError;
use core::error::Error;
use core::fmt;
use engine::Dispatch;
use few_time::fors_verify;
use one_time::verify_layer;
#[cfg(feature = "std")]
use one_time::{TopCache, build_top_cache, sign_superwave};
use params::{
    BottomAddr, CTX_CTX32, FORS_SECTION_LEN, Layer, N, PublicKey, SALT_LEN, WIRE_FORS_OFF, WIRE_SALT_OFF, WOTS_LAYER_LEN, derive_key, ensure_init,
    h_subset_input, kdf_msg_input, keyed,
};
#[cfg(feature = "std")]
use params::{CTX_GENERATE_SIGNET, CTX_PUBLIC_SEED, SecretKey, first_n};
#[cfg(feature = "std")]
use randomness::read_os_randomness;
#[cfg(feature = "std")]
use std::io;

/// Error returned when a variable-length [`Context`] exceeds [`MAX_CONTEXT_LEN`] (`255`) bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContextTooLong {
    /// Actual byte length supplied by the caller.
    pub len: usize,
}

impl fmt::Display for ContextTooLong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BLINCS application context length {} exceeds maximum {MAX_CONTEXT_LEN} bytes", self.len)
    }
}

impl Error for ContextTooLong {}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ContextKind<'a> {
    Label(&'a [u8]),
    Raw32(&'a [u8; CTX32_LEN]),
}

/// Application domain-separation context bound into every imprint (`BLINCS_SPEC.pdf` §1).
///
/// Using a distinct `Context` per protocol or message purpose prevents cross-protocol replay
/// under the same [`SignetId`]. Construct variable-length (`0..=255` B) labels at compile time
/// with [`Context::new`] or at runtime with [`Context::try_new`] (empty maps to `0^32`, non-empty
/// maps to `BLAKE3_derive_key("BLINCS-ctx32-v1", bytes)`), or supply a raw 32-byte normative
/// `ctx32` directly with [`Context::from_ctx32`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Context<'a>(ContextKind<'a>);

impl<'a> Context<'a> {
    /// Empty application context (`b""`), which maps to the normative all-zero `ctx32 = [0u8; 32]`.
    /// Prefer a non-empty protocol-specific label.
    pub const EMPTY: Self = Self(ContextKind::Label(b""));

    /// Construct a `Context` from a variable-length byte label of at most [`MAX_CONTEXT_LEN`] (`255`) bytes.
    ///
    /// Panics if `bytes.len() > MAX_CONTEXT_LEN` (fails at compile time when used in a `const`).
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        assert!(bytes.len() <= MAX_CONTEXT_LEN, "BLINCS application context exceeds 255 bytes");
        Self(ContextKind::Label(bytes))
    }

    /// Validate a runtime byte slice as a variable-length `Context` (`<= 255` bytes).
    pub fn try_new(bytes: &'a [u8]) -> Result<Self, ContextTooLong> {
        if bytes.len() > MAX_CONTEXT_LEN {
            return Err(ContextTooLong { len: bytes.len() });
        }
        Ok(Self(ContextKind::Label(bytes)))
    }

    /// Wrap a raw 32-byte normative BLINCS `ctx32` directly without hashing (`BLINCS_SPEC.pdf` §1).
    #[must_use]
    pub const fn from_ctx32(ctx32: &'a [u8; CTX32_LEN]) -> Self {
        Self(ContextKind::Raw32(ctx32))
    }

    /// Borrow the underlying context bytes (the label slice for `new`/`try_new`, or the 32 raw bytes for `from_ctx32`).
    pub const fn as_bytes(&self) -> &'a [u8] {
        match self.0 {
            ContextKind::Label(b) => b,
            ContextKind::Raw32(c) => c.as_slice(),
        }
    }

    /// Resolve this context to its normative 32-byte `ctx32` (`BLINCS_SPEC.pdf` §1):
    /// - `Context::EMPTY` (`b""`) -> `[0u8; 32]`
    /// - non-empty label -> `BLAKE3_derive_key("BLINCS-ctx32-v1", bytes)`
    /// - `Context::from_ctx32(raw)` -> `*raw`
    #[must_use]
    pub fn to_ctx32(&self) -> [u8; CTX32_LEN] {
        match self.0 {
            ContextKind::Label([]) => [0u8; CTX32_LEN],
            ContextKind::Label(b) => {
                ensure_init();
                derive_key(CTX_CTX32, b)
            }
            ContextKind::Raw32(c) => *c,
        }
    }
}

impl<'a> TryFrom<&'a [u8]> for Context<'a> {
    type Error = ContextTooLong;

    fn try_from(bytes: &'a [u8]) -> Result<Self, Self::Error> {
        Self::try_new(bytes)
    }
}

/// Imprint verification failed: the imprint is not valid for this [`SignetId`], [`Context`], and message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidImprint;

impl fmt::Display for InvalidImprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid BLINCS imprint")
    }
}

impl Error for InvalidImprint {}

/// Error returned by [`SignetId::verify_with`], distinguishing producer failure from an invalid imprint.
#[derive(Debug)]
pub enum VerifyError<E> {
    /// Producing the message bytes failed.
    Source(E),
    /// The imprint is not valid for this [`SignetId`], [`Context`], and message.
    Invalid,
}

impl<E: fmt::Display> fmt::Display for VerifyError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Source(e) => write!(f, "failed to produce message bytes: {e}"),
            Self::Invalid => f.write_str("invalid BLINCS imprint"),
        }
    }
}

impl<E: Error + 'static> Error for VerifyError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Source(e) => Some(e),
            Self::Invalid => None,
        }
    }
}

#[cfg(feature = "std")]
impl From<io::Error> for VerifyError<io::Error> {
    fn from(err: io::Error) -> Self {
        Self::Source(err)
    }
}

impl<E> From<InvalidImprint> for VerifyError<E> {
    fn from(_: InvalidImprint) -> Self {
        Self::Invalid
    }
}

/// Error returned by `Signet::imprint_with` and [`CompactSignet::imprint_with_into`],
/// distinguishing producer failure from a stream mutated between signing passes or exceeding `u64::MAX` bytes.
#[derive(Debug)]
pub enum ImprintError<E> {
    /// Producing the message bytes failed.
    Source(E),
    /// The producer emitted different bytes or a different length between the two signing passes.
    StreamChanged,
    /// The streamed message exceeded `u64::MAX` bytes.
    LengthOverflow,
}

impl<E: fmt::Display> fmt::Display for ImprintError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Source(e) => write!(f, "failed to produce message bytes: {e}"),
            Self::StreamChanged => f.write_str("message stream changed between signing passes"),
            Self::LengthOverflow => f.write_str("message stream length exceeds u64::MAX"),
        }
    }
}

impl<E: Error + 'static> Error for ImprintError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Source(e) => Some(e),
            Self::StreamChanged | Self::LengthOverflow => None,
        }
    }
}

#[cfg(feature = "std")]
impl From<io::Error> for ImprintError<io::Error> {
    fn from(err: io::Error) -> Self {
        Self::Source(err)
    }
}

#[inline]
pub(crate) fn ct_eq_n(a: &[u8; N], b: &[u8; N]) -> bool {
    let mut pa = [0u8; 32];
    let mut pb = [0u8; 32];
    pa[..N].copy_from_slice(a);
    pb[..N].copy_from_slice(b);
    blake3_servil_core::Hash::from_bytes(pa) == blake3_servil_core::Hash::from_bytes(pb)
}

#[inline]
pub(crate) fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    blake3_servil_core::Hash::from_bytes(*a) == blake3_servil_core::Hash::from_bytes(*b)
}

#[cfg(all(feature = "std", feature = "glitch-hardening"))]
fn ct_eq_imprint(a: &[u8; IMPRINT_LEN], b: &[u8; IMPRINT_LEN]) -> bool {
    let (ac, ar) = a.as_chunks::<32>();
    let (bc, br) = b.as_chunks::<32>();
    assert_eq!(ar.len(), N);
    assert_eq!(br.len(), N);
    let mut eq = true;
    for (ca, cb) in ac.iter().zip(bc.iter()) {
        eq &= ct_eq_32(ca, cb);
    }
    eq & ct_eq_n(ar.try_into().unwrap(), br.try_into().unwrap())
}

fn fmt_hex(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    for &b in bytes {
        write!(f, "{b:02x}")?;
    }
    Ok(())
}

/// Derive the 32-byte message-hashing key `K_1 = 04 KDF_MSG(K_v; R, ctx32)`.
pub(crate) fn compute_k1(k_v: &[u8; 32], r: &[u8; SALT_LEN], ctx32: &[u8; CTX32_LEN]) -> [u8; 32] {
    let input = kdf_msg_input(r, ctx32);
    keyed(k_v, &input)
}

/// Derive the 32-byte joint address + FORS subset digest `X = 05 H_SUBSET(K_v; mu)`.
pub(crate) fn compute_subset_digest(k_v: &[u8; 32], mu: &[u8; 32]) -> [u8; 32] {
    let input = h_subset_input(mu);
    keyed(k_v, &input)
}

/// A 6,480-byte `BLINCS-BLAKE3-q1e10-128-hc8-f16a10-soa-7-7-7-14` imprint (proof produced by pressing a `Signet` or [`CompactSignet`] onto a context and message).
#[derive(Clone, PartialEq, Eq)]
pub struct Imprint([u8; IMPRINT_LEN]);

impl Imprint {
    /// Wrap a raw 6,480-byte imprint array.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; IMPRINT_LEN]) -> Self {
        Self(*bytes)
    }

    /// Borrow the raw 6,480 imprint bytes.
    pub fn as_bytes(&self) -> &[u8; IMPRINT_LEN] {
        &self.0
    }

    fn salt(&self) -> &[u8; SALT_LEN] {
        self.0[WIRE_SALT_OFF..WIRE_SALT_OFF + SALT_LEN].try_into().unwrap()
    }
}

impl TryFrom<&[u8]> for Imprint {
    type Error = TryFromSliceError;

    fn try_from(slice: &[u8]) -> Result<Self, Self::Error> {
        Ok(Self(slice.try_into()?))
    }
}

impl fmt::Debug for Imprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Imprint({SUITE_NAME}, {IMPRINT_LEN} bytes, R=")?;
        fmt_hex(f, self.salt())?;
        f.write_str(")")
    }
}

/// A publisher's self-certifying 32-byte identifier and its complete `BLINCS-BLAKE3-q1e10-128-hc8-f16a10-soa-7-7-7-14`
/// verifying key (`pk_seed || root`).
///
/// Receiving a `SignetId` does not authenticate the sender: obtain the expected `SignetId` from a
/// pinned or authenticated channel and call `expected_publisher.verify(ctx, message, &imprint)?`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SignetId {
    bytes: [u8; SIGNET_ID_LEN],
    public_key: PublicKey,
    k_v: [u8; 32],
}

impl TryFrom<&[u8]> for SignetId {
    type Error = TryFromSliceError;

    fn try_from(slice: &[u8]) -> Result<Self, Self::Error> {
        Ok(Self::from_bytes(slice.try_into()?))
    }
}

impl fmt::Debug for SignetId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SignetId(")?;
        fmt_hex(f, &self.bytes)?;
        f.write_str(")")
    }
}

impl SignetId {
    pub(crate) fn from_parts(bytes: [u8; SIGNET_ID_LEN], public_key: PublicKey) -> Self {
        let root: &[u8; N] = bytes[N..].try_into().unwrap();
        let k_v = public_key.derive_vk_key(root);
        Self { bytes, public_key, k_v }
    }

    /// Construct a signet identifier from its 32-byte wire encoding (`pk_seed || root`).
    #[must_use]
    pub fn from_bytes(bytes: &[u8; SIGNET_ID_LEN]) -> Self {
        ensure_init();
        let public_key = PublicKey::from_seed(bytes[..N].try_into().unwrap());
        Self::from_parts(*bytes, public_key)
    }

    /// The 32-byte wire encoding of this signet identifier (`pk_seed || root`).
    pub fn as_bytes(&self) -> &[u8; SIGNET_ID_LEN] {
        &self.bytes
    }

    pub(crate) fn vk_key(&self) -> &[u8; 32] {
        &self.k_v
    }

    pub(crate) fn root(&self) -> &[u8; N] {
        self.bytes[N..].try_into().unwrap()
    }

    /// Verify that `imprint` was made by this signet for `ctx` and an in-memory `message` slice (zero heap allocation).
    ///
    /// Fails closed: returns `Ok(())` only if the imprint is valid. Verify against an expected
    /// [`SignetId`] obtained from a pinned or authenticated channel.
    #[must_use = "imprint verification result must be checked"]
    pub fn verify(&self, ctx: Context<'_>, message: &[u8], imprint: &Imprint) -> Result<(), InvalidImprint> {
        self.verify_bytes(ctx, message, imprint.as_bytes())
    }

    /// Verify a raw 6,480-byte imprint buffer without copying it into an [`Imprint`] (zero heap allocation).
    #[must_use = "imprint verification result must be checked"]
    pub fn verify_bytes(&self, ctx: Context<'_>, message: &[u8], sig: &[u8; IMPRINT_LEN]) -> Result<(), InvalidImprint> {
        let ctx32 = ctx.to_ctx32();
        let r: &[u8; SALT_LEN] = sig[WIRE_SALT_OFF..WIRE_SALT_OFF + SALT_LEN].try_into().unwrap();
        let k_1 = compute_k1(&self.k_v, r, &ctx32);
        let mu = hash_message_slice(&k_1, message);
        self.verify_mu_bytes(r, &mu, sig)
    }

    /// Verify that `imprint` was made by this signet for `ctx` and bytes streamed into [`Sink`]
    /// by `produce` in one salted pass (zero heap allocation).
    ///
    /// Fails closed: returns `Ok(())` only if `produce` succeeds without overflow and the imprint
    /// is valid. For any `std::io::Read` source, call `std::io::copy(&mut reader, sink)` inside
    /// `produce`. Verify against an expected [`SignetId`] obtained from a pinned or authenticated
    /// channel.
    #[must_use = "imprint verification result must be checked"]
    pub fn verify_with<E>(
        &self,
        ctx: Context<'_>,
        imprint: &Imprint,
        produce: impl for<'s> FnOnce(&mut Sink<'s>) -> Result<(), E>,
    ) -> Result<(), VerifyError<E>> {
        let ctx32 = ctx.to_ctx32();
        let k_1 = compute_k1(&self.k_v, imprint.salt(), &ctx32);
        let mut produce = Some(produce);
        let Some((mu, _)) = hash_message_with(&k_1, |sink| produce.take().unwrap()(sink)).map_err(VerifyError::Source)? else {
            return Err(VerifyError::Invalid);
        };
        self.verify_mu_bytes(imprint.salt(), &mu, imprint.as_bytes())?;
        Ok(())
    }

    #[cfg(feature = "std")]
    pub(crate) fn verify_mu(&self, expected_r: &[u8; SALT_LEN], mu: &[u8; 32], imprint: &Imprint) -> Result<(), InvalidImprint> {
        self.verify_mu_bytes(expected_r, mu, imprint.as_bytes())
    }

    pub(crate) fn verify_mu_bytes(&self, expected_r: &[u8; SALT_LEN], mu: &[u8; 32], sig: &[u8; IMPRINT_LEN]) -> Result<(), InvalidImprint> {
        let salt: &[u8; SALT_LEN] = sig[WIRE_SALT_OFF..WIRE_SALT_OFF + SALT_LEN].try_into().unwrap();
        if !ct_eq_32(salt, expected_r) {
            return Err(InvalidImprint);
        }
        let x = compute_subset_digest(&self.k_v, mu);
        let j = BottomAddr::from_x(&x);
        let public = self.public_key.engine(Dispatch::OnCore);
        let fors: &[u8; FORS_SECTION_LEN] = sig[WIRE_FORS_OFF..WIRE_FORS_OFF + FORS_SECTION_LEN].try_into().unwrap();
        let mut node = fors_verify(&public, j, &x, fors);
        for layer in Layer::ALL {
            let wots_off = layer.wots_offset();
            let wots: &[u8; WOTS_LAYER_LEN] = sig[wots_off..wots_off + WOTS_LAYER_LEN].try_into().unwrap();
            let sibs_off = layer.sibs_offset();
            node = verify_layer(&public, layer, j, &node, wots, &sig[sibs_off..sibs_off + layer.sibs_len()]);
        }
        if ct_eq_n(&node, self.root()) { Ok(()) } else { Err(InvalidImprint) }
    }
}

/// A `BLINCS-BLAKE3-q1e10-128-hc8-f16a10-soa-t3-7-7-7-14` (`PID = 0x5F`) signet (bearer authority derived from
/// a 32-byte master seed, retaining the `258 KiB` 2-level van Emde Boas layer-3 internal Merkle cache).
#[cfg(feature = "std")]
pub struct Signet {
    seed: [u8; SEED_LEN],
    secret_key: SecretKey,
    id: SignetId,
    top_cache: TopCache,
}

#[cfg(feature = "std")]
impl fmt::Debug for Signet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signet({:?})", self.id)
    }
}

/// Pure key-generation seed combiner (`SPEC.md`, "Key-derivation contexts").
#[cfg(feature = "std")]
pub(crate) fn generate_seed(local: &[u8; 32], os: &[u8; 32]) -> [u8; SEED_LEN] {
    let mut material = [0u8; 64];
    material[..32].copy_from_slice(local);
    material[32..].copy_from_slice(os);
    derive_key(CTX_GENERATE_SIGNET, &material)
}

#[cfg(feature = "std")]
impl Signet {
    /// Generate a fresh signet by mixing a domain-separated ratcheting draw from `randomness`
    /// with fresh OS cryptographic randomness (`getrandom`). Persist [`Signet::seed`] securely
    /// if you need to reload this signet.
    pub fn generate(randomness: &Randomness) -> io::Result<Self> {
        let seed = generate_seed(&randomness.draw_for_keygen()?, &read_os_randomness()?);
        Ok(Self::from_seed(&seed))
    }

    /// Derive a signet from a persisted 32-byte master `seed`, deriving independent uniform
    /// `(S, pk_seed)` and building the `258 KiB` cached layer-3 internal Merkle tree on the
    /// calling thread.
    ///
    /// Performs no entropy check on `seed`. For creating new signets, use [`Signet::generate`].
    #[must_use]
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        ensure_init();
        let secret_key = SecretKey::derive(seed);
        let pk_seed = first_n(&derive_key(CTX_PUBLIC_SEED, seed));
        Self::from_key_parts(*seed, secret_key, pk_seed)
    }

    fn from_key_parts(seed: [u8; SEED_LEN], secret_key: SecretKey, pk_seed: [u8; N]) -> Self {
        let public_key = PublicKey::from_seed(&pk_seed);
        let top_cache = build_top_cache(&secret_key, &public_key);

        let mut id_bytes = [0u8; SIGNET_ID_LEN];
        id_bytes[..N].copy_from_slice(&pk_seed);
        id_bytes[N..].copy_from_slice(top_cache.root());
        Self { seed, secret_key, id: SignetId::from_parts(id_bytes, public_key), top_cache }
    }

    #[cfg(test)]
    pub(crate) fn from_raw_keys_for_test(s: [u8; 32], pk_seed: [u8; N]) -> Self {
        ensure_init();
        Self::from_key_parts([0u8; SEED_LEN], SecretKey::from_raw(s), pk_seed)
    }

    /// The 32-byte master seed from which this signet was derived.
    pub fn seed(&self) -> &[u8; SEED_LEN] {
        &self.seed
    }

    /// The 32-byte identifier of this signet (`pk_seed || root`).
    pub fn id(&self) -> SignetId {
        self.id
    }

    fn build_imprint(&self, r: &[u8; SALT_LEN], mu: &[u8; 32]) -> Imprint {
        let x = compute_subset_digest(self.id.vk_key(), mu);
        let j = BottomAddr::from_x(&x);
        let sig = sign_superwave(&self.secret_key, &self.id.public_key, r, j, &x, &self.top_cache);
        #[cfg(feature = "glitch-hardening")]
        {
            let sig2 = sign_superwave(&self.secret_key, &self.id.public_key, r, j, &x, &self.top_cache);
            assert!(ct_eq_imprint(&sig, &sig2), "internal error: glitch-hardening double-sign mismatch detected");
        }
        Imprint(sig)
    }

    pub(crate) fn imprint_with_draw(&self, opt_rand: &[u8; 32], ctx: Context<'_>, message: &[u8]) -> Imprint {
        ensure_init();
        let ctx32 = ctx.to_ctx32();
        let k_salt = self.secret_key.derive_salt_key(self.id.as_bytes(), opt_rand, &ctx32);
        let r = hash_message_slice(&k_salt, message);
        let k_1 = compute_k1(self.id.vk_key(), &r, &ctx32);
        let mu = hash_message_slice(&k_1, message);
        let imprint = self.build_imprint(&r, &mu);
        assert!(self.id.verify(ctx, message, &imprint).is_ok(), "internal error: generated imprint failed self-verification");
        imprint
    }

    pub(crate) fn imprint_with_draw_stream<E>(
        &self,
        opt_rand: &[u8; 32],
        ctx: Context<'_>,
        produce: impl for<'s> Fn(&mut Sink<'s>) -> Result<(), E>,
    ) -> Result<Imprint, ImprintError<E>> {
        ensure_init();
        let ctx32 = ctx.to_ctx32();
        let k_salt = self.secret_key.derive_salt_key(self.id.as_bytes(), opt_rand, &ctx32);
        let Some((r, len1)) = hash_message_with(&k_salt, &produce).map_err(ImprintError::Source)? else {
            return Err(ImprintError::LengthOverflow);
        };
        let k_1 = compute_k1(self.id.vk_key(), &r, &ctx32);
        let Some(pass2) = hash_message_with_recheck(&k_1, &k_salt, &produce).map_err(ImprintError::Source)? else {
            return Err(ImprintError::LengthOverflow);
        };
        if len1 != pass2.total_bytes || !ct_eq_32(&r, &pass2.recheck_salt) {
            return Err(ImprintError::StreamChanged);
        }
        let imprint = self.build_imprint(&r, &pass2.digest);
        assert!(self.id.verify_mu(&r, &pass2.digest, &imprint).is_ok(), "internal error: generated imprint failed self-verification");
        Ok(imprint)
    }

    /// Sign an in-memory `message` under `ctx`, returning a 6,480-byte [`Imprint`].
    ///
    /// Draws 32 fresh bytes from the OS CSPRNG mixed with `randomness` and self-verifies the
    /// generated imprint before returning. Panics if the OS CSPRNG fails or self-verification fails.
    /// Keep aggregate signing below 10 billion ($10^{10}$) imprints per key (see `SECURITY.md`).
    #[must_use]
    pub fn imprint(&self, randomness: &Randomness, ctx: Context<'_>, message: &[u8]) -> Imprint {
        let opt_rand = randomness.draw();
        self.imprint_with_draw(&opt_rand, ctx, message)
    }

    /// Sign bytes streamed into [`Sink`] by `produce` under `ctx`, returning a 6,480-byte [`Imprint`].
    ///
    /// `produce` is called **twice** and must emit identical bytes both times (for example, by
    /// opening a fresh reader or seeking to byte 0 on each call). Returns
    /// `Err(ImprintError::StreamChanged)` if the bytes or length change between passes,
    /// `Err(ImprintError::Source(e))` if `produce` returns an error, or
    /// `Err(ImprintError::LengthOverflow)` if the stream exceeds `u64::MAX` bytes. Panics if the
    /// OS CSPRNG fails. Keep aggregate signing below 10 billion ($10^{10}$) imprints per key.
    pub fn imprint_with<E>(
        &self,
        randomness: &Randomness,
        ctx: Context<'_>,
        produce: impl for<'s> Fn(&mut Sink<'s>) -> Result<(), E>,
    ) -> Result<Imprint, ImprintError<E>> {
        let opt_rand = randomness.draw();
        self.imprint_with_draw_stream(&opt_rand, ctx, produce)
    }
}
