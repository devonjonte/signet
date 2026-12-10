//! BLINCS (`SLINCS-128[BLAKE3]`, `PID = 0x67`) — stateless post-quantum digital signatures in
//! Rust on standard unmodified BLAKE3.
//!
//! **Pre-1.0 Candidate (Path to Official):** wire formats and APIs may still change before 1.0,
//! and no independent human cryptographic audit has been performed. See `SECURITY.md` for details.
//!
//! - **Sizes:** 64-byte verifying key ([`SignetId`] = `P || root32`, zero `CR` term), 7,632-byte
//!   signature ([`Imprint`], wave-major FORS + interleaved `wots[l] || ht_auth[l]` across
//!   `[7, 7, 8, 12]`), 64-byte explicit independent keypair seed (`sk_seed || pk_seed P`).
//! - **Standard BLAKE3:** every call uses literal unmodified BLAKE3 `keyed_hash` (`t = 0`,
//!   `data || addr_8` little-endian, no custom flags, no `t != 0` counter tricks).
//! - **Zero grinding (`g = 0`, `p_fail = 0`):** strictly constant-time Signing with default-on
//!   pre-release self-verification (`blincs#30` fault-attack countermeasure).
//! - **Signing budget:** `139.8 b` (`U = 1`), `129.2 b` (`U = 10^{15}`), and `99.3 b` even at
//!   `100×` overuse (`10^{11}` signatures) with zero mutable signing state.
//! - **Threading & memory:** `Signet` and `Randomness` are `Send + Sync` and run strictly on the
//!   calling thread (zero background threads). Host top-tree cache is `64 KiB` (`h = 1..=11`);
//!   embedded `#![no_std]` [`CompactSignet`] uses a `4 KiB` Flash cache (`h = 5..=11`); standalone
//!   `blincs-verify` (`#![forbid(unsafe_code)]`) provides zero-allocation monotonic forward
//!   streaming verification with in-place chunked `BinFold`.
//!
//! ```no_run
//! use std::io::ErrorKind;
//! use blincs::{Randomness, Signet, SignetId};
//!
//! match Randomness::create("/var/lib/myapp/blincs.salt") {
//!     Ok(()) => {}
//!     Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
//!     Err(e) => return Err(e.into()),
//! }
//! let randomness = Randomness::initialize("/var/lib/myapp/blincs.salt")?;
//!
//! let publisher = Signet::generate(&randomness)?;
//! let seed = *publisher.seed();
//! let expected_publisher: SignetId = publisher.id();
//!
//! let publisher = Signet::from_seed(&seed);
//! let imprint = publisher.imprint(&randomness, b"hello, world");
//! expected_publisher.verify(b"hello, world", &imprint)?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![cfg_attr(not(feature = "std"), no_std)]
#![deny(unsafe_code)]

mod compact;
mod content;
mod few_time;
mod one_time;
mod params;
#[cfg(feature = "std")]
mod randomness;

#[cfg(all(test, feature = "std"))]
mod test;

pub use blincs_verify::{IMPRINT_LEN, InvalidImprint, PID, SIGNET_ID_LEN, SUITE_NAME, SignetId, VerifyError, VerifySink};
pub use compact::{CompactSignet, TOP_CACHE_SLOTS};
pub use content::Sink;
pub use params::{SEED_LEN, TOP_CACHE_LEN};
#[cfg(feature = "std")]
pub use randomness::Randomness;

use core::array::TryFromSliceError;
use core::borrow::Borrow;
use core::error::Error;
use core::fmt;
#[cfg(feature = "std")]
use few_time::fors_sign_host;
#[cfg(feature = "std")]
use one_time::{TopCache, build_top_cache, pack_wire, sign_hypertree_host};
#[cfg(feature = "std")]
use params::{
    CTX_GENERATE_PK_SEED, CTX_GENERATE_SK_SEED, HtCoords, PublicKey, R_LEN, SecretKey, derive_key, ensure_init, finalize_imprint, parse_digest, split_seed,
};
#[cfg(feature = "std")]
use std::io;

/// Error returned by `Signet::imprint_with` and [`CompactSignet::imprint_with_into`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImprintError<E> {
    /// The caller's producer returned different bytes on pass 2 than on pass 1.
    StreamChanged,
    /// The streamed message exceeded `u64::MAX - 32` bytes.
    StreamTooLong,
    /// The caller's message producer returned an error.
    Producer(E),
}

impl<E: fmt::Display> fmt::Display for ImprintError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StreamChanged => f.write_str("stream changed between signing passes"),
            Self::StreamTooLong => f.write_str("streamed message exceeds u64::MAX - 32 bytes"),
            Self::Producer(e) => write!(f, "message producer failed: {e}"),
        }
    }
}

impl<E: Error + 'static> Error for ImprintError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Producer(e) => Some(e),
            Self::StreamChanged | Self::StreamTooLong => None,
        }
    }
}

/// A 7,632-byte `BLINCS` (`SLINCS-128[BLAKE3]`, `PID = 0x67`) stateless signature.
#[derive(Clone, PartialEq, Eq)]
pub struct Imprint([u8; IMPRINT_LEN]);

impl Imprint {
    /// Construct an `Imprint` from its exact 7,632-byte wire encoding.
    #[inline]
    pub fn from_bytes(bytes: &[u8; IMPRINT_LEN]) -> Self {
        Self(*bytes)
    }

    /// View the exact 7,632-byte wire encoding.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; IMPRINT_LEN] {
        &self.0
    }
}

impl AsRef<[u8]> for Imprint {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Borrow<[u8; IMPRINT_LEN]> for Imprint {
    #[inline]
    fn borrow(&self) -> &[u8; IMPRINT_LEN] {
        &self.0
    }
}

impl TryFrom<&[u8]> for Imprint {
    type Error = TryFromSliceError;

    #[inline]
    fn try_from(slice: &[u8]) -> Result<Self, Self::Error> {
        let arr: &[u8; IMPRINT_LEN] = slice.try_into()?;
        Ok(Self(*arr))
    }
}

impl fmt::Debug for Imprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Imprint").field(&format_args!("{} bytes", IMPRINT_LEN)).finish()
    }
}

/// Host `BLINCS` (`PID = 0x67`) signing key holding the 64-byte `(sk_seed || pk_seed)` seed and
/// `64 KiB` cached top-layer internal Merkle tree (`h = 1..=11`).
#[cfg(feature = "std")]
#[derive(Clone)]
pub struct Signet {
    seed: [u8; SEED_LEN],
    sk: SecretKey,
    pk: PublicKey,
    top_cache: TopCache,
}

#[cfg(feature = "std")]
impl Signet {
    /// Generate a fresh `Signet` by mixing OS entropy with `randomness`.
    pub fn generate(randomness: &Randomness) -> io::Result<Self> {
        ensure_init();
        let mixed = randomness.draw_for_keygen()?;
        let sk_seed = derive_key(CTX_GENERATE_SK_SEED, &mixed);
        let pk_seed = derive_key(CTX_GENERATE_PK_SEED, &mixed);
        let mut seed = [0u8; SEED_LEN];
        seed[..32].copy_from_slice(&sk_seed);
        seed[32..64].copy_from_slice(&pk_seed);
        Ok(Self::from_seed(&seed))
    }

    /// Deterministically derive a `Signet` (and build its `64 KiB` L3 cache) from an explicit
    /// 64-byte keypair seed (`sk_seed (32 B) || pk_seed P (32 B)`).
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        ensure_init();
        let (sk_seed, pk_seed) = split_seed(seed);
        let sk = SecretKey::from_sk_seed(&sk_seed);
        let top_cache = build_top_cache(&sk, &pk_seed);
        let pk = PublicKey::from_parts(pk_seed, top_cache.root32());
        Self { seed: *seed, sk, pk, top_cache }
    }

    /// The 64-byte persisted keypair seed (`sk_seed || pk_seed`).
    #[inline]
    pub fn seed(&self) -> &[u8; SEED_LEN] {
        &self.seed
    }

    /// The 64-byte verifying key (`SignetId = P || root32`).
    #[inline]
    pub fn id(&self) -> SignetId {
        SignetId::from_bytes(&self.pk.vk_bytes())
    }

    /// Sign an in-memory `message` with hedged randomness from `randomness`.
    ///
    /// **Crash-Only contract:** signing panics immediately on an OS CSPRNG error, a pre-release
    /// self-verification failure, or a `glitch-hardening` pass mismatch. Build production signers
    /// with `panic = "abort"` and never wrap signing in `std::panic::catch_unwind`.
    pub fn imprint(&self, randomness: &Randomness, message: &[u8]) -> Imprint {
        let opt_rand = randomness.draw();
        self.imprint_with_opt_rand(&opt_rand, message)
    }

    /// Stream-sign a message provided by `feed` (`feed` is invoked twice and verified fail-closed
    /// under `SK_prf` to reject concurrent stream mutation).
    pub fn imprint_with<E>(&self, randomness: &Randomness, feed: impl for<'s> Fn(&mut Sink<'s>) -> Result<(), E>) -> Result<Imprint, ImprintError<E>> {
        let opt_rand = randomness.draw();
        let sd = crate::content::derive_r_h1_digest_from_stream(&self.sk, &self.pk, &opt_rand, feed)?;
        let mut out = [0u8; IMPRINT_LEN];
        finalize_imprint(&mut out, |buf| self.sign_once(&sd.r, &sd.digest, buf), |buf| self.id().__verify_prehashed_h1(&sd.r, &sd.h1, buf));
        Ok(Imprint(out))
    }

    pub(crate) fn imprint_with_opt_rand(&self, opt_rand: &[u8; 32], message: &[u8]) -> Imprint {
        let mut out = [0u8; IMPRINT_LEN];
        finalize_imprint(
            &mut out,
            |buf| {
                let (r, digest) = crate::content::derive_r_digest_from_slice(&self.sk, &self.pk, opt_rand, message);
                self.sign_once(&r, &digest, buf);
            },
            |buf| self.id().verify_bytes(message, buf).is_ok(),
        );
        Imprint(out)
    }

    #[inline(never)]
    fn sign_once(&self, r: &[u8; R_LEN], digest: &[u8; 32], out: &mut [u8; IMPRINT_LEN]) {
        let (leaf, fidx) = parse_digest(digest);
        let coords = HtCoords::from_leaf(leaf);

        let fors = fors_sign_host(&self.sk, &self.pk, leaf, &fidx);
        let ht = sign_hypertree_host(&self.sk, &self.pk, &self.top_cache, coords, &fors.fors_root);

        pack_wire(r, &fors.fors_sk, &fors.fors_auth, &ht, out);
    }
}

#[cfg(feature = "std")]
impl fmt::Debug for Signet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signet").field("id", &self.id()).finish_non_exhaustive()
    }
}
