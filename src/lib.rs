//! BLINCS — stateless post-quantum digital signatures in Rust (`BLINCS-128`, `PID = 0x63`).
//!
//! **Pre-1.0 experimental software (unsupported):** wire formats and APIs may change before 1.0,
//! and no independent human cryptographic audit has been performed. See `SECURITY.md` for details.
//!
//! - **Sizes:** 32-byte verifying key ([`SignetId`] = `K_V`), 6,520-byte signature ([`Imprint`],
//!   carrying the 24-byte `pk_seed` bound via `K_V`), 32-byte persisted seed (`Signet::seed`).
//! - **Standard BLAKE3:** every structured domain (`0x1..0xD`) uses a single `<= 64 B` BLAKE3
//!   compression at counter `t < 2^58`, bit-for-bit identical to standard unmodified BLAKE3 keyed
//!   XOF sought to byte offset `64 * t` (64-byte XOF blocks for secret PRF domains `0x4`/`0x8`).
//! - **Signing budget:** `>= 130` bits exact-rational security at $q_s = 10^9$ signatures across
//!   $U = 10^{15}$ concurrent users (`130.77` bits at $U = 10^{15}$, `133.07` bits at $U = 2^{40}$, `141.77` bits at $U = 1$),
//!   degrading gracefully on budget overrun (`116.4` bits at $10^{10}$, `76.8` bits at $10^{11}$);
//!   no counters or mutable signing state required.
//! - **Threading & memory:** `Signet` and `Randomness` are `Send + Sync` and run strictly on the
//!   calling thread (zero background threads). Secret material is not zeroized on drop; it stays
//!   in process memory until exit.
//! - **Platform support:** `std` (`Signet`, `Randomness`) supports Linux (`getrandom(2)` +
//!   `O_NOFOLLOW`) and macOS (`getentropy(2)` + `O_NOFOLLOW`). Embedded `#![no_std]`
//!   (`default-features = false` for [`CompactSignet`] with `16 KiB` Flash top-tree cache
//!   `h = 7..=16`, or standalone `blincs-verify` with `0 B` lookup tables, `#![forbid(unsafe_code)]`,
//!   and single-pass forward-streaming verification) builds on any Rust target including Arm
//!   Cortex-M33/M55 and WASM.
//!
//! Applications needing domain separation across protocols prepend their own protocol tag to the
//! message bytes. Enable Cargo feature **`glitch-hardening`** (off by default) on physically
//! exposed hardware to run two independent signing passes and compare them in constant time before
//! pre-release self-verification.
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

pub use blincs_verify::{IMPRINT_LEN, InvalidImprint, PID, SIGNET_ID_LEN, SUITE_NAME, SignetId, StreamVerifyError, VerifyError, VerifySink};
pub use compact::{CompactSignet, TOP_CACHE_SLOTS};
pub use content::Sink;
pub use params::{SEED_LEN, TOP_CACHE_LEN};
#[cfg(feature = "std")]
pub use randomness::Randomness;

#[cfg(all(feature = "std", feature = "glitch-hardening"))]
use blake3_servil_core::{Hash, convenience};
#[cfg(feature = "std")]
use coding::find_subset_counter;
use core::array::TryFromSliceError;
use core::borrow::Borrow;
use core::error::Error;
use core::fmt;
#[cfg(feature = "std")]
use engine::Dispatch;
#[cfg(feature = "std")]
use few_time::fors_sign_host;
#[cfg(feature = "std")]
use one_time::{TopCache, build_top_cache, pack_wave_major_wire, sign_hypertree_host};
#[cfg(feature = "std")]
use params::{CTX_GENERATE_SIGNET, CTX_PUBLIC_SEED, HtCoords, PublicKey, SALT_LEN, SecretKey, derive_key, ensure_init, expand_pub_key, first_pk_seed};
#[cfg(feature = "std")]
use std::io;

/// Error returned by `Signet::imprint_with` and [`CompactSignet::imprint_with_into`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImprintError<E> {
    /// The caller's producer returned different bytes on pass 2 than on pass 1.
    StreamChanged,
    /// The streamed message exceeded `u64::MAX` bytes.
    StreamTooLong,
    /// The caller's message producer returned an error.
    Producer(E),
}

impl<E: fmt::Display> fmt::Display for ImprintError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StreamChanged => f.write_str("stream changed between signing passes"),
            Self::StreamTooLong => f.write_str("streamed message exceeds u64::MAX bytes"),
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

/// A 6,520-byte `BLINCS-128` (`PID = 0x63`) stateless signature.
#[derive(Clone, PartialEq, Eq)]
pub struct Imprint([u8; IMPRINT_LEN]);

impl Imprint {
    /// Construct an `Imprint` from its exact 6,520-byte wire encoding.
    #[inline]
    pub fn from_bytes(bytes: &[u8; IMPRINT_LEN]) -> Self {
        Self(*bytes)
    }

    /// View the exact 6,520-byte wire encoding.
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

/// Host `BLINCS-128` (`PID = 0x63`) signing key holding the 32-byte seed and `1.0 MiB` cached
/// top-layer internal Merkle tree (`h = 1..=16`).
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
        let seed = derive_key(CTX_GENERATE_SIGNET, &mixed);
        Ok(Self::from_seed(&seed))
    }

    /// Deterministically derive a `Signet` (and build its `1.0 MiB` L2 cache) from a 32-byte seed.
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        ensure_init();
        let sk = SecretKey::from_seed(seed);
        let pk_seed = first_pk_seed(&derive_key(CTX_PUBLIC_SEED, seed));
        let pub_key = expand_pub_key(&pk_seed);
        let top_cache = build_top_cache(&sk, pub_key);
        let root = top_cache.root();
        let pk = PublicKey::from_root(pk_seed, root);
        Self { seed: *seed, sk, pk, top_cache }
    }

    /// The 32-byte persisted master seed.
    #[inline]
    pub fn seed(&self) -> &[u8; SEED_LEN] {
        &self.seed
    }

    /// The 32-byte verifying key (`SignetId = K_V`).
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
    /// under `K_salt` to reject concurrent stream mutation).
    pub fn imprint_with<E>(&self, randomness: &Randomness, feed: impl for<'s> Fn(&mut Sink<'s>) -> Result<(), E>) -> Result<Imprint, ImprintError<E>> {
        let opt_rand = randomness.draw();
        let (r, mu) = crate::content::derive_r_mu_from_stream(&self.sk, &self.pk, &opt_rand, feed)?;
        let mut out = [0u8; IMPRINT_LEN];
        self.sign_once(&r, &mu, &mut out);
        #[cfg(feature = "glitch-hardening")]
        {
            let h1 = *convenience::hash(&out).as_bytes();
            self.sign_once(&r, &mu, &mut out);
            let h2 = *convenience::hash(&out).as_bytes();
            assert!(Hash::from_bytes(core::hint::black_box(h1)) == core::hint::black_box(h2), "BLINCS glitch-hardening: two signing passes disagreed");
        }
        assert!(self.id().__verify_prehashed_mu(&mu, &out), "BLINCS pre-release self-verify failed");
        Ok(Imprint(out))
    }

    pub(crate) fn imprint_with_opt_rand(&self, opt_rand: &[u8; 32], message: &[u8]) -> Imprint {
        let mut out = [0u8; IMPRINT_LEN];
        let (r, mu) = crate::content::derive_r_mu_from_slice(&self.sk, &self.pk, opt_rand, message);
        self.sign_once(&r, &mu, &mut out);
        #[cfg(feature = "glitch-hardening")]
        {
            let h1 = *convenience::hash(&out).as_bytes();
            let (r2, mu2) = crate::content::derive_r_mu_from_slice(&self.sk, &self.pk, opt_rand, message);
            self.sign_once(&r2, &mu2, &mut out);
            let h2 = *convenience::hash(&out).as_bytes();
            assert!(Hash::from_bytes(core::hint::black_box(h1)) == core::hint::black_box(h2), "BLINCS glitch-hardening: two signing passes disagreed");
        }
        assert!(self.id().verify_bytes(message, &out).is_ok(), "BLINCS pre-release self-verify failed");
        Imprint(out)
    }

    #[inline(never)]
    fn sign_once(&self, r: &[u8; SALT_LEN], mu: &[u8; 32], out: &mut [u8; IMPRINT_LEN]) {
        let kv_eng = self.pk.kv_engine(Dispatch::Bulk);
        let (ctr_f, subset) = find_subset_counter(&kv_eng, mu);
        let coords = HtCoords::from_j(subset.j);

        let fors = fors_sign_host(&self.sk, &self.pk, coords.j, &subset.fors_idx);
        let ht = sign_hypertree_host(&self.sk, &self.pk, &self.top_cache, coords, &fors.val0);

        pack_wave_major_wire(
            r,
            self.pk.pk_seed(),
            ctr_f,
            &ht.ctr_w,
            &ht.ckpts,
            &fors.raw_leaves,
            &ht.wots,
            &fors.sibs,
            &ht.sibs_l0,
            &ht.sibs_l1,
            &ht.sibs_l2,
            out,
        );
    }
}

#[cfg(feature = "std")]
impl fmt::Debug for Signet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signet").field("id", &self.id()).finish_non_exhaustive()
    }
}
