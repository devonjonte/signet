use crate::ImprintError;
use crate::params::{PublicKey, R_LEN, SecretKey, ct_eq_32, derive_digest_from_h1, derive_k_msg, ensure_init};
use blake3_servil_core::throughput::TreeHasher;
use blake3_servil_core::{Mode, convenience};
pub(crate) use blincs_verify::__internal::hash_message_slice;
use core::fmt;
#[cfg(feature = "std")]
use std::io::{self, ErrorKind, Write};

const SMALL_SLICE_LIMIT: usize = 16_384;

/// Streaming byte sink passed to `Signet::imprint_with` and [`crate::CompactSignet::imprint_with_into`].
///
/// Feed raw message bytes via [`Sink::update`] (or `std::io::Write` / `std::io::copy` when the
/// `std` feature is enabled).
/// The underlying keyed-BLAKE3 key (`SK_prf` or `K_msg`) is initialized before the caller's closure
/// runs and is never exposed through this type. Because `Sink<'a>` contains `&'a mut Hasher`,
/// each invocation binds a distinct invariant lifetime, so nested callbacks cannot swap two sinks
/// in safe Rust:
///
/// ```compile_fail
/// use blincs::{Randomness, Signet};
///
/// fn cannot_swap(sk: &Signet, rng: &Randomness) {
///     let _ = sk.imprint_with(rng, |outer| {
///         let _ = sk.imprint_with(rng, |inner| {
///             std::mem::swap(outer, inner);
///             Ok::<(), std::io::Error>(())
///         });
///         Ok::<(), std::io::Error>(())
///     });
/// }
/// ```
/// ```compile_fail
/// use blincs::{Randomness, Signet};
///
/// fn cannot_capture_mut_reader(sk: &Signet, rng: &Randomness, mut cursor: std::io::Cursor<&[u8]>) {
///     let _ = sk.imprint_with(rng, |sink| {
///         std::io::copy(&mut cursor, sink)?;
///         Ok::<(), std::io::Error>(())
///     });
/// }
/// ```
pub struct Sink<'a> {
    hasher: &'a mut convenience::Hasher,
    recheck_hasher: Option<&'a mut convenience::Hasher>,
    total_bytes: u64,
    overflowed: bool,
}

impl fmt::Debug for Sink<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sink").field("total_bytes", &self.total_bytes).field("overflowed", &self.overflowed).finish()
    }
}

impl<'a> Sink<'a> {
    fn new(hasher: &'a mut convenience::Hasher, recheck_hasher: Option<&'a mut convenience::Hasher>) -> Self {
        Self { hasher, recheck_hasher, total_bytes: 0, overflowed: false }
    }

    fn push(&mut self, bytes: &[u8]) -> bool {
        if self.overflowed {
            return false;
        }
        let Some(total) = u64::try_from(bytes.len()).ok().and_then(|n| self.total_bytes.checked_add(n)) else {
            self.overflowed = true;
            return false;
        };
        self.total_bytes = total;
        if let Some(recheck) = &mut self.recheck_hasher {
            for chunk in bytes.chunks(SMALL_SLICE_LIMIT) {
                self.hasher.update(chunk);
                recheck.update(chunk);
            }
        } else {
            self.hasher.update(bytes);
        }
        true
    }

    /// Feed a slice of message bytes into the raw keyed-BLAKE3 stream (`R` or `H_msg`).
    ///
    /// If the cumulative byte count would exceed `u64::MAX`, the sink enters a sticky overflowed
    /// state and ignores subsequent writes.
    pub fn update(&mut self, bytes: &[u8]) {
        let _ = self.push(bytes);
    }

    #[cfg(all(test, feature = "std"))]
    pub(crate) fn set_total_for_test(&mut self, total: u64) {
        self.total_bytes = total;
    }
}

#[cfg(feature = "std")]
impl Write for Sink<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !self.push(buf) {
            return Err(io::Error::new(ErrorKind::InvalidData, "stream length exceeds u64::MAX"));
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[inline]
fn derive_r_from_slice(sk_prf: &[u8; 32], opt_rand: &[u8; 32], message: &[u8]) -> [u8; R_LEN] {
    ensure_init();
    if message.len() <= 32 {
        let mut blk = [0u8; 64];
        blk[..32].copy_from_slice(opt_rand);
        blk[32..32 + message.len()].copy_from_slice(message);
        return *TreeHasher::new(Mode::Keyed(sk_prf)).on_this_core().compress_at(&blk[..32 + message.len()], 0).as_bytes();
    }
    let mut h = convenience::Hasher::new(Mode::Keyed(sk_prf), None);
    h.update(opt_rand);
    h.update(message);
    *h.finalize().as_bytes()
}

/// Derive `(R, h_1, digest)` for an in-memory message slice (shared by `Signet` and `CompactSignet`).
pub(crate) fn derive_r_digest_from_slice(sk: &SecretKey, pk: &PublicKey, opt_rand: &[u8; 32], message: &[u8]) -> ([u8; R_LEN], [u8; 32]) {
    let r = derive_r_from_slice(sk.sk_prf(), opt_rand, message);
    let pub_th = pk.pub_on_core();
    let k_msg = derive_k_msg(&pub_th, &r);
    let h1 = hash_message_slice(&k_msg, message);
    let digest = derive_digest_from_h1(&pub_th, &h1);
    (r, digest)
}

pub(crate) struct StreamDigests {
    pub(crate) r: [u8; R_LEN],
    pub(crate) h1: [u8; 32],
    pub(crate) digest: [u8; 32],
}

/// Derive `(R, h_1, digest)` for a streamed message in two passes with fail-closed pass-2 `R`
/// recheck under `SK_prf` (shared by `Signet::imprint_with` and `CompactSignet::imprint_with_into`).
pub(crate) fn derive_r_h1_digest_from_stream<E>(
    sk: &SecretKey,
    pk: &PublicKey,
    opt_rand: &[u8; 32],
    feed: impl for<'s> Fn(&mut Sink<'s>) -> Result<(), E>,
) -> Result<StreamDigests, ImprintError<E>> {
    ensure_init();
    // Pass 1: R = Π_32(SK_prf, opt_rand || M_1).
    let (r, len1) = {
        let mut h = convenience::Hasher::new(Mode::Keyed(sk.sk_prf()), None);
        h.update(opt_rand);
        let mut sink = Sink::new(&mut h, None);
        feed(&mut sink).map_err(ImprintError::Producer)?;
        let (overflowed, total_bytes) = (sink.overflowed, sink.total_bytes);
        if overflowed || total_bytes > u64::MAX - 32 {
            return Err(ImprintError::StreamTooLong);
        }
        (*h.finalize().as_bytes(), total_bytes)
    };

    let pub_th = pk.pub_on_core();
    let k_msg = derive_k_msg(&pub_th, &r);

    // Pass 2: simultaneously compute h_1 = Π_32(K_msg, M_2) and recheck R_2 = Π_32(SK_prf, opt_rand || M_2).
    let (h1, r_recheck, len2) = {
        let mut primary = convenience::Hasher::new(Mode::Keyed(&k_msg), None);
        let mut recheck = convenience::Hasher::new(Mode::Keyed(sk.sk_prf()), None);
        recheck.update(opt_rand);
        let mut sink = Sink::new(&mut primary, Some(&mut recheck));
        feed(&mut sink).map_err(ImprintError::Producer)?;
        let (overflowed, total_bytes) = (sink.overflowed, sink.total_bytes);
        if overflowed || total_bytes > u64::MAX - 32 {
            return Err(ImprintError::StreamTooLong);
        }
        (*primary.finalize().as_bytes(), *recheck.finalize().as_bytes(), total_bytes)
    };

    if len1 != len2 || !ct_eq_32(&r, &r_recheck) {
        return Err(ImprintError::StreamChanged);
    }
    let digest = derive_digest_from_h1(&pub_th, &h1);
    Ok(StreamDigests { r, h1, digest })
}
