use crate::ImprintError;
use crate::params::{PublicKey, SecretKey, ct_eq_32, ensure_init};
#[cfg(feature = "std")]
use blake3_servil_core::throughput::TreeHasher;
use blake3_servil_core::{Mode, convenience};
use core::fmt;
#[cfg(feature = "std")]
use std::io::{self, ErrorKind, Write};

const SMALL_SLICE_LIMIT: usize = 16_384;

/// Streaming byte sink passed to `Signet::imprint_with`, [`crate::CompactSignet::imprint_with_into`],
/// and [`crate::SignetId::verify_with`].
///
/// Feed raw message bytes via [`Sink::update`] (or `std::io::Write` / `std::io::copy` when the
/// `std` feature is enabled).
/// The underlying keyed-BLAKE3 key (`K_salt` or `K_1`) is initialized before the caller's closure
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

    /// Feed a slice of message bytes into the raw keyed-BLAKE3 stream (`H_SALT` or `H_MSG`).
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

/// Hash a raw message slice `M` directly under 32-byte key `key` (`H_SALT` or `H_MSG`, `BLINCS_SPEC.tex` §2).
pub(crate) fn hash_message_slice(key: &[u8; 32], message: &[u8]) -> [u8; 32] {
    ensure_init();
    #[cfg(feature = "std")]
    {
        if message.len() <= SMALL_SLICE_LIMIT {
            *TreeHasher::new(Mode::Keyed(key)).on_this_core().hash(message).as_bytes()
        } else {
            *TreeHasher::new(Mode::Keyed(key)).hash(message).as_bytes()
        }
    }
    #[cfg(not(feature = "std"))]
    {
        *convenience::hash_with(Mode::Keyed(key), message).as_bytes()
    }
}

/// Stream a raw message from `produce` under 32-byte key `key` (`H_SALT` pass 1 or `H_MSG` on verify).
/// Returns `Ok(None)` if the sink overflowed `u64::MAX`, `Ok(Some((digest, total_bytes)))` on
/// normal completion, or `Err(e)` if `produce` returned an error.
#[inline(never)]
pub(crate) fn hash_message_with<E>(key: &[u8; 32], mut produce: impl for<'s> FnMut(&mut Sink<'s>) -> Result<(), E>) -> Result<Option<([u8; 32], u64)>, E> {
    ensure_init();
    let mut primary = convenience::Hasher::new(Mode::Keyed(key), None);
    let mut sink = Sink::new(&mut primary, None);
    produce(&mut sink)?;
    let (overflowed, total_bytes) = (sink.overflowed, sink.total_bytes);
    if overflowed {
        return Ok(None);
    }
    Ok(Some((*primary.finalize().as_bytes(), total_bytes)))
}

pub(crate) struct StreamRecheck {
    pub(crate) digest: [u8; 32],
    pub(crate) recheck_salt: [u8; 32],
    pub(crate) total_bytes: u64,
}

/// Stream pass 2 of `imprint_with`: feed each `&[u8]` chunk simultaneously into `H_MSG(k_1; M_2)`
/// and `H_SALT(k_salt; M_2)` (zero unkeyed hashing, zero extra I/O pass) so the signer verifies
/// `M_2 == M_1` under the secret key `k_salt` fail-closed before building an imprint.
#[inline(never)]
pub(crate) fn hash_message_with_recheck<E>(
    k_1: &[u8; 32],
    k_salt: &[u8; 32],
    produce: impl for<'s> Fn(&mut Sink<'s>) -> Result<(), E>,
) -> Result<Option<StreamRecheck>, E> {
    ensure_init();
    let mut primary = convenience::Hasher::new(Mode::Keyed(k_1), None);
    let mut recheck = convenience::Hasher::new(Mode::Keyed(k_salt), None);
    let mut sink = Sink::new(&mut primary, Some(&mut recheck));
    produce(&mut sink)?;
    let (overflowed, total_bytes) = (sink.overflowed, sink.total_bytes);
    if overflowed {
        return Ok(None);
    }
    let digest = *primary.finalize().as_bytes();
    let recheck_salt = *recheck.finalize().as_bytes();
    Ok(Some(StreamRecheck { digest, recheck_salt, total_bytes }))
}

/// Derive `(R, mu)` for an in-memory message slice (shared by `Signet` and `CompactSignet`).
pub(crate) fn derive_r_mu_from_slice(sk: &SecretKey, pk: &PublicKey, opt_rand: &[u8; 32], message: &[u8]) -> ([u8; 32], [u8; 32]) {
    let vk = pk.vk_bytes();
    let k_salt = sk.derive_k_salt(&vk, opt_rand);
    let r = hash_message_slice(&k_salt, message);
    let k_1 = pk.derive_k1(&r);
    let mu = hash_message_slice(&k_1, message);
    (r, mu)
}

/// Derive `(R, mu)` for a streamed message in two passes with fail-closed pass-2 `H_SALT` recheck
/// (shared by `Signet::imprint_with` and `CompactSignet::imprint_with_into`).
pub(crate) fn derive_r_mu_from_stream<E>(
    sk: &SecretKey,
    pk: &PublicKey,
    opt_rand: &[u8; 32],
    feed: impl for<'s> Fn(&mut Sink<'s>) -> Result<(), E>,
) -> Result<([u8; 32], [u8; 32]), ImprintError<E>> {
    let vk = pk.vk_bytes();
    let k_salt = sk.derive_k_salt(&vk, opt_rand);
    let Some((r, len1)) = hash_message_with(&k_salt, &feed).map_err(ImprintError::Producer)? else {
        return Err(ImprintError::StreamTooLong);
    };
    let k_1 = pk.derive_k1(&r);
    let Some(recheck) = hash_message_with_recheck(&k_1, &k_salt, &feed).map_err(ImprintError::Producer)? else {
        return Err(ImprintError::StreamTooLong);
    };
    if len1 != recheck.total_bytes || !ct_eq_32(&r, &recheck.recheck_salt) {
        return Err(ImprintError::StreamChanged);
    }
    Ok((r, recheck.digest))
}
