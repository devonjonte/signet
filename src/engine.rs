//! Internal `BLINCS-128` (`PID = 0x60`) hashing engine wrapping `blake3-servil-core`'s
//! Z3-proved 64-bit counter-tweak single-block primitives behind one narrow boundary.

use crate::params::{N, WOTS_STEPS};
use blake3_servil_core::Mode;
use blake3_servil_core::throughput::TreeHasher;

/// Execution dispatch policy for single-threaded `blake3-servil-core` batch operations.
///
/// Both modes execute strictly on the calling thread (`blake3-servil-core` never spawns worker
/// threads or touches a thread pool); `Bulk` permits wide SIMD execution units (AVX-512 / SME2)
/// on the calling core whereas `OnCore` stays on lightweight on-core SIMD (`TreeHasher::on_this_core`).
#[derive(Clone, Copy)]
pub(crate) enum Dispatch {
    /// Wide bulk signing/keygen waves on the calling thread (AVX-512 / SME2 when available).
    #[cfg(feature = "std")]
    Bulk,
    /// Small on-core verification and active-chain waves (`TreeHasher::on_this_core`).
    OnCore,
}

/// Prepare a `TreeHasher` for `key` under `dispatch`.
#[inline]
pub(crate) fn tree_hasher(key: &[u8; 32], dispatch: Dispatch) -> TreeHasher {
    match dispatch {
        #[cfg(feature = "std")]
        Dispatch::Bulk => TreeHasher::new(Mode::Keyed(key)),
        Dispatch::OnCore => TreeHasher::new(Mode::Keyed(key)).on_this_core(),
    }
}

/// Prepared keyed hashing engine for all 13 structured `BLINCS-128` counter-tweak domains (`0x1..0xD`).
pub(crate) struct HashEngine {
    hasher: TreeHasher,
}

impl HashEngine {
    #[inline]
    pub(crate) fn new(key: [u8; 32], dispatch: Dispatch) -> Self {
        Self { hasher: tree_hasher(&key, dispatch) }
    }

    /// Compress one single-block (`<= 64 B`) input at exact counter `t` (`flags = 27`).
    #[inline]
    pub(crate) fn compress_at(&self, input: &[u8], counter: u64) -> [u8; 32] {
        *self.hasher.compress_at(input, counter).as_bytes()
    }

    /// Compress one single-block (`<= 64 B`) input at exact counter `t`, truncated to 16 bytes.
    #[inline]
    pub(crate) fn compress_at_n(&self, input: &[u8], counter: u64) -> [u8; N] {
        let full = self.compress_at(input, counter);
        let mut out = [0u8; N];
        out.copy_from_slice(&full[..N]);
        out
    }

    /// Compress one fixed single-block (`<= 64 B`) input across consecutive counters `start..start+out.len()`.
    #[inline]
    pub(crate) fn compress_counter_range(&self, input: &[u8], start: u64, out: &mut [[u8; 32]]) {
        self.hasher.compress_counter_range(input, start, out);
    }

    /// Compress one fixed single-block (`<= 64 B`) input across consecutive counters, truncated to 16 bytes.
    #[inline]
    pub(crate) fn compress_counter_range_n(&self, input: &[u8], start: u64, out: &mut [[u8; N]]) {
        self.hasher.compress_counter_range_trunc16(input, start, out);
    }

    /// Compress `inputs.len()` 16-byte inputs with per-lane 64-bit counters into 16-byte digests.
    #[inline]
    pub(crate) fn compress_many_16(&self, inputs: &[[u8; 16]], counters: &[u64], out: &mut [[u8; N]]) {
        assert_eq!(inputs.len(), out.len());
        assert_eq!(counters.len(), out.len());
        self.hasher.compress_many_at_trunc16(inputs, counters, out);
    }

    /// Compress `inputs.len()` 32-byte inputs with per-lane 64-bit counters into 16-byte digests.
    #[inline]
    pub(crate) fn compress_many_32(&self, inputs: &[[u8; 32]], counters: &[u64], out: &mut [[u8; N]]) {
        assert_eq!(inputs.len(), out.len());
        assert_eq!(counters.len(), out.len());
        self.hasher.compress_many_at_trunc16(inputs, counters, out);
    }

    /// Compress `inputs.len()` 32-byte inputs at consecutive 64-bit counters `start..start+inputs.len()`
    /// into 16-byte digests without materializing a counter array.
    #[cfg(feature = "std")]
    #[inline]
    pub(crate) fn compress_many_32_seq(&self, inputs: &[[u8; 32]], start_counter: u64, out: &mut [[u8; N]]) {
        assert_eq!(inputs.len(), out.len());
        self.hasher.compress_many_32_sequential_trunc16(inputs, start_counter, out);
    }

    /// Compress `inputs.len()` 64-byte inputs with per-lane 64-bit counters into 16-byte digests.
    #[inline]
    pub(crate) fn compress_many_64(&self, inputs: &[[u8; 64]], counters: &[u64], out: &mut [[u8; N]]) {
        assert_eq!(inputs.len(), out.len());
        assert_eq!(counters.len(), out.len());
        self.hasher.compress_many_at_trunc16(inputs, counters, out);
    }

    /// Advance `init.len()` 16-byte Winternitz chains by `steps` fixed iterations, incrementing each
    /// lane's 64-bit counter by `1` on each step.
    #[cfg(feature = "std")]
    #[inline]
    pub(crate) fn compress_chains_16(&self, init: &[[u8; 16]], base_counters: &[u64], steps: u32, out: &mut [[u8; N]]) {
        assert_eq!(init.len(), out.len());
        assert_eq!(base_counters.len(), out.len());
        assert!(steps <= u32::from(WOTS_STEPS));
        self.hasher.compress_chains_16_trunc16(init, base_counters, steps, out);
    }

    /// Advance `init.len()` 16-byte chains by `steps` fixed iterations where lane `i` begins at
    /// `start_counter + i * lane_stride` and increments its counter by `1` on each step.
    #[inline]
    pub(crate) fn compress_chains_16_strided(
        &self,
        init: &[[u8; 16]],
        start_counter: u64,
        lane_stride: u32,
        steps: u32,
        out: &mut [[u8; N]],
    ) {
        assert_eq!(init.len(), out.len());
        assert!(steps <= u32::from(WOTS_STEPS));
        self.hasher.compress_chains_16_strided_trunc16(init, start_counter, lane_stride, steps, out);
    }

    /// Find the smallest offset `i < count` where compressing `input` at `start + i` yields
    /// `(w0 & word0_mask) == 0 && (w1 & word1_mask) == 0`.
    #[cfg(feature = "std")]
    #[inline]
    pub(crate) fn find_counter_range_at(
        &self,
        input: &[u8],
        start: u64,
        count: u32,
        word0_mask: u32,
        word1_mask: u32,
    ) -> Option<u32> {
        self.hasher.find_counter_range_at(input, start, count, word0_mask, word1_mask)
    }
}
