//! Internal BLINCS hashing engine isolating all `blake3-servil-core` single-block, packed-slice,
//! and fixed/variable-length chain primitives behind one narrow boundary.

use crate::params::{N, first_n};
use blake3_servil_core::throughput::TreeHasher;
use blake3_servil_core::{BLOCK_LEN, Mode};

/// Minimum batch size routed through `Dispatch::Bulk` (below this, `Dispatch::OnCore` avoids
/// wide-unit setup overhead on tiny Merkle tail levels).
pub(crate) const BULK_BATCH_MIN: usize = 64;

/// Execution dispatch policy for `blake3-servil-core` batch operations.
#[derive(Clone, Copy)]
pub(crate) enum Dispatch {
    /// Wide bulk signing/keygen waves (uses SME2 / AVX-512 when available).
    Bulk,
    /// Small on-core verification and active-chain waves (`TreeHasher::on_this_core`).
    OnCore,
}

/// Prepare a `TreeHasher` for `key` under `dispatch`.
#[inline]
pub(crate) fn tree_hasher(key: &[u8; 32], dispatch: Dispatch) -> TreeHasher {
    match dispatch {
        Dispatch::Bulk => TreeHasher::new(Mode::Keyed(key)),
        Dispatch::OnCore => TreeHasher::new(Mode::Keyed(key)).on_this_core(),
    }
}

#[inline]
fn truncate_16(raw: &[[u8; 32]], out16: &mut [[u8; N]]) {
    assert_eq!(raw.len(), out16.len());
    for (dst, src) in out16.iter_mut().zip(raw.iter()) {
        *dst = first_n(src);
    }
}

/// Prepared keyed hashing engine for public BLINCS tree and chain operations (`06`–`0A`).
pub(crate) struct HashEngine {
    hasher: TreeHasher,
}

impl HashEngine {
    pub(crate) fn new(key: [u8; 32], dispatch: Dispatch) -> Self {
        Self { hasher: tree_hasher(&key, dispatch) }
    }

    /// Hash a single-block (`<= 64`-byte) message using the prepared `TreeHasher` key schedule.
    #[inline]
    pub(crate) fn hash_short(&self, bytes: &[u8]) -> [u8; 32] {
        assert!(bytes.len() <= BLOCK_LEN);
        *self.hasher.hash(bytes).as_bytes()
    }

    /// Hash a single-block (`<= 64`-byte) message and truncate to `N = 16` bytes.
    #[inline]
    pub(crate) fn hash_short_n(&self, bytes: &[u8]) -> [u8; N] {
        first_n(&self.hash_short(bytes))
    }

    /// Hash a slice of 32-byte inputs into 16-byte digests via `TreeHasher::hash_many`.
    pub(crate) fn hash_many_32_n(&self, inputs: &[[u8; 32]], scratch: &mut [[u8; 32]], out16: &mut [[u8; N]]) {
        let count = inputs.len();
        assert_eq!(count, out16.len());
        if count == 0 {
            return;
        }
        if count == 1 {
            out16[0] = self.hash_short_n(&inputs[0]);
            return;
        }
        let raw = &mut scratch[..count];
        self.hasher.hash_many(inputs, raw);
        truncate_16(raw, out16);
    }

    /// Hash a slice of 48-byte node inputs into 16-byte digests via `TreeHasher::hash_many`.
    pub(crate) fn hash_many_48_n(&self, inputs: &[[u8; 48]], scratch: &mut [[u8; 32]], out16: &mut [[u8; N]]) {
        let count = inputs.len();
        assert_eq!(count, out16.len());
        if count == 0 {
            return;
        }
        if count == 1 {
            out16[0] = self.hash_short_n(&inputs[0]);
            return;
        }
        let raw = &mut scratch[..count];
        self.hasher.hash_many(inputs, raw);
        truncate_16(raw, out16);
    }

    /// Advance `init.len()` 32-byte chains by `steps` fixed iterations via `blake3-servil-core`.
    pub(crate) fn advance_chains_fixed(&self, init: &[[u8; 32]], steps: u32, out16: &mut [[u8; N]]) {
        assert_eq!(init.len(), out16.len());
        self.hasher.hash_chains_32_trunc16(init, steps, out16);
    }

    /// Advance `init.len()` 32-byte chains by per-chain `steps[i]` iterations via `blake3-servil-core`.
    pub(crate) fn advance_chains_varlen(&self, init: &[[u8; 32]], steps: &[u32], out16: &mut [[u8; N]]) {
        assert_eq!(init.len(), steps.len());
        assert_eq!(init.len(), out16.len());
        self.hasher.hash_chains_varlen_32_trunc16(init, steps, out16);
    }
}
