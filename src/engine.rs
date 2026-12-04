//! Internal BLINCS-144 hashing engine isolating all `blake3-servil-core` single-block, direct-load
//! `N = 20` packed (`56 B`), Merkle pair-fold (`hash_pairs_20_trunc20`), and fixed/variable-length
//! `36 B -> 20 B` SIMD chain primitives behind one narrow boundary.

use crate::params::{N, WOTS_STEPS, first_n};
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

/// Prepared keyed hashing engine for public BLINCS-144 tree and chain operations (`06`–`0A`).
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

    /// Hash a single-block (`<= 64`-byte) message and truncate to `N = 20` bytes.
    #[inline]
    pub(crate) fn hash_short_n(&self, bytes: &[u8]) -> [u8; N] {
        first_n(&self.hash_short(bytes))
    }

    /// Hash `msgs.len()` contiguous 56-byte messages directly into 20-byte digests via
    /// `TreeHasher::hash_many_trunc20` (`Packed<56>` direct loads, zero block padding).
    #[inline]
    pub(crate) fn hash_many_56(&self, msgs: &[[u8; 56]], out20: &mut [[u8; N]]) {
        assert_eq!(msgs.len(), out20.len());
        self.hasher.hash_many_trunc20(msgs, out20);
    }

    /// Fold `out20.len()` adjacent 20-byte child pairs (`prefix12 || le32(start_u + i) || left || right`)
    /// directly into 20-byte parent digests via `TreeHasher::hash_pairs_20_trunc20`.
    #[inline]
    pub(crate) fn hash_pairs_20(&self, prefix12: &[u8; 12], start_u: u32, children: &[[u8; N]], out20: &mut [[u8; N]]) {
        assert_eq!(children.len(), out20.len() * 2);
        self.hasher.hash_pairs_20_trunc20(prefix12, start_u, children, out20);
    }

    /// Hash `inits.len()` 36-byte `FORS_LEAF` inputs (`header16 || secret20`) directly into
    /// 20-byte leaf digests via single-step `TreeHasher::hash_chains_36_trunc20`.
    #[inline]
    pub(crate) fn hash_fors_leaves(&self, inits: &[[u8; 36]], out20: &mut [[u8; N]]) {
        assert_eq!(inits.len(), out20.len());
        self.hasher.hash_chains_36_trunc20(inits, 1, out20);
    }

    /// Advance `inits.len()` 36-byte Winternitz chains (`prefix12 || le32(p_0) || state20`) by
    /// `steps` fixed iterations directly into 20-byte digests via `TreeHasher::hash_chains_36_trunc20`.
    pub(crate) fn hash_chains_fixed(&self, inits: &[[u8; 36]], steps: u32, out20: &mut [[u8; N]]) {
        assert_eq!(inits.len(), out20.len());
        for init in inits {
            let pos = u32::from_le_bytes(init[12..16].try_into().unwrap());
            assert!(pos.checked_add(steps).is_some_and(|end| end <= u32::from(WOTS_STEPS)), "Winternitz chain position + steps exceeds WOTS_STEPS");
        }
        self.hasher.hash_chains_36_trunc20(inits, steps, out20);
    }

    /// Advance `inits.len()` 36-byte Winternitz chains (`prefix12 || le32(p_0) || state20`) by
    /// per-chain `steps[i]` iterations via `TreeHasher::hash_chains_varlen_36_trunc20`.
    pub(crate) fn hash_chains_varlen(&self, inits: &[[u8; 36]], steps: &[u32], out20: &mut [[u8; N]]) {
        assert_eq!(inits.len(), steps.len());
        assert_eq!(inits.len(), out20.len());
        for (init, &s) in inits.iter().zip(steps.iter()) {
            let pos = u32::from_le_bytes(init[12..16].try_into().unwrap());
            assert!(pos.checked_add(s).is_some_and(|end| end <= u32::from(WOTS_STEPS)), "Winternitz chain position + steps exceeds WOTS_STEPS");
        }
        self.hasher.hash_chains_varlen_36_trunc20(inits, steps, out20);
    }
}
