//! Internal `BLINCS-160-0x5D` hashing engine isolating all `blake3-servil-core` single-block,
//! direct-load `N = 24` `64 B -> 24 B` Merkle pair-fold (`hash_pairs_24_trunc24`), Merkle path
//! climb (`hash_merkle_path_24`), `64 B -> 24 B` whole-block batch (`hash_many_trunc24`), and
//! `40 B -> 24 B` fixed/variable-length SIMD chain (`hash_chains_40_trunc24`,
//! `hash_chains_varlen_40_trunc24`) primitives behind one narrow boundary.

#[cfg(test)]
use crate::params::first_n;
use crate::params::{N, WOTS_STEPS};
#[cfg(test)]
use blake3_servil_core::BLOCK_LEN;
use blake3_servil_core::Mode;
use blake3_servil_core::throughput::{Batch, Block, TreeHasher};

/// Minimum batch size routed through `Dispatch::Bulk` (below this, `Dispatch::OnCore` avoids
/// wide-unit setup overhead on tiny Merkle tail levels).
pub(crate) const BULK_BATCH_MIN: usize = 64;

/// Execution dispatch policy for single-threaded `blake3-servil-core` batch operations.
///
/// Both modes execute strictly on the calling thread (`blake3-servil-core` never spawns worker
/// threads or touches a thread pool); `Bulk` permits wide SIMD execution units (AVX-512 / SME2)
/// on the calling core whereas `OnCore` stays on lightweight on-core SIMD (`TreeHasher::on_this_core`).
#[derive(Clone, Copy)]
pub(crate) enum Dispatch {
    /// Wide bulk signing/keygen waves on the calling thread (AVX-512 / SME2 when available).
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

/// Prepared keyed hashing engine for public BLINCS-160 tree and chain operations (`06`–`0A`).
pub(crate) struct HashEngine {
    hasher: TreeHasher,
}

impl HashEngine {
    pub(crate) fn new(key: [u8; 32], dispatch: Dispatch) -> Self {
        Self { hasher: tree_hasher(&key, dispatch) }
    }

    /// Hash a single-block (`<= 64`-byte) message using the prepared `TreeHasher` key schedule.
    #[cfg(test)]
    #[inline]
    pub(crate) fn hash_short(&self, bytes: &[u8]) -> [u8; 32] {
        assert!(bytes.len() <= BLOCK_LEN);
        *self.hasher.hash(bytes).as_bytes()
    }

    /// Hash a single-block (`<= 64`-byte) message and truncate to `N = 24` bytes.
    #[cfg(test)]
    #[inline]
    pub(crate) fn hash_short_n(&self, bytes: &[u8]) -> [u8; N] {
        first_n(&self.hash_short(bytes))
    }

    /// Hash `blocks.len()` contiguous 64-byte messages (`WOTS_OTK_NODE`, `NODE`, `H_COMMIT_NODE`)
    /// directly into 24-byte digests via `TreeHasher::hash_many_trunc24`.
    #[inline]
    pub(crate) fn hash_many_64(&self, blocks: &[Block], out24: &mut [[u8; N]]) {
        assert_eq!(blocks.len(), out24.len());
        if blocks.is_empty() {
            return;
        }
        let batch = Batch::from_blocks(blocks, 64);
        self.hasher.hash_many_trunc24(&batch, out24);
    }

    /// Fold `out24.len()` adjacent 24-byte child pairs (`prefix12 || le32(start_u + i) || left24 || right24`,
    /// 64 B exact) directly into 24-byte parent digests via zero-copy `TreeHasher::hash_pairs_24_trunc24`.
    #[inline]
    pub(crate) fn hash_pairs_24(&self, prefix12: &[u8; 12], start_u: u32, children: &[[u8; N]], out24: &mut [[u8; N]]) {
        assert_eq!(children.len(), out24.len() * 2);
        let count = u32::try_from(out24.len()).expect("pair batch count fits u32");
        assert!(start_u.checked_add(count).is_some(), "hash_pairs_24 start_u + count overflow");
        self.hasher.hash_pairs_24_trunc24(prefix12, start_u, children, out24);
    }

    /// Climb `siblings.len()` Merkle authentication-path levels (`64 B -> 24 B` per level) via
    /// `TreeHasher::hash_merkle_path_24`.
    #[inline]
    pub(crate) fn hash_merkle_path(&self, prefix12: &[u8; 12], start_h: u8, leaf_index: u64, leaf: &[u8; N], siblings: &[[u8; N]]) -> [u8; N] {
        self.hasher.hash_merkle_path_24(prefix12, start_h, leaf_index, leaf, siblings)
    }

    /// Hash `inits.len()` 40-byte `FORS_LEAF` inputs (`header16 || secret24`) directly into
    /// 24-byte leaf digests via single-step `TreeHasher::hash_chains_40_trunc24`.
    #[inline]
    pub(crate) fn hash_fors_leaves(&self, inits: &[[u8; 40]], out24: &mut [[u8; N]]) {
        assert_eq!(inits.len(), out24.len());
        if inits.is_empty() {
            return;
        }
        self.hasher.hash_chains_40_trunc24(inits, 1, out24);
    }

    /// Advance `init.len()` 40-byte Winternitz chains (`prefix12 || le32(p_0) || state24`) by
    /// `steps` fixed iterations directly into 24-byte digests via `TreeHasher::hash_chains_40_trunc24`.
    #[inline]
    pub(crate) fn hash_chains_fixed(&self, init: &[[u8; 40]], steps: u32, out24: &mut [[u8; N]]) {
        assert_eq!(init.len(), out24.len());
        let max_steps = u32::from(WOTS_STEPS);
        assert!(steps <= max_steps, "Winternitz fixed steps exceeds WOTS_STEPS");
        for item in init {
            let pos = u32::from_le_bytes(item[12..16].try_into().unwrap());
            assert!(pos.checked_add(steps).is_some_and(|end| end <= max_steps), "Winternitz chain position out of bounds");
        }
        self.hasher.hash_chains_40_trunc24(init, steps, out24);
    }

    /// Advance `init.len()` 40-byte Winternitz chains (`prefix12 || le32(p_0) || state24`) by
    /// per-chain `steps[i]` iterations via `TreeHasher::hash_chains_varlen_40_trunc24`.
    #[inline]
    pub(crate) fn hash_chains_varlen(&self, init: &[[u8; 40]], steps: &[u32], out24: &mut [[u8; N]]) {
        assert_eq!(init.len(), steps.len());
        assert_eq!(init.len(), out24.len());
        let max_steps = u32::from(WOTS_STEPS);
        for (item, &st) in init.iter().zip(steps.iter()) {
            let pos = u32::from_le_bytes(item[12..16].try_into().unwrap());
            assert!(pos.checked_add(st).is_some_and(|end| end <= max_steps), "Winternitz varlen chain position out of bounds");
        }
        self.hasher.hash_chains_varlen_40_trunc24(init, steps, out24);
    }
}
