//! Internal `BLINCS-128-C123` (`PID = 0x5E`) hashing engine isolating all `blake3-servil-core` single-block,
//! direct-load `N = 16` packed (`32 B` / `48 B`), Merkle pair-fold (`hash_pairs_16_trunc16`),
//! sequential Merkle path climb (`hash_merkle_path_16`), and fixed/variable-length `32 B -> 16 B`
//! SIMD chain primitives behind one narrow boundary.

#[cfg(test)]
use crate::params::first_n;
use crate::params::{N, WOTS_STEPS};
#[cfg(test)]
use blake3_servil_core::BLOCK_LEN;
use blake3_servil_core::Mode;
use blake3_servil_core::throughput::TreeHasher;

/// Minimum batch size routed through `Dispatch::Bulk` (below this, `Dispatch::OnCore` avoids
/// wide-unit setup overhead on tiny Merkle tail levels).
#[cfg(feature = "std")]
pub(crate) const BULK_BATCH_MIN: usize = 64;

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

/// Prepared keyed hashing engine for public BLINCS tree and chain operations (`06`–`0A`).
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

    /// Hash a single-block (`<= 64`-byte) message and truncate to `N = 16` bytes.
    #[cfg(test)]
    #[inline]
    pub(crate) fn hash_short_n(&self, bytes: &[u8]) -> [u8; N] {
        first_n(&self.hash_short(bytes))
    }

    /// Climb `siblings.len()` sequential 16-byte Merkle path levels (`prefix12` with `prefix12[3] = start_h + k`,
    /// `u = start_leaf_index >> (k + 1)`, child order by `(start_leaf_index >> k) & 1`) directly
    /// via `TreeHasher::hash_merkle_path_16`.
    #[inline]
    pub(crate) fn hash_merkle_path(&self, prefix12: &[u8; 12], start_h: u8, start_leaf_index: u64, start: &[u8; N], siblings: &[[u8; N]]) -> [u8; N] {
        assert!(siblings.len() <= usize::from(u8::MAX - start_h) + 1);
        self.hasher.hash_merkle_path_16(prefix12, start_h, start_leaf_index, start, siblings)
    }

    /// Hash `msgs.len()` contiguous 32-byte `FORS_LEAF` inputs directly into 16-byte digests via
    /// `TreeHasher::hash_many_trunc16` (`Packed<32>` direct loads, zero block padding).
    #[inline]
    pub(crate) fn hash_many_32(&self, msgs: &[[u8; 32]], out16: &mut [[u8; N]]) {
        assert_eq!(msgs.len(), out16.len());
        self.hasher.hash_many_trunc16(msgs, out16);
    }

    /// Hash `msgs.len()` contiguous 48-byte node inputs directly into 16-byte digests via
    /// `TreeHasher::hash_many_trunc16` (`Packed<48>` direct loads, zero block padding).
    #[inline]
    pub(crate) fn hash_many_48(&self, msgs: &[[u8; 48]], out16: &mut [[u8; N]]) {
        assert_eq!(msgs.len(), out16.len());
        self.hasher.hash_many_trunc16(msgs, out16);
    }

    /// Hash `msgs.len()` contiguous 64-byte 3-ary node inputs directly into 16-byte digests via
    /// `TreeHasher::hash_many_trunc16` (`Packed<64>` direct loads, keyed `64 B -> 32 B`, zero XOF).
    #[inline]
    pub(crate) fn hash_many_64(&self, msgs: &[[u8; 64]], out16: &mut [[u8; N]]) {
        assert_eq!(msgs.len(), out16.len());
        self.hasher.hash_many_trunc16(msgs, out16);
    }

    /// Fold `48` 16-byte Winternitz chain endpoints via 3-ary 64-byte single-block nodes
    /// (`48 -> 16 -> 6 -> 2 -> 1`, 24 compressions) via fused AVX-512 / NEON p11 (`m6-fors-soa`).
    #[cfg(feature = "m6-fors-soa")]
    #[inline]
    pub(crate) fn hash_wots_otk48_3ary(&self, endpoints: &[[u8; N]; 48], prefix12: &[u8; 12]) -> [u8; N] {
        self.hasher.hash_wots_otk48_3ary_trunc16(endpoints, prefix12)
    }

    /// Fold `16` 16-byte FORS roots via 3-ary 64-byte single-block nodes (`16 -> 6 -> 2 -> 1`,
    /// 8 compressions) via fused AVX-512 / NEON p11 (`m6-fors-soa`).
    #[cfg(feature = "m6-fors-soa")]
    #[inline]
    pub(crate) fn hash_hcommit16_3ary(&self, roots: &[[u8; N]; 16], prefix12: &[u8; 12]) -> [u8; N] {
        self.hasher.hash_hcommit16_3ary_trunc16(roots, prefix12)
    }

    /// Verify 16 level-major (`SoA`) FORS trees of height `a = 10` (`2,816 B`) via the fused
    /// single-`smstart` SME2 kernel (when compiled with `m6-fors-soa` against `BLAKE3-m6-polish`).
    #[cfg(feature = "m6-fors-soa")]
    #[inline]
    pub(crate) fn hash_fors_soa_16x10(
        &self,
        fors_soa: &[u8; 2_816],
        leaf_pfx: &[u8; 12],
        node_pfx: &[u8; 12],
        indices: &[u16; 16],
        out_roots: &mut [[u8; N]; 16],
    ) {
        self.hasher.hash_fors_soa_16x10_trunc16(fors_soa, leaf_pfx, node_pfx, indices, out_roots);
    }

    /// Fold `out16.len()` adjacent 16-byte child pairs (`prefix12 || le32(start_u + i) || left || right`)
    /// directly into 16-byte parent digests via `TreeHasher::hash_pairs_16_trunc16`.
    #[inline]
    pub(crate) fn hash_pairs_16(&self, prefix12: &[u8; 12], start_u: u32, children: &[[u8; N]], out16: &mut [[u8; N]]) {
        assert_eq!(children.len(), out16.len() * 2);
        let count = u32::try_from(out16.len()).expect("pair batch count fits u32");
        assert!(start_u.checked_add(count).is_some(), "hash_pairs_16 start_u + count overflow");
        self.hasher.hash_pairs_16_trunc16(prefix12, start_u, children, out16);
    }

    /// Advance `init.len()` 32-byte Winternitz chains (`prefix12 || le32(p_0) || state16`) by
    /// `steps` fixed iterations directly into 16-byte digests via `TreeHasher::hash_chains_32_trunc16`.
    #[inline]
    pub(crate) fn hash_chains_fixed(&self, init: &[[u8; 32]], steps: u32, out16: &mut [[u8; N]]) {
        assert_eq!(init.len(), out16.len());
        let max_steps = u32::from(WOTS_STEPS);
        assert!(steps <= max_steps, "Winternitz fixed steps exceeds WOTS_STEPS");
        for item in init {
            let pos = u32::from_le_bytes(item[12..16].try_into().unwrap());
            assert!(pos.checked_add(steps).is_some_and(|end| end <= max_steps), "Winternitz chain position out of bounds");
        }
        self.hasher.hash_chains_32_trunc16(init, steps, out16);
    }

    /// Advance `init.len()` 32-byte Winternitz chains (`prefix12 || le32(p_0) || state16`) by
    /// per-chain `steps[i]` iterations via `TreeHasher::hash_chains_varlen_32_trunc16`.
    #[inline]
    pub(crate) fn hash_chains_varlen(&self, init: &[[u8; 32]], steps: &[u32], out16: &mut [[u8; N]]) {
        assert_eq!(init.len(), steps.len());
        assert_eq!(init.len(), out16.len());
        let max_steps = u32::from(WOTS_STEPS);
        for (item, &st) in init.iter().zip(steps.iter()) {
            let pos = u32::from_le_bytes(item[12..16].try_into().unwrap());
            assert!(pos.checked_add(st).is_some_and(|end| end <= max_steps), "Winternitz varlen chain position out of bounds");
        }
        self.hasher.hash_chains_varlen_32_trunc16(init, steps, out16);
    }
}
