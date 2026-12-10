#[cfg(any(feature = "std", feature = "glitch-hardening"))]
use blake3_servil_core::convenience;
use blake3_servil_core::throughput::TreeHasher;
use blake3_servil_core::{Hash, Mode, initialize};

/// Byte length of a `Signet` / [`crate::CompactSignet`] persisted keypair seed
/// (`64` bytes: `sk_seed (32 B) || pk_seed P (32 B)`).
pub const SEED_LEN: usize = 64;
/// Byte length of a [`crate::SignetId`] wire encoding (`64` bytes: `P || root32`).
pub(crate) const SIGNET_ID_LEN: usize = blincs_verify::SIGNET_ID_LEN;
/// Byte length of a `BLINCS` (`PID = 0x67`) [`crate::Imprint`] (`7,632` bytes).
pub const IMPRINT_LEN: usize = blincs_verify::IMPRINT_LEN;

// Single source of truth for all shared `BLINCS` (`PID = 0x67`) wire constants,
// public domain tags, and 64-bit `addr_8` constructors lives in `blincs_verify::__internal`.
#[cfg(feature = "std")]
pub(crate) use blincs_verify::__internal::{
    CKPT_COUNT, WIRE_CKPTS_OFF, WIRE_FORS_AUTH_OFF, WIRE_FORS_SK_OFF, WIRE_HT_AUTH_OFF, WIRE_HT_WOTS_OFF, WIRE_R_OFF, addr_wots_otk, pack_c2,
};
pub(crate) use blincs_verify::__internal::{
    DOM_FORS_LEAF, DOM_FORS_NODE, DOM_HT_ROOT, DOM_WOTS_CHAIN, FORS_A, FORS_K, FORS_T, H_L0, H_L1, H_L2, H_L3, H_LAYERS, HT_LAYERS, HYPER_BITS, N, PK_SEED_LEN,
    R_LEN, WOTS_LEN, WOTS_PAIRS, WOTS_STEPS, addr_fors, addr_ht_node, addr_simple, addr_wots, bin_fold_fors, bin_fold_wots, derive_digest_from_h1,
    derive_k_msg, hash_c1_single, hash_c2_single_32, hash_c2_single_n, heap_id, ht_coords, parse_digest, wots_digits,
};

pub(crate) const L3_LEAVES: usize = 1 << H_L3; // 4,096

// Host L3 internal Merkle cache (`h = 1..=11`, binary-heap slots `2..4_096`, `64 KiB` total;
// fits inside L1/L2 cache and requires computing only 1 sibling L3 leaf on Sign).
#[cfg(feature = "std")]
pub(crate) const HOST_TOP_SLOTS: usize = L3_LEAVES;

// Embedded `CompactSignet` L3 upper Merkle cache (`h = 5..=11`, binary-heap slots `2..256`,
// `256` slots = `4,096 B` = `4 KiB` Flash cache; Sign recomputes only `2^5 = 32` L3 leaves).
pub(crate) const COMPACT_CACHE_MIN_H: usize = 5;
pub(crate) const COMPACT_CACHE_SUB_LEAVES: usize = 1 << COMPACT_CACHE_MIN_H; // 32
pub(crate) const COMPACT_CACHE_SLOTS: usize = 1 << (H_L3 - COMPACT_CACHE_MIN_H + 1); // 256
/// Byte length of [`crate::CompactSignet`]'s serialized top-layer Merkle cache (`4,096` bytes).
pub const TOP_CACHE_LEN: usize = COMPACT_CACHE_SLOTS * N;

// Signer-only secret PRF domains (`0x0`, `0x4`, `0x8`); public domains live in `blincs-verify`.
pub(crate) const DOM_SK_PRF: u64 = 0x0;
pub(crate) const DOM_FORS_SK: u64 = 0x4;
pub(crate) const DOM_WOTS_SK: u64 = 0x8;

const _: () = {
    assert!(SEED_LEN == 64 && SIGNET_ID_LEN == 64 && IMPRINT_LEN == 7_632);
    assert!(HYPER_BITS == 34 && H_L0 == 7 && H_L1 == 7 && H_L2 == 8 && H_L3 == 12);
    assert!(L3_LEAVES == 4_096 && COMPACT_CACHE_SLOTS == 256 && TOP_CACHE_LEN == 4_096);
};

// Host key-generation and `Randomness` derivation contexts (not part of the deterministic wire spec;
// `Signet::from_seed` takes the explicit 64-byte `(sk_seed || pk_seed)` directly).
#[cfg(feature = "std")]
pub(crate) const CTX_GENERATE_SK_SEED: &str = "BLINCS 2026-12-10 generate sk_seed";
#[cfg(feature = "std")]
pub(crate) const CTX_GENERATE_PK_SEED: &str = "BLINCS 2026-12-10 generate pk_seed";
#[cfg(feature = "std")]
pub(crate) const CTX_MIX: &str = "BLINCS 2026-12-10 randomness: mix";
#[cfg(feature = "std")]
pub(crate) const CTX_NEXT_SEED: &str = "BLINCS 2026-12-10 randomness: next seed";
#[cfg(feature = "std")]
pub(crate) const CTX_RUN_KEY: &str = "BLINCS 2026-12-10 randomness: key of this run";
#[cfg(feature = "std")]
pub(crate) const CTX_KEYGEN_KEY: &str = "BLINCS 2026-12-10 randomness: keygen key";

#[inline]
pub(crate) fn ensure_init() {
    initialize();
}

#[cfg(feature = "std")]
#[inline]
pub(crate) fn derive_key(context: &str, material: &[u8]) -> [u8; 32] {
    *convenience::hash_with(Mode::DeriveKey(context), material).as_bytes()
}

#[cfg(feature = "std")]
#[inline]
pub(crate) fn first_n(full: &[u8; 32]) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&full[..N]);
    out
}

/// Shared crash-only signing epilogue: runs `sign_pass` (twice with constant-time digest compare
/// under `glitch-hardening`), then runs pre-release `verify` before returning the signature.
/// Scrubs `out` before panicking on any failure so a glitched signature is never left in caller
/// memory across a warm reset.
pub(crate) fn finalize_imprint(
    out: &mut [u8; IMPRINT_LEN],
    mut sign_pass: impl FnMut(&mut [u8; IMPRINT_LEN]),
    verify: impl FnOnce(&[u8; IMPRINT_LEN]) -> bool,
) {
    sign_pass(out);
    #[cfg(feature = "glitch-hardening")]
    {
        let h1 = *convenience::hash(out).as_bytes();
        sign_pass(out);
        let h2 = *convenience::hash(out).as_bytes();
        if Hash::from_bytes(core::hint::black_box(h1)) != core::hint::black_box(h2) {
            out.fill(0);
            core::hint::black_box(&*out);
            panic!("BLINCS glitch-hardening: two signing passes disagreed");
        }
    }
    if !verify(out) {
        out.fill(0);
        core::hint::black_box(&*out);
        panic!("BLINCS pre-release self-verify failed");
    }
}

/// Signer-side public key parameters (`P` and `root32`).
#[derive(Clone, Copy)]
pub(crate) struct PublicKey {
    pk_seed: [u8; PK_SEED_LEN],
    root32: [u8; 32],
}

impl PublicKey {
    #[inline]
    pub(crate) const fn from_parts(pk_seed: [u8; PK_SEED_LEN], root32: [u8; 32]) -> Self {
        Self { pk_seed, root32 }
    }

    #[inline]
    pub(crate) fn vk_bytes(&self) -> [u8; SIGNET_ID_LEN] {
        let mut vk = [0u8; SIGNET_ID_LEN];
        vk[..32].copy_from_slice(&self.pk_seed);
        vk[32..64].copy_from_slice(&self.root32);
        vk
    }

    #[cfg(feature = "std")]
    #[inline]
    pub(crate) fn pub_bulk(&self) -> TreeHasher {
        TreeHasher::new(Mode::Keyed(&self.pk_seed))
    }

    #[inline]
    pub(crate) fn pub_on_core(&self) -> TreeHasher {
        TreeHasher::new(Mode::Keyed(&self.pk_seed)).on_this_core()
    }
}

/// Secret signing key `sk_seed` (32 B) plus precomputed `sk_prf` (`0x0`), encapsulating every
/// secret-domain BLAKE3 call (`0x0`, `0x4`, `0x8`). Master `sk_seed` strictly hashes fixed 8-byte
/// `addr_8` inputs.
#[derive(Clone)]
pub(crate) struct SecretKey {
    sk_seed: [u8; 32],
    sk_prf: [u8; 32],
}

impl SecretKey {
    pub(crate) fn from_sk_seed(sk_seed: &[u8; 32]) -> Self {
        ensure_init();
        let addr0 = addr_simple(DOM_SK_PRF).to_le_bytes();
        let sk_prf = *TreeHasher::new(Mode::Keyed(sk_seed)).on_this_core().compress_at(&addr0, 0).as_bytes();
        Self { sk_seed: *sk_seed, sk_prf }
    }

    #[inline]
    pub(crate) fn sk_prf(&self) -> &[u8; 32] {
        &self.sk_prf
    }

    #[cfg(feature = "std")]
    #[inline]
    pub(crate) fn sk_bulk(&self) -> TreeHasher {
        TreeHasher::new(Mode::Keyed(&self.sk_seed))
    }

    #[inline]
    pub(crate) fn sk_on_core(&self) -> TreeHasher {
        TreeHasher::new(Mode::Keyed(&self.sk_seed)).on_this_core()
    }

    /// Generate `count` consecutive 32-byte `FORS_SK` pairs (`0x4`, each pair = 2 adjacent 16 B secrets).
    #[cfg(feature = "std")]
    #[inline]
    pub(crate) fn fors_prf_pairs_bulk(&self, sk_th: &TreeHasher, leaf: u64, r: u8, start_pair: u16, out_pairs: &mut [[u8; 32]]) {
        assert!(out_pairs.len() <= FORS_T / 2);
        let mut addrs = [[0u8; 8]; FORS_T / 2];
        for (i, dst) in addrs[..out_pairs.len()].iter_mut().enumerate() {
            let p = start_pair + u16::try_from(i).expect("pair < 512");
            *dst = addr_fors(DOM_FORS_SK, leaf, r, p).to_le_bytes();
        }
        sk_th.hash_many(&addrs[..out_pairs.len()], out_pairs);
    }

    /// Generate one 32-byte `FORS_SK` pair (`0x4`) on-core for low-RAM `CompactSignet`.
    #[inline]
    pub(crate) fn fors_prf_pair_single(&self, sk_th: &TreeHasher, leaf: u64, r: u8, pair_idx: u16) -> [u8; 32] {
        let addr = addr_fors(DOM_FORS_SK, leaf, r, pair_idx).to_le_bytes();
        *sk_th.compress_at(&addr, 0).as_bytes()
    }

    /// Generate all `34` 32-byte `WOTS_SK` pairs (`0x8`, `68` secrets) for a single WOTS key on-core.
    #[inline]
    pub(crate) fn wots_prf_single_key(&self, sk_th: &TreeHasher, layer: u8, gkp: u64, out_pairs: &mut [[u8; 32]; WOTS_PAIRS]) {
        let mut addrs = [[0u8; 8]; WOTS_PAIRS];
        for (p, dst) in addrs.iter_mut().enumerate() {
            *dst = addr_wots(DOM_WOTS_SK, layer, gkp, u8::try_from(p).expect("p < 34"), 0).to_le_bytes();
        }
        sk_th.hash_many(addrs.as_slice(), out_pairs);
    }

    /// Generate `WOTS_SK` pairs (`0x8`) for `addrs.len()` `(layer, gkp, pair)` slots via `Packed<8>`.
    #[cfg(feature = "std")]
    #[inline]
    pub(crate) fn wots_prf_addrs_bulk(&self, sk_th: &TreeHasher, addrs: &[[u8; 8]], out_pairs: &mut [[u8; 32]]) {
        sk_th.hash_many(addrs, out_pairs);
    }
}

/// Hypertree coordinates derived from the 34-bit global leaf index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HtCoords {
    pub(crate) leaf: u64,
    pub(crate) gkp: [u64; HT_LAYERS],
    pub(crate) tree: [u64; HT_LAYERS],
    pub(crate) idx: [u16; HT_LAYERS],
}

impl HtCoords {
    #[inline]
    pub(crate) const fn from_leaf(leaf: u64) -> Self {
        let (gkp, tree, idx) = ht_coords(leaf);
        Self { leaf, gkp, tree, idx }
    }
}

/// Constant-time equality over two 32-byte digests via `blake3-servil-core`'s branchless `Hash::eq`.
#[inline]
pub(crate) fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    Hash::from_bytes(*a) == *b
}

/// Split explicit 64-byte keypair seed into `(sk_seed, pk_seed)`.
#[inline]
pub(crate) fn split_seed(seed: &[u8; SEED_LEN]) -> ([u8; 32], [u8; 32]) {
    let mut sk_seed = [0u8; 32];
    let mut pk_seed = [0u8; 32];
    sk_seed.copy_from_slice(&seed[..32]);
    pk_seed.copy_from_slice(&seed[32..64]);
    (sk_seed, pk_seed)
}
