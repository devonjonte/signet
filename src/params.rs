use crate::engine::{Dispatch, HashEngine};
use blake3_servil_core::{Hash, Mode, convenience, initialize};

/// Normative suite identifier for `BLINCS-128` (`PID = 0x60`: `q = 10^9`, `d = 3 (7, 8, 16)`,
/// `H = 31`, zero-table `WOTS+C` `w = 4, L = 64, σ = 68`, `FORS 16 × 2^9, gf = 14`,
/// 4-ary `WOTS_OTK` & `h_commit`, standard-BLAKE3 `t < 2^58` counter-tweak, wave-major streaming wire).
pub const SUITE_NAME: &str = "BLINCS-BLAKE3-q1e9-128-w4c-f16a9-t4-7-8-16";
/// Normative protocol identifier (`PID = 0x60`, primary `BLINCS-128`).
pub const PID: u8 = 0x60;
/// Byte length of a `Signet` / [`crate::CompactSignet`] persisted master seed (`32` bytes).
pub const SEED_LEN: usize = 32;
/// Byte length of a [`crate::SignetId`] wire encoding (`32` bytes: `pk_seed(16) || root(16)`).
pub const SIGNET_ID_LEN: usize = 32;

pub(crate) const N: usize = 16;
pub(crate) const SALT_LEN: usize = 32;

// 15-byte public-key domain label; byte 31 carries PID (`0x60`).
pub(crate) const PUB_KEY_LABEL: &[u8; 15] = b"BLINCS-128-PUB\0";

// Hypertree: 3 layers with heights [7, 8, 16] = 31 bits (`j in [0, 2^31)`).
// Top layer (16) splits cleanly at `TOP_MID_H = 8` into two 8-level verification lanes
// (`L2_lo`: h = 0..8 -> `top_mid`, `L2_hi`: h = 8..16 -> `root`), aligning every Merkle
// height with FORS (a = 9) into 9 lockstep waves [20 x 7, 19, 16].
pub(crate) const HT_LAYERS: usize = 3;
pub(crate) const H_L0: usize = 7;
pub(crate) const H_L1: usize = 8;
pub(crate) const H_L2: usize = 16;
pub(crate) const TOP_LOW_H: usize = 8;
pub(crate) const TOP_HIGH_H: usize = H_L2 - TOP_LOW_H;
pub(crate) const L2_LEAVES: usize = 1 << H_L2;
pub(crate) const HYPER_BITS: usize = H_L0 + H_L1 + H_L2;
pub(crate) const HYPER_MASK: u32 = (1u32 << HYPER_BITS) - 1;

// Host L2 internal Merkle cache (`h = 1..=16`, binary-heap slots `1..65_536`, 1.0 MiB).
#[cfg(feature = "std")]
pub(crate) const HOST_TOP_SLOTS: usize = L2_LEAVES;

// Embedded `CompactSignet` L2 upper Merkle cache (`h = 7..=16`, binary-heap slots `1..1_024`, 16 KiB).
pub(crate) const COMPACT_CACHE_MIN_H: usize = 7;
pub(crate) const COMPACT_CACHE_SUB_LEAVES: usize = 1 << COMPACT_CACHE_MIN_H;
pub(crate) const COMPACT_CACHE_SLOTS: usize = 1 << (H_L2 - COMPACT_CACHE_MIN_H + 1);
/// Byte length of [`crate::CompactSignet`]'s serialized top-layer Merkle cache (`16,384` bytes).
pub const TOP_CACHE_LEN: usize = COMPACT_CACHE_SLOTS * N;

/// Map layer-2 internal node `(h, u)` (`h in 1..=H_L2`, `u in 0..2^(H_L2 - h)`) to its canonical
/// 1-indexed binary-heap slot (`1` = root at `h = H_L2, u = 0`).
#[inline]
pub(crate) const fn top_heap_slot(h: usize, u: usize) -> usize {
    (1usize << (H_L2 - h)) + u
}

// Zero-table `WOTS+C`: w = 4 (3 chain steps), L = 64 (32 PRF pairs), exact constant digit sum
// `sigma = 68` (`E[tries] = 3,124`), SUF-CMA canonicality bound `ctr_w < 2^21`.
pub(crate) const WOTS_W: usize = 4;
pub(crate) const WOTS_STEPS: u8 = 3;
pub(crate) const WOTS_LEN: usize = 64;
pub(crate) const WOTS_PAIRS: usize = WOTS_LEN / 2;
pub(crate) const WOTS_SIGMA: u16 = 68;
pub(crate) const CTR_W_BITS: u32 = 21;
pub(crate) const CTR_W_LIMIT: u32 = 1u32 << CTR_W_BITS;

// Pure FORS forest: k = 16 binary trees of height a = 9 (T = 512 leaves/tree, 8,192 leaves total,
// 4,096 PRF pairs), message-grinding `gf = 14` zero bits in `x0[4..6]`.
pub(crate) const FORS_K: usize = 16;
pub(crate) const FORS_A: usize = 9;
pub(crate) const FORS_T: usize = 1 << FORS_A;
pub(crate) const FORS_MASK: u16 = (1u16 << FORS_A) - 1;
pub(crate) const FORS_TOTAL_LEAVES: usize = FORS_K * FORS_T;
pub(crate) const FORS_TOTAL_PAIRS: usize = FORS_TOTAL_LEAVES / 2;
pub(crate) const GRIND_F_BITS: u32 = 14;
pub(crate) const GRIND_F_MASK: u16 = (1u16 << GRIND_F_BITS) - 1;

// Checkpoints: [val0 (h_commit), root_l0, root_l1, top_mid (L2 h=8)].
pub(crate) const CKPT_COUNT: usize = 4;
pub(crate) const CKPT_SECTION_LEN: usize = CKPT_COUNT * N;

// Single-pass forward-streaming wave-major wire layout (`6,240 B`, zero padding bytes):
//   [0,    32)   : R (32 B hedged salt)
//   [32,   36)   : ctr_f (u32 LE, smallest valid H_SUBSET counter)
//   [36,   48)   : ctr_w[0..3] (3 x u32 LE, each < 2^21, smallest valid H_WOTS counter per layer)
//   [48,   112)  : ckpts[0..4] (4 x 16 B: val0, root_l0, root_l1, top_mid)
//   [112,  368)  : FORS raw leaves (16 x 16 B)
//   [368,  3440) : WOTS+C signatures (3 x 64 x 16 B: L0, L1, L2)
//   [3440, 6240) : Wave-major interleaved Merkle siblings (175 x 16 B = 2,800 B):
//                    w = 0..7 : 7 x 20 lanes [FORS_0..15, L0, L1, L2_lo, L2_hi] (2,240 B)
//                    w = 7    : 19 lanes     [FORS_0..15, L1, L2_lo, L2_hi]     (  304 B)
//                    w = 8    : 16 lanes     [FORS_0..15]                       (  256 B)
pub(crate) const WOTS_LAYER_LEN: usize = WOTS_LEN * N;
pub(crate) const WOTS_SECTION_LEN: usize = HT_LAYERS * WOTS_LAYER_LEN;
pub(crate) const FORS_LEAVES_LEN: usize = FORS_K * N;
pub(crate) const WAVE_LANES: [usize; FORS_A] = [20, 20, 20, 20, 20, 20, 20, 19, 16];
pub(crate) const WAVE_OFFS: [usize; FORS_A] = [
    WIRE_MERKLE_OFF,
    WIRE_MERKLE_OFF + 20 * N,
    WIRE_MERKLE_OFF + 40 * N,
    WIRE_MERKLE_OFF + 60 * N,
    WIRE_MERKLE_OFF + 80 * N,
    WIRE_MERKLE_OFF + 100 * N,
    WIRE_MERKLE_OFF + 120 * N,
    WIRE_MERKLE_OFF + 140 * N,
    WIRE_MERKLE_OFF + 159 * N,
];
pub(crate) const TOTAL_SIBLINGS: usize = FORS_K * FORS_A + HYPER_BITS;
pub(crate) const MERKLE_SECTION_LEN: usize = TOTAL_SIBLINGS * N;

pub(crate) const WIRE_SALT_OFF: usize = 0;
pub(crate) const WIRE_CTR_F_OFF: usize = WIRE_SALT_OFF + SALT_LEN;
pub(crate) const WIRE_CTR_W_OFF: usize = WIRE_CTR_F_OFF + 4;
pub(crate) const WIRE_CKPTS_OFF: usize = WIRE_CTR_W_OFF + HT_LAYERS * 4;
pub(crate) const WIRE_FORS_LEAVES_OFF: usize = WIRE_CKPTS_OFF + CKPT_SECTION_LEN;
pub(crate) const WIRE_WOTS_OFF: usize = WIRE_FORS_LEAVES_OFF + FORS_LEAVES_LEN;
pub(crate) const WIRE_MERKLE_OFF: usize = WIRE_WOTS_OFF + WOTS_SECTION_LEN;
/// Byte length of a `BLINCS-128` (`PID = 0x60`) [`crate::Imprint`] (`6,240` bytes).
pub const IMPRINT_LEN: usize = WIRE_MERKLE_OFF + MERKLE_SECTION_LEN;

// 13 disjoint 4-bit counter-tweak domains in bits [57:54] (bits [63:58] = 0 -> t < 2^58,
// making every structured domain bit-for-bit identical to standard unmodified BLAKE3 keyed XOF
// sought to byte offset `64 * t`).
pub(crate) const DOM_K_V: u64 = 0x1;
pub(crate) const DOM_K_1: u64 = 0x2;
pub(crate) const DOM_H_SUBSET: u64 = 0x3;
pub(crate) const DOM_FORS_PRF: u64 = 0x4;
pub(crate) const DOM_FORS_LEAF: u64 = 0x5;
pub(crate) const DOM_FORS_NODE: u64 = 0x6;
pub(crate) const DOM_H_COMMIT: u64 = 0x7;
pub(crate) const DOM_WOTS_PRF: u64 = 0x8;
pub(crate) const DOM_WOTS_CHAIN: u64 = 0x9;
pub(crate) const DOM_WOTS_OTK: u64 = 0xA;
pub(crate) const DOM_HT_NODE: u64 = 0xB;
pub(crate) const DOM_H_WOTS: u64 = 0xC;
pub(crate) const DOM_KDF_SALT: u64 = 0xD;
pub(crate) const MAX_STD_XOF_COUNTER: u64 = 1u64 << 58;

const PID_SHIFTED: u64 = (PID as u64) << 46;

#[inline]
pub(crate) const fn t_k_v() -> u64 {
    (DOM_K_V << 54) | PID_SHIFTED
}

#[inline]
pub(crate) const fn t_k_1() -> u64 {
    (DOM_K_1 << 54) | PID_SHIFTED
}

#[inline]
pub(crate) const fn t_h_subset(ctr_f: u32) -> u64 {
    (DOM_H_SUBSET << 54) | PID_SHIFTED | (ctr_f as u64)
}

#[inline]
pub(crate) const fn t_fors_prf(j: u32, pair: u16) -> u64 {
    (DOM_FORS_PRF << 54) | PID_SHIFTED | ((j as u64) << 12) | (pair as u64)
}

#[inline]
pub(crate) const fn t_fors_leaf(j: u32, leaf: u16) -> u64 {
    (DOM_FORS_LEAF << 54) | ((j as u64) << 13) | (leaf as u64)
}

#[inline]
pub(crate) const fn t_fors_node(j: u32, h: u8, u: u16) -> u64 {
    (DOM_FORS_NODE << 54) | ((j as u64) << 16) | ((h as u64) << 12) | (u as u64)
}

#[inline]
pub(crate) const fn t_h_commit(j: u32, lvl: u8, q: u8) -> u64 {
    (DOM_H_COMMIT << 54) | ((j as u64) << 4) | ((lvl as u64) << 2) | (q as u64)
}

#[inline]
pub(crate) const fn t_wots_prf(layer: u8, gi: u32, pair: u8) -> u64 {
    (DOM_WOTS_PRF << 54) | PID_SHIFTED | ((layer as u64) << 36) | ((gi as u64) << 5) | (pair as u64)
}

#[inline]
pub(crate) const fn t_wots_chain(layer: u8, gi: u32, c: u8, step: u8) -> u64 {
    (DOM_WOTS_CHAIN << 54) | ((layer as u64) << 39) | ((gi as u64) << 8) | ((c as u64) << 2) | (step as u64)
}

#[inline]
pub(crate) const fn t_wots_otk(layer: u8, gi: u32, lvl: u8, q: u8) -> u64 {
    (DOM_WOTS_OTK << 54) | ((layer as u64) << 37) | ((gi as u64) << 6) | ((lvl as u64) << 4) | (q as u64)
}

#[inline]
pub(crate) const fn t_ht_node(layer: u8, tree: u32, h: u8, u: u16) -> u64 {
    (DOM_HT_NODE << 54) | ((layer as u64) << 44) | ((tree as u64) << 20) | ((h as u64) << 15) | (u as u64)
}

#[inline]
pub(crate) const fn t_h_wots(layer: u8, gi: u32, ctr_w: u32) -> u64 {
    (DOM_H_WOTS << 54) | ((layer as u64) << 52) | ((gi as u64) << 21) | (ctr_w as u64)
}

#[inline]
pub(crate) const fn t_kdf_salt() -> u64 {
    (DOM_KDF_SALT << 54) | PID_SHIFTED
}

const _: () = {
    assert!(HYPER_BITS == 31);
    assert!(H_L0 == 7 && H_L1 == 8 && H_L2 == 16 && TOP_LOW_H == 8 && TOP_HIGH_H == 8);
    assert!(COMPACT_CACHE_SLOTS == 1_024 && TOP_CACHE_LEN == 16_384);
    assert!(top_heap_slot(H_L2, 0) == 1);
    assert!(WOTS_W == (WOTS_STEPS as usize) + 1 && WOTS_LEN == 64 && WOTS_PAIRS == 32 && WOTS_SIGMA == 68);
    assert!(FORS_K == 16 && FORS_A == 9 && FORS_T == 512 && FORS_TOTAL_LEAVES == 8_192 && FORS_TOTAL_PAIRS == 4_096);
    assert!(TOTAL_SIBLINGS == 175 && MERKLE_SECTION_LEN == 2_800);
    assert!(WIRE_SALT_OFF == 0 && WIRE_CTR_F_OFF == 32 && WIRE_CTR_W_OFF == 36 && WIRE_CKPTS_OFF == 48);
    assert!(WIRE_FORS_LEAVES_OFF == 112 && WIRE_WOTS_OFF == 368 && WIRE_MERKLE_OFF == 3_440 && IMPRINT_LEN == 6_240);
    // Verify maximum counter in every domain stays strictly below 2^58 (standard BLAKE3 XOF range).
    assert!(t_kdf_salt() < MAX_STD_XOF_COUNTER);
    assert!(t_h_wots(2, HYPER_MASK, CTR_W_LIMIT - 1) < MAX_STD_XOF_COUNTER);
    assert!(t_ht_node(2, (1u32 << 24) - 1, 16, 32_767) < MAX_STD_XOF_COUNTER);
    // Verify wave-lane sum matches TOTAL_SIBLINGS exactly.
    let mut sum = 0usize;
    let mut i = 0usize;
    while i < FORS_A {
        sum += WAVE_LANES[i];
        i += 1;
    }
    assert!(sum == TOTAL_SIBLINGS);
};

// Key-derivation contexts (`BLINCS-128`, `PID = 0x60`).
pub(crate) const CTX_SECRET_SEED: &str = "BLINCS-BLAKE3-q1e9-128-w4c-f16a9-t4-7-8-16 secret seed";
pub(crate) const CTX_PUBLIC_SEED: &str = "BLINCS-BLAKE3-q1e9-128-w4c-f16a9-t4-7-8-16 public seed";
#[cfg(feature = "std")]
pub(crate) const CTX_GENERATE_SIGNET: &str = "BLINCS-BLAKE3-q1e9-128-w4c-f16a9-t4-7-8-16 generate signet";
#[cfg(feature = "std")]
pub(crate) const CTX_MIX: &str = "BLINCS 2026-12-07 randomness: mix";
#[cfg(feature = "std")]
pub(crate) const CTX_NEXT_SEED: &str = "BLINCS 2026-12-07 randomness: next seed";
#[cfg(feature = "std")]
pub(crate) const CTX_RUN_KEY: &str = "BLINCS 2026-12-07 randomness: key of this run";
#[cfg(feature = "std")]
pub(crate) const CTX_KEYGEN_KEY: &str = "BLINCS 2026-12-07 randomness: keygen key";

#[inline]
pub(crate) fn ensure_init() {
    initialize();
}

#[inline]
pub(crate) fn derive_key(context: &str, material: &[u8]) -> [u8; 32] {
    *convenience::hash_with(Mode::DeriveKey(context), material).as_bytes()
}

#[inline]
pub(crate) fn first_n(full: &[u8; 32]) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&full[..N]);
    out
}

/// Expand the 16-byte `pk_seed` into the 32-byte BLAKE3 public key
/// `pk_seed(16) || b"BLINCS-128-PUB\0"(15) || PID(1)`.
#[inline]
pub(crate) fn expand_pub_key(pk_seed: &[u8; N]) -> [u8; 32] {
    let mut key = [0u8; 32];
    key[..N].copy_from_slice(pk_seed);
    key[N..31].copy_from_slice(PUB_KEY_LABEL);
    key[31] = PID;
    key
}

/// Public verifying-key half (`pk_seed`, `root`, and derived `pub_key` / `K_V`).
#[derive(Clone, Copy)]
pub(crate) struct PublicKey {
    pk_seed: [u8; N],
    root: [u8; N],
    pub_key: [u8; 32],
    k_v: [u8; 32],
}

impl PublicKey {
    pub(crate) fn new(pk_seed: [u8; N], root: [u8; N]) -> Self {
        ensure_init();
        let pub_key = expand_pub_key(&pk_seed);
        let pub_eng = HashEngine::new(pub_key, Dispatch::OnCore);
        let k_v = pub_eng.compress_at(&root, t_k_v());
        Self { pk_seed, root, pub_key, k_v }
    }

    #[inline]
    pub(crate) fn pk_seed(&self) -> &[u8; N] {
        &self.pk_seed
    }

    #[inline]
    pub(crate) fn root(&self) -> &[u8; N] {
        &self.root
    }

    #[inline]
    pub(crate) fn vk_bytes(&self) -> [u8; SIGNET_ID_LEN] {
        let mut out = [0u8; SIGNET_ID_LEN];
        out[..N].copy_from_slice(&self.pk_seed);
        out[N..].copy_from_slice(&self.root);
        out
    }

    #[cfg(all(test, feature = "std"))]
    #[inline]
    pub(crate) fn pub_key(&self) -> [u8; 32] {
        self.pub_key
    }

    #[cfg(all(test, feature = "std"))]
    #[inline]
    pub(crate) fn k_v(&self) -> [u8; 32] {
        self.k_v
    }

    #[inline]
    pub(crate) fn engine(&self, dispatch: Dispatch) -> HashEngine {
        HashEngine::new(self.pub_key, dispatch)
    }

    #[inline]
    pub(crate) fn kv_engine(&self, dispatch: Dispatch) -> HashEngine {
        HashEngine::new(self.k_v, dispatch)
    }

    #[inline]
    pub(crate) fn derive_k1(&self, r: &[u8; SALT_LEN]) -> [u8; 32] {
        self.kv_engine(Dispatch::OnCore).compress_at(r, t_k_1())
    }
}

/// Secret signing key `S` (32 B) encapsulating every secret-domain BLAKE3 call (`0x4`, `0x8`, `0xD`).
#[derive(Clone)]
pub(crate) struct SecretKey([u8; 32]);

impl SecretKey {
    pub(crate) fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        ensure_init();
        Self(derive_key(CTX_SECRET_SEED, seed))
    }

    /// Derive the 32-byte hedged salt key `K_salt` (`0xD KDF_SALT`: `vk(32) || opt_rand(32)`).
    #[inline]
    pub(crate) fn derive_k_salt(&self, vk: &[u8; SIGNET_ID_LEN], opt_rand: &[u8; 32]) -> [u8; 32] {
        let mut blk = [0u8; 64];
        blk[..32].copy_from_slice(vk);
        blk[32..64].copy_from_slice(opt_rand);
        HashEngine::new(self.0, Dispatch::OnCore).compress_at(&blk, t_kdf_salt())
    }

    /// Generate `out_pairs.len()` consecutive `FORS_PRF` pairs (`0 B` -> `32 B` = 2 x 16 B secrets).
    #[inline]
    pub(crate) fn fors_prf_range(&self, dispatch: Dispatch, j: u32, start_pair: u16, out_pairs: &mut [[u8; 32]]) {
        assert!(usize::from(start_pair) + out_pairs.len() <= FORS_TOTAL_PAIRS);
        HashEngine::new(self.0, dispatch).compress_counter_range(&[], t_fors_prf(j, start_pair), out_pairs);
    }

    /// Generate `out_pairs.len()` consecutive `WOTS_PRF` pairs (`0 B` -> `32 B` = 2 x 16 B secrets)
    /// for contiguous WOTS keys starting at `(layer, gi_start)` (each key occupies 32 consecutive pairs).
    #[inline]
    pub(crate) fn wots_prf_range(&self, dispatch: Dispatch, layer: u8, gi_start: u32, start_pair: u8, out_pairs: &mut [[u8; 32]]) {
        HashEngine::new(self.0, dispatch).compress_counter_range(&[], t_wots_prf(layer, gi_start, start_pair), out_pairs);
    }
}

/// Hypertree coordinates derived from the 31-bit address `j`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HtCoords {
    pub(crate) j: u32,
    pub(crate) gi: [u32; HT_LAYERS],
    pub(crate) tree: [u32; HT_LAYERS],
    pub(crate) leaf: [u16; HT_LAYERS],
}

impl HtCoords {
    #[inline]
    pub(crate) fn from_j(j: u32) -> Self {
        let j = j & HYPER_MASK;
        let gi0 = j;
        let tree0 = gi0 >> H_L0;
        let leaf0 = u16::try_from(gi0 & ((1u32 << H_L0) - 1)).expect("leaf0 < 128");
        let gi1 = tree0;
        let tree1 = gi1 >> H_L1;
        let leaf1 = u16::try_from(gi1 & ((1u32 << H_L1) - 1)).expect("leaf1 < 256");
        let gi2 = tree1;
        let tree2 = 0u32;
        let leaf2 = u16::try_from(gi2 & ((1u32 << H_L2) - 1)).expect("leaf2 < 65536");
        Self { j, gi: [gi0, gi1, gi2], tree: [tree0, tree1, tree2], leaf: [leaf0, leaf1, leaf2] }
    }
}

/// Constant-time equality over two 32-byte digests via `blake3-servil-core`'s branchless `Hash::eq`.
#[inline]
pub(crate) fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    Hash::from_bytes(*a) == *b
}

/// Constant-time equality over five 16-byte nodes via `blake3-servil-core`'s branchless `Hash::eq`
/// (three non-short-circuiting 32-byte comparisons).
#[inline]
pub(crate) fn ct_eq_5_nodes(a: &[[u8; N]; 5], b: &[[u8; N]; 5]) -> bool {
    let mut x = [0u8; 32];
    let mut y = [0u8; 32];
    x[..N].copy_from_slice(&a[0]);
    x[N..].copy_from_slice(&a[1]);
    y[..N].copy_from_slice(&b[0]);
    y[N..].copy_from_slice(&b[1]);
    let eq0 = ct_eq_32(&x, &y);

    x[..N].copy_from_slice(&a[2]);
    x[N..].copy_from_slice(&a[3]);
    y[..N].copy_from_slice(&b[2]);
    y[N..].copy_from_slice(&b[3]);
    let eq1 = ct_eq_32(&x, &y);

    x[..N].copy_from_slice(&a[4]);
    x[N..].fill(0);
    y[..N].copy_from_slice(&b[4]);
    y[N..].fill(0);
    let eq2 = ct_eq_32(&x, &y);

    eq0 & eq1 & eq2
}
