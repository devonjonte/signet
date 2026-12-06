use crate::engine::{Dispatch, HashEngine, tree_hasher};
use blake3_servil_core::{Mode, convenience, initialize};

/// Experimental prototype suite identifier for `BLINCS-128-q10A` (`q = 10^10`, `d = 4 (7,7,7,14)`,
/// `HC8` + `FORS k=16, a=10` level-major `SoA` + 3-ary 64 B `WOTS_OTK`/`H_COMMIT` + salt-first section-grouped wire).
pub const SUITE_NAME: &str = "BLINCS-BLAKE3-q1e10-128-hc8-f16a10-soa-t3-7-7-7-14";
/// Tentative experimental protocol identifier (`PID = 0x5F`, NOT normative).
pub const PID: u8 = 0x5F;
/// Byte length of a `Signet` / [`crate::CompactSignet`] persisted master seed (`32` bytes).
pub const SEED_LEN: usize = 32;
/// Byte length of a [`crate::SignetId`] wire encoding (`32` bytes: `pk_seed || root`).
pub const SIGNET_ID_LEN: usize = 32;
/// Byte length of the normative BLINCS fixed-width application context (`ctx32`: `32` bytes).
pub const CTX32_LEN: usize = 32;
/// Maximum byte length of a variable-length [`crate::Context`] label (`255` bytes).
pub const MAX_CONTEXT_LEN: usize = 255;

pub(crate) const N: usize = 16;
pub(crate) const SALT_LEN: usize = 32;

// Hypertree: 4 layers with heights (7, 7, 7, 14) = 35 bits (J in [0, 2^35)).
pub(crate) const HT_LAYERS: usize = 4;
pub(crate) const HT_LOW_LAYERS: usize = 3;
pub(crate) const HT_LOW_HEIGHT: usize = 7;
pub(crate) const HT_LOW_LEAVES: usize = 1 << HT_LOW_HEIGHT;
pub(crate) const HT_TOP_HEIGHT: usize = 14;
pub(crate) const HT_TOP_LEAVES: usize = 1 << HT_TOP_HEIGHT;
pub(crate) const HT_TOP_INTERNAL_NODES: usize = HT_TOP_LEAVES - 1;
pub(crate) const HYPER_BITS: usize = HT_LOW_LAYERS * HT_LOW_HEIGHT + HT_TOP_HEIGHT;
pub(crate) const HYPER_MASK: u64 = (1u64 << HYPER_BITS) - 1;

// Unified 2-level van Emde Boas layout constants for layer-3's internal Merkle cache (`h = 1..=14`):
// - `top[1..128]` (`2 KiB`, permanently L1-hot): heights `h = 8..=14` (`top[1]` = root).
// - `subtrees[sub][2..256]` (`64 * 4 KiB = 256 KiB`): heights `h = 1..=7` for subtree `sub = top_local >> 8`.
// Shared identically between host `Signet` RAM `TopCache` and embedded `CompactSignet` Flash cache!
pub(crate) const TOP_CACHE_TOP_SLOTS: usize = 128;
pub(crate) const TOP_CACHE_SUBTREES: usize = 64;
pub(crate) const TOP_CACHE_SUB_SLOTS: usize = 256;
pub(crate) const TOP_CACHE_SUB_HEIGHT: usize = 7;
pub(crate) const TOP_CACHE_TOTAL_SLOTS: usize = TOP_CACHE_TOP_SLOTS + TOP_CACHE_SUBTREES * TOP_CACHE_SUB_SLOTS;

/// Map layer-3 internal node `(h, u)` (`h in 1..=14`, `u in 0..2^(14-h)`) to its canonical
/// 2-level van Emde Boas cache slot (`1..16_512`; `h = 14, u = 0` maps to root slot `1`).
#[inline]
pub(crate) const fn veb_top_slot(h: usize, u: usize) -> usize {
    if h > TOP_CACHE_SUB_HEIGHT {
        (1usize << (HT_TOP_HEIGHT - h)) + u
    } else {
        let shift = (TOP_CACHE_SUB_HEIGHT + 1) - h;
        let sub = u >> shift;
        let local_u = u & ((1usize << shift) - 1);
        TOP_CACHE_TOP_SLOTS + sub * TOP_CACHE_SUB_SLOTS + (1usize << shift) + local_u
    }
}

// Hypercube constant-sum Winternitz (`HC8`): w = 8, len = 48 (24 PRF_PAIR calls), max steps = 7,
// exact constant sum Sigma = 108 (`T[48, 108] = 2^128.18 >= 2^128`).
pub(crate) const WOTS_W: usize = 8;
pub(crate) const WOTS_STEPS: u8 = 7;
pub(crate) const WOTS_LEN: usize = 48;
pub(crate) const WOTS_PAIRS: usize = WOTS_LEN / 2;
pub(crate) const WOTS_SIGMA: usize = 108;

// FORS forest: k = 16 binary trees of height a = 10 (t = 1,024 leaves/tree, 16,384 leaves total;
// 137.5 bits classical FORS security at H = 35, q_s = 10^10; >= 2^96 to 3.65e11, >= 2^80 to 9.01e11).
pub(crate) const FORS_K: usize = 16;
pub(crate) const FORS_A: usize = 10;
pub(crate) const FORS_T: usize = 1 << FORS_A;
pub(crate) const FORS_TOTAL_LEAVES: usize = FORS_K * FORS_T;
pub(crate) const FORS_TOTAL_PAIRS: usize = FORS_TOTAL_LEAVES / 2;
pub(crate) const FORS_LAYER_BYTE: u8 = 0xFF;
pub(crate) const PRF_ROLE_FORS: u8 = 0x00;
pub(crate) const PRF_ROLE_WOTS: u8 = 0x01;

// Salt-first, section-grouped wire layout (`6,480 B`, zero padding bytes):
//   [0,    32)   : Salt R (32 B, first for single-pass streaming K_1 derivation)
//   [32,   2848) : FORS SoA (11 x 256 B strips)
//   [2848, 5920) : WOTS x 4 (4 x 768 B layers)
//   [5920, 6480) : HT auth siblings (35 x 16 B = 560 B: L0 112 B, L1 112 B, L2 112 B, L3 224 B)
pub(crate) const FORS_STRIP_LEN: usize = FORS_K * N;
pub(crate) const FORS_SECTION_LEN: usize = (1 + FORS_A) * FORS_STRIP_LEN;
pub(crate) const WOTS_LAYER_LEN: usize = WOTS_LEN * N;
pub(crate) const WOTS_SECTION_LEN: usize = HT_LAYERS * WOTS_LAYER_LEN;
pub(crate) const HT_LOW_SIBS_LEN: usize = HT_LOW_HEIGHT * N;
pub(crate) const HT_TOP_SIBS_LEN: usize = HT_TOP_HEIGHT * N;
pub(crate) const HT_SIBS_SECTION_LEN: usize = HT_LOW_LAYERS * HT_LOW_SIBS_LEN + HT_TOP_SIBS_LEN;
pub(crate) const WIRE_SALT_OFF: usize = 0;
pub(crate) const WIRE_FORS_OFF: usize = WIRE_SALT_OFF + SALT_LEN;
pub(crate) const WIRE_WOTS_OFF: usize = WIRE_FORS_OFF + FORS_SECTION_LEN;
pub(crate) const WIRE_HT_SIBS_OFF: usize = WIRE_WOTS_OFF + WOTS_SECTION_LEN;
/// Byte length of a `BLINCS-128-q10A` [`crate::Imprint`] (`6,480` bytes).
pub const IMPRINT_LEN: usize = WIRE_HT_SIBS_OFF + HT_SIBS_SECTION_LEN;

const _: () = {
    assert!(HYPER_BITS == 35);
    assert!(HT_LAYERS == 4 && HT_LOW_LAYERS == 3 && HT_LOW_LEAVES == 128 && HT_TOP_LEAVES == 16_384 && HT_TOP_INTERNAL_NODES == 16_383);
    assert!(TOP_CACHE_SUBTREES * TOP_CACHE_SUB_SLOTS == HT_TOP_LEAVES && TOP_CACHE_TOTAL_SLOTS == 16_512);
    assert!(veb_top_slot(HT_TOP_HEIGHT, 0) == 1);
    assert!(WOTS_W == (WOTS_STEPS as usize) + 1 && WOTS_LEN == 48 && WOTS_PAIRS == 24 && WOTS_SIGMA == 108);
    assert!(FORS_T == 1_024 && FORS_TOTAL_LEAVES == 16_384 && FORS_TOTAL_PAIRS == 8_192);
    assert!(FORS_STRIP_LEN == 256 && FORS_SECTION_LEN == 2_816 && FORS_SECTION_LEN.is_multiple_of(256));
    assert!(WOTS_LAYER_LEN == 768 && WOTS_LAYER_LEN.is_multiple_of(256) && WOTS_SECTION_LEN == 3_072);
    assert!(HT_LOW_SIBS_LEN == 112 && HT_TOP_SIBS_LEN == 224 && HT_SIBS_SECTION_LEN == 560);
    assert!(WIRE_SALT_OFF == 0 && WIRE_FORS_OFF == 32 && WIRE_WOTS_OFF == 2_848 && WIRE_HT_SIBS_OFF == 5_920);
    assert!(IMPRINT_LEN == 6_480);
};

// Key-derivation contexts (`BLINCS-128-q10A` experimental suite).
pub(crate) const CTX_CTX32: &str = "BLINCS-ctx32-v1";
pub(crate) const CTX_SECRET_SEED: &str = "Signet BLINCS-BLAKE3-q1e10-128-hc8-f16a10-soa-t3-7-7-7-14 2026-12-06 secret seed";
pub(crate) const CTX_PUBLIC_SEED: &str = "Signet BLINCS-BLAKE3-q1e10-128-hc8-f16a10-soa-t3-7-7-7-14 2026-12-06 public seed";
#[cfg(feature = "std")]
pub(crate) const CTX_GENERATE_SIGNET: &str = "Signet BLINCS-BLAKE3-q1e10-128-hc8-f16a10-soa-t3-7-7-7-14 2026-12-06 generate signet";
#[cfg(feature = "std")]
pub(crate) const CTX_MIX: &str = "Signet 2026-11-28 randomness: mix";
#[cfg(feature = "std")]
pub(crate) const CTX_NEXT_SEED: &str = "Signet 2026-11-28 randomness: next seed";
#[cfg(feature = "std")]
pub(crate) const CTX_RUN_KEY: &str = "Signet 2026-11-28 randomness: key of this run";
#[cfg(feature = "std")]
pub(crate) const CTX_KEYGEN_KEY: &str = "Signet 2026-11-28 randomness: keygen key";

#[inline]
pub(crate) fn ensure_init() {
    initialize();
    crate::coding::ensure_hc8_table();
}

#[inline]
pub(crate) fn keyed(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    *convenience::hash_with(Mode::Keyed(key), data).as_bytes()
}

#[inline]
pub(crate) fn derive_key(context: &str, material: &[u8]) -> [u8; 32] {
    *convenience::hash_with(Mode::DeriveKey(context), material).as_bytes()
}

#[inline]
pub(crate) fn first_n(full: &[u8; 32]) -> [u8; N] {
    full[..N].try_into().unwrap()
}

/// Numbered keyed-BLAKE3 domain tags (`0x01`, `0x03..=0x0B`; `0x02` reserved/unused, `BLINCS_SPEC.pdf` §2).
///
/// Secret tags (`PrfPair`, `KdfSalt`) are used exclusively inside `SecretKey` methods in this
/// module under key `S`; derived verifying-key tags (`KdfMsg`, `HSubset`) run under
/// `K_v = KDF_VK(P; root)`; public tree/chain/VK tags (`ForsLeaf`, `ChainStep`, `WotsOtkNode`,
/// `Node`, `HCommitNode`, `KdfVk`) run under `P = pk_seed || 0^16`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum DomainTag {
    PrfPair = 0x01,
    KdfSalt = 0x03,
    KdfMsg = 0x04,
    HSubset = 0x05,
    ForsLeaf = 0x06,
    ChainStep = 0x07,
    WotsOtkNode = 0x08,
    Node = 0x09,
    HCommitNode = 0x0A,
    KdfVk = 0x0B,
}

/// Structured 12-byte domain prefix `D(tag, a, b, index) = PID || tag || a || b || le64(index)`.
#[inline]
pub(crate) fn domain_prefix12(tag: DomainTag, a: u8, b: u8, index: u64) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[0] = PID;
    out[1] = tag as u8;
    out[2] = a;
    out[3] = b;
    out[4..12].copy_from_slice(&index.to_le_bytes());
    out
}

/// Structured 16-byte header `D(tag, a, b, index) || le32(word) = PID || tag || a || b || le64(index) || le32(word)`.
#[inline]
pub(crate) fn domain_header(tag: DomainTag, a: u8, b: u8, index: u64, word: u32) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..12].copy_from_slice(&domain_prefix12(tag, a, b, index));
    out[12..16].copy_from_slice(&word.to_le_bytes());
    out
}

/// Pack a 32-byte structured input: `header16 || value16`.
#[cfg(feature = "std")]
#[inline]
pub(crate) fn pack_32(dst: &mut [u8; 32], header: [u8; 16], val: &[u8; N]) {
    dst[..16].copy_from_slice(&header);
    dst[16..32].copy_from_slice(val);
}

/// Pack a 48-byte structured node input: `header16 || left16 || right16`.
#[inline]
pub(crate) fn pack_48(dst: &mut [u8; 48], header: [u8; 16], left: &[u8; N], right: &[u8; N]) {
    dst[..16].copy_from_slice(&header);
    dst[16..32].copy_from_slice(left);
    dst[32..48].copy_from_slice(right);
}

/// Pack a 64-byte structured 3-ary node input: `header16 || c0(16) || c1(16) || c2(16)`.
/// Keyed under `P`, with bytes `[0..16)` fixed to the domain/address tweak (`64 B -> 32 B` truncated to 16 B, zero XOF).
#[inline]
pub(crate) fn pack_64(dst: &mut [u8; 64], header: [u8; 16], c0: &[u8; N], c1: &[u8; N], c2: &[u8; N]) {
    dst[..16].copy_from_slice(&header);
    dst[16..32].copy_from_slice(c0);
    dst[32..48].copy_from_slice(c1);
    dst[48..64].copy_from_slice(c2);
}

/// Build the 128-byte input to `03 KDF_SALT(S)`: `5B 03 || 0^30 || v(32) || opt_rand(32) || ctx32(32)`.
#[inline]
pub(crate) fn kdf_salt_input(vk: &[u8; SIGNET_ID_LEN], opt_rand: &[u8; 32], ctx32: &[u8; CTX32_LEN]) -> [u8; 128] {
    let mut out = [0u8; 128];
    out[0] = PID;
    out[1] = DomainTag::KdfSalt as u8;
    out[32..64].copy_from_slice(vk);
    out[64..96].copy_from_slice(opt_rand);
    out[96..128].copy_from_slice(ctx32);
    out
}

/// Build the 32-byte input to `0B KDF_VK(P)`: `5B 0B || 0^14 || root(16)`.
#[inline]
pub(crate) fn kdf_vk_input(root: &[u8; N]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0] = PID;
    out[1] = DomainTag::KdfVk as u8;
    out[16..32].copy_from_slice(root);
    out
}

/// Build the 96-byte input to `04 KDF_MSG(K_v)`: `5B 04 || 0^30 || R(32) || ctx32(32)`.
#[inline]
pub(crate) fn kdf_msg_input(r: &[u8; SALT_LEN], ctx32: &[u8; CTX32_LEN]) -> [u8; 96] {
    let mut out = [0u8; 96];
    out[0] = PID;
    out[1] = DomainTag::KdfMsg as u8;
    out[32..64].copy_from_slice(r);
    out[64..96].copy_from_slice(ctx32);
    out
}

/// Build the 64-byte single-block input to `05 H_SUBSET(K_v)`: `5B 05 || 0^30 || mu(32)`.
#[inline]
pub(crate) fn h_subset_input(mu: &[u8; 32]) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[0] = PID;
    out[1] = DomainTag::HSubset as u8;
    out[32..64].copy_from_slice(mu);
    out
}

/// 35-bit bottom hypertree / FORS address `J in [0, 2^35)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BottomAddr(u64);

impl BottomAddr {
    /// Extract `J = le64decode(X[0..8]) mod 2^35`.
    #[inline]
    pub(crate) fn from_x(x: &[u8; 32]) -> Self {
        let word = u64::from_le_bytes(x[..8].try_into().unwrap());
        Self::from_word(word)
    }

    #[inline]
    pub(crate) const fn from_word(word: u64) -> Self {
        Self(word & HYPER_MASK)
    }

    #[inline]
    pub(crate) const fn as_u64(self) -> u64 {
        self.0
    }

    /// Global layer key index `i = J >> s_l`.
    #[inline]
    pub(crate) const fn layer_global_index(self, layer: Layer) -> u64 {
        self.0 >> layer.shift()
    }

    /// Subtree identifier `tree = i >> h_l` and local leaf index `k_l = i mod 2^{h_l}`.
    #[inline]
    pub(crate) fn layer_coords(self, layer: Layer) -> (u64, u64, usize) {
        let global_idx = self.layer_global_index(layer);
        let h = layer.height();
        let tree = global_idx >> h;
        let local = usize::try_from(global_idx & ((1u64 << h) - 1)).unwrap();
        (global_idx, tree, local)
    }
}

/// Validated hypertree layer (`0..=2` height-7 lower layers, `3` height-14 top layer).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Layer(u8);

impl Layer {
    pub(crate) const ALL: [Self; HT_LAYERS] = [Self(0), Self(1), Self(2), Self(3)];
    pub(crate) const LOWER: [Self; HT_LOW_LAYERS] = [Self(0), Self(1), Self(2)];
    pub(crate) const TOP: Self = Self(3);

    #[inline]
    pub(crate) const fn index(self) -> usize {
        self.0 as usize
    }

    #[inline]
    pub(crate) const fn as_u8(self) -> u8 {
        self.0
    }

    #[inline]
    pub(crate) const fn is_top(self) -> bool {
        self.0 == 3
    }

    #[inline]
    pub(crate) const fn height(self) -> usize {
        if self.is_top() { HT_TOP_HEIGHT } else { HT_LOW_HEIGHT }
    }

    /// Cumulative shift `s_l = sum_{j < l} h_j`: `[0, 7, 14, 21]`.
    #[inline]
    pub(crate) const fn shift(self) -> usize {
        self.index() * HT_LOW_HEIGHT
    }

    /// 256-byte-aligned byte offset of this layer's 768-byte WOTS block (`2816 + 768 * l`).
    #[inline]
    pub(crate) const fn wots_offset(self) -> usize {
        WIRE_WOTS_OFF + self.index() * WOTS_LAYER_LEN
    }

    /// Byte offset of this layer's authentication siblings (`5888 + 112 * l`).
    #[inline]
    pub(crate) const fn sibs_offset(self) -> usize {
        WIRE_HT_SIBS_OFF + self.index() * HT_LOW_SIBS_LEN
    }

    /// Byte length of this layer's authentication siblings (`112` for lower layers, `224` for top).
    #[inline]
    pub(crate) const fn sibs_len(self) -> usize {
        if self.is_top() { HT_TOP_SIBS_LEN } else { HT_LOW_SIBS_LEN }
    }
}

/// Secret signing key `S` (`32` bytes).
///
/// Exposes only narrow secret-domain methods (`01 PRF_PAIR`, `03 KDF_SALT`) and never hands out
/// `S` or a raw `TreeHasher`, structurally preventing secret/public key mixups.
#[derive(Clone, Copy)]
pub(crate) struct SecretKey([u8; 32]);

impl SecretKey {
    pub(crate) fn derive(seed: &[u8; SEED_LEN]) -> Self {
        Self(derive_key(CTX_SECRET_SEED, seed))
    }

    #[cfg(test)]
    pub(crate) const fn from_raw(s: [u8; 32]) -> Self {
        Self(s)
    }

    /// Derive `out.len()` FORS secret pairs starting at global pair index `pair_start` via `01 PRF_PAIR`.
    pub(crate) fn derive_fors_secret_pairs_range(&self, j: BottomAddr, pair_start: u32, dispatch: Dispatch, out: &mut [[u8; 32]]) {
        let tmpl = domain_header(DomainTag::PrfPair, FORS_LAYER_BYTE, PRF_ROLE_FORS, j.as_u64(), 0);
        tree_hasher(&self.0, dispatch).hash_counter_range(&tmpl, 3, pair_start, out);
    }

    /// Derive all `18` Winternitz secret pairs (`36` 16-byte chain starts) for one leaf via `01 PRF_PAIR`.
    pub(crate) fn derive_wots_secret_pairs_one(&self, layer: Layer, global_idx: u64, dispatch: Dispatch, out: &mut [[u8; 32]; WOTS_PAIRS]) {
        let tmpl = domain_header(DomainTag::PrfPair, layer.as_u8(), PRF_ROLE_WOTS, global_idx, 0);
        tree_hasher(&self.0, dispatch).hash_counter_range(&tmpl, 3, 0, out);
    }

    /// Derive `leaves.len() * 18` Winternitz secret pairs in ONE SIMD `hash_many` call via `01 PRF_PAIR`.
    #[cfg(feature = "std")]
    pub(crate) fn derive_wots_secret_pairs_many(&self, leaves: &[(Layer, u64)], dispatch: Dispatch, in16: &mut [[u8; 16]], out: &mut [[u8; 32]]) {
        let total = leaves.len() * WOTS_PAIRS;
        assert!(in16.len() >= total && out.len() >= total);
        let mut slot = 0usize;
        for &(layer, global_idx) in leaves {
            let layer_u8 = layer.as_u8();
            for pair in 0..WOTS_PAIRS {
                in16[slot] = domain_header(DomainTag::PrfPair, layer_u8, PRF_ROLE_WOTS, global_idx, u32::try_from(pair).unwrap());
                slot += 1;
            }
        }
        tree_hasher(&self.0, dispatch).hash_many(&in16[..total], &mut out[..total]);
    }

    /// Derive the 32-byte per-imprint salt-hashing key `K_salt` via `03 KDF_SALT`.
    pub(crate) fn derive_salt_key(&self, vk: &[u8; SIGNET_ID_LEN], opt_rand: &[u8; 32], ctx32: &[u8; CTX32_LEN]) -> [u8; 32] {
        let input = kdf_salt_input(vk, opt_rand, ctx32);
        keyed(&self.0, &input)
    }
}

/// Public compression key `P = pk_seed || 0^16` (`32` bytes, `BLINCS_SPEC.pdf` §1).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct PublicKey([u8; 32]);

impl PublicKey {
    pub(crate) fn from_seed(pk_seed: &[u8; N]) -> Self {
        let mut p = [0u8; 32];
        p[..N].copy_from_slice(pk_seed);
        Self(p)
    }

    /// Derive the 32-byte verifying-key binding key `K_v = 0B KDF_VK(P; root)`.
    pub(crate) fn derive_vk_key(&self, root: &[u8; N]) -> [u8; 32] {
        let input = kdf_vk_input(root);
        keyed(&self.0, &input)
    }

    pub(crate) fn engine(&self, dispatch: Dispatch) -> HashEngine {
        HashEngine::new(self.0, dispatch)
    }
}
