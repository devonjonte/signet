//! Compact `#![no_std]`, zero-allocation, `<16 KiB`-SRAM signer (`CompactSignet`) for
//! `BLINCS-128-C123` (`PID = 0x5E`) on Arm Cortex-M33/M55 microcontrollers and bare-metal 64-bit targets
//! (`default-features = false`).
//!
//! Shares the exact wire format, [`Context`], [`SignetId`], [`Sink`], and verification logic as
//! the host `std` [`crate::Signet`]:
//! - Zero heap allocation, zero static RAM, `<16 KiB` peak stack during signing.
//! - Supports an optional Flash-resident `262,128 B` (`16,383`-node) signing cache (`0 B` SRAM)
//!   for fast signing, or `None` for zero-Flash signing.
//! - Self-verifies every generated signature before returning; enable Cargo feature
//!   `glitch-hardening` for double-sign verification with zero extra signature buffer RAM.

use core::fmt;

#[cfg(feature = "glitch-hardening")]
use blake3_servil_core::{Mode, convenience};

use crate::coding::{encode_wots_compact, extract_fors_indices};
use crate::content::{hash_message_slice, hash_message_with, hash_message_with_recheck};
use crate::engine::{Dispatch, HashEngine};
use crate::few_time::h_commit;
use crate::params::{
    BottomAddr, CTX_PUBLIC_SEED, DomainTag, FORS_A, FORS_K, FORS_LAYER_BYTE, FORS_SECTION_LEN, FORS_STRIP_LEN, FORS_T, HT_TOP_HEIGHT, HT_TOP_LEAVES,
    IMPRINT_LEN, Layer, N, PublicKey, SALT_LEN, SEED_LEN, SIGNET_ID_LEN, SecretKey, TOP_CACHE_SUB_HEIGHT, TOP_CACHE_SUB_SLOTS, TOP_CACHE_SUBTREES,
    TOP_CACHE_TOP_SLOTS, TOP_CACHE_TOTAL_SLOTS, WIRE_FORS_OFF, WIRE_SALT_OFF, WOTS_LEN, WOTS_PAIRS, WOTS_STEPS, domain_header, domain_prefix12, ensure_init,
    first_n, pack_48, veb_top_slot,
};
use crate::{Context, ImprintError, SignetId, Sink, compute_k1, compute_subset_digest, ct_eq_32, ct_eq_n};

/// Number of 16-byte slots in the unified 2-level van Emde Boas layer-3 Merkle cache
/// (`16,512 × 16 B = 264,192 B` = `2 KiB` top block `h = 8..=14` + `64 × 4 KiB` contiguous
/// subtrees `h = 1..=7`; `cache[1] == root`). Store in Flash (`&'static [[u8; 16]; TOP_CACHE_LEN]`)
/// for `0 B` SRAM overhead, clustering all 7 lower sibling reads inside ONE `4 KiB` Flash block!
pub const TOP_CACHE_LEN: usize = TOP_CACHE_TOTAL_SLOTS;

/// Compact `#![no_std]` zero-allocation `BLINCS-128-C123` signer (`96` bytes, zero heap, `<16 KiB` SRAM).
///
/// Use [`CompactSignet::from_seed`] (or [`CompactSignet::from_seed_with_cache_writer`] to stream
/// the `262,128 B` signing cache directly into Flash during provisioning), then sign into a
/// caller-owned `[u8; IMPRINT_LEN]` buffer with [`CompactSignet::imprint_into`] or
/// [`CompactSignet::imprint_with_into`].
pub struct CompactSignet {
    seed: [u8; SEED_LEN],
    secret_key: SecretKey,
    id: SignetId,
}

impl fmt::Debug for CompactSignet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CompactSignet({:?})", self.id)
    }
}

impl CompactSignet {
    /// Derive a compact signet from a 32-byte master `seed` using `<4 KiB` working SRAM (`0` heap).
    #[must_use]
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        Self::from_seed_with_cache_writer(seed, |_, _| {})
    }

    /// Derive a compact signet from `seed` and stream every internal node of the canonical
    /// `262,128 B` layer-4 Merkle cache (`idx in 0..TOP_CACHE_LEN`, where `idx = heap_idx - 1`
    /// and `idx == 0` is `root`) to `emit_cache_node` for direct Flash programming
    /// (`<4 KiB` working SRAM, `0` heap).
    #[must_use]
    pub fn from_seed_with_cache_writer(seed: &[u8; SEED_LEN], mut emit_cache_node: impl FnMut(usize, &[u8; N])) -> Self {
        ensure_init();
        let secret_key = SecretKey::derive(seed);
        let pk_seed = first_n(&crate::params::derive_key(CTX_PUBLIC_SEED, seed));
        Self::from_key_parts(*seed, secret_key, pk_seed, &mut emit_cache_node)
    }

    /// Reconstruct a compact signet in constant time (`O(1)`, zero KeyGen compressions) when `seed`
    /// and its precomputed `id` (or `top_cache[0]`) are already stored in non-volatile memory.
    ///
    /// Asserts that `id` matches `pk_seed` derived from `seed`.
    #[must_use]
    pub fn from_seed_and_id(seed: &[u8; SEED_LEN], id: SignetId) -> Self {
        ensure_init();
        let secret_key = SecretKey::derive(seed);
        let pk_seed = first_n(&crate::params::derive_key(CTX_PUBLIC_SEED, seed));
        let id_pk_seed: &[u8; N] = id.as_bytes()[..N].try_into().unwrap();
        assert!(ct_eq_n(&pk_seed, id_pk_seed), "CompactSignet::from_seed_and_id: pk_seed mismatch");
        Self { seed: *seed, secret_key, id }
    }

    fn from_key_parts(seed: [u8; SEED_LEN], secret_key: SecretKey, pk_seed: [u8; N], emit_cache_node: &mut impl FnMut(usize, &[u8; N])) -> Self {
        let public_key = PublicKey::from_seed(&pk_seed);
        let root = build_layer4_root_streaming(&secret_key, &public_key, emit_cache_node);
        let mut id_bytes = [0u8; SIGNET_ID_LEN];
        id_bytes[..N].copy_from_slice(&pk_seed);
        id_bytes[N..].copy_from_slice(&root);
        Self { seed, secret_key, id: SignetId::from_parts(id_bytes, public_key) }
    }

    /// The 32-byte master seed from which this compact signet was derived.
    pub fn seed(&self) -> &[u8; SEED_LEN] {
        &self.seed
    }

    /// The 32-byte identifier of this signet (`pk_seed || root`).
    pub fn id(&self) -> SignetId {
        self.id
    }

    fn sign_from_mu(
        &self,
        #[cfg_attr(not(feature = "glitch-hardening"), allow(unused_variables))] k_salt: &[u8; 32],
        r: &[u8; SALT_LEN],
        mu: &[u8; 32],
        top_cache: Option<&[[u8; N]; TOP_CACHE_LEN]>,
        sig: &mut [u8; IMPRINT_LEN],
    ) {
        if let Some(cache) = top_cache {
            assert!(ct_eq_n(&cache[1], self.id.root()), "internal error: layer-3 vEB cache root mismatch");
        }
        let x = compute_subset_digest(self.id.vk_key(), mu);
        let j = BottomAddr::from_x(&x);

        sign_once(&self.secret_key, &self.id.public_key, r, j, &x, top_cache, sig);
        #[cfg(feature = "glitch-hardening")]
        {
            let tag1 = *convenience::hash_with(Mode::Keyed(k_salt), sig).as_bytes();
            sign_once(&self.secret_key, &self.id.public_key, r, j, &x, top_cache, sig);
            let tag2 = *convenience::hash_with(Mode::Keyed(k_salt), sig).as_bytes();
            assert!(ct_eq_32(&tag1, &tag2), "internal error: glitch-hardening double-sign mismatch detected");
        }
        assert!(self.id.verify_mu_bytes(r, mu, sig).is_ok(), "internal error: generated imprint failed self-verification");
    }

    /// Sign an in-memory `message` into caller-owned `sig` (`7,360` bytes) using `<16 KiB` SRAM.
    ///
    /// Supply 32 fresh bytes for `opt_rand` from a 256-bit-strength hardware TRNG / RBG on every
    /// production signing call, aborting on any RNG error (never substitute a fixed constant in
    /// production; fixed values are for conformance tests only). Pass `Some(cache)` for a
    /// Flash-resident `262,128 B` signing cache (`0 B` SRAM; panics if `cache[0] != id.root()`),
    /// or `None` for zero-Flash signing. Self-verifies before returning.
    pub fn imprint_into(
        &self,
        opt_rand: &[u8; 32],
        ctx: Context<'_>,
        message: &[u8],
        top_cache: Option<&[[u8; N]; TOP_CACHE_LEN]>,
        sig: &mut [u8; IMPRINT_LEN],
    ) {
        ensure_init();
        let ctx32 = ctx.to_ctx32();
        let k_salt = self.secret_key.derive_salt_key(self.id.as_bytes(), opt_rand, &ctx32);
        let r = hash_message_slice(&k_salt, message);
        let k_1 = compute_k1(self.id.vk_key(), &r, &ctx32);
        let mu = hash_message_slice(&k_1, message);
        self.sign_from_mu(&k_salt, &r, &mu, top_cache, sig);
    }

    /// Streaming two-pass signing into caller-owned `sig` (`7,360` bytes) using `<16 KiB` SRAM.
    ///
    /// `produce` is called twice and must emit identical bytes both times (returning
    /// `Err(ImprintError::StreamChanged)` if the bytes or length differ). Supply 32 fresh bytes
    /// for `opt_rand` from a 256-bit-strength hardware TRNG / RBG on every production call,
    /// aborting on any RNG error (see [`Self::imprint_into`]). Pass `Some(cache)` for the
    /// `262,128 B` Flash cache (panics on root mismatch) or `None` for uncached signing.
    pub fn imprint_with_into<E>(
        &self,
        opt_rand: &[u8; 32],
        ctx: Context<'_>,
        top_cache: Option<&[[u8; N]; TOP_CACHE_LEN]>,
        sig: &mut [u8; IMPRINT_LEN],
        produce: impl for<'s> Fn(&mut Sink<'s>) -> Result<(), E>,
    ) -> Result<(), ImprintError<E>> {
        ensure_init();
        let ctx32 = ctx.to_ctx32();
        let k_salt = self.secret_key.derive_salt_key(self.id.as_bytes(), opt_rand, &ctx32);
        let Some((r, len1)) = hash_message_with(&k_salt, &produce).map_err(ImprintError::Source)? else {
            return Err(ImprintError::LengthOverflow);
        };
        let k_1 = compute_k1(self.id.vk_key(), &r, &ctx32);
        let Some(pass2) = hash_message_with_recheck(&k_1, &k_salt, &produce).map_err(ImprintError::Source)? else {
            return Err(ImprintError::LengthOverflow);
        };
        if len1 != pass2.total_bytes || !ct_eq_32(&r, &pass2.recheck_salt) {
            return Err(ImprintError::StreamChanged);
        }
        self.sign_from_mu(&k_salt, &r, &pass2.digest, top_cache, sig);
        Ok(())
    }
}

// ---------- Compact 4-Leaf WOTS Quad (`<3 KiB` stack, 0 scalar tails on h=0..=3 on M55 MVE!) ----------

const COMPACT_H0_LEN: usize = 16;

/// Compute one WOTS leaf's `h = 0` 3-ary `64 B` node array (`48 -> 16`, `256 B`), freeing the
/// `1,536 B` chain-init buffer before returning so peak stack never overlaps with the 4-leaf fold.
#[inline(never)]
fn compute_wots_leaf_h0(
    secret: &SecretKey,
    pub_eng: &HashEngine,
    layer: Layer,
    i_global: u64,
    save_pairs: Option<&mut [[u8; 32]; WOTS_PAIRS]>,
    out_h0: &mut [[u8; N]; COMPACT_H0_LEN],
) {
    use crate::params::pack_64;
    let mut pairs = [[0u8; 32]; WOTS_PAIRS];
    secret.derive_wots_secret_pairs_one(layer, i_global, Dispatch::OnCore, &mut pairs);
    if let Some(dst) = save_pairs {
        *dst = pairs;
    }
    let l_u8 = layer.as_u8();
    let mut inits = [[0u8; 32]; WOTS_LEN];
    for (p, pair) in pairs.iter().enumerate() {
        let c0 = 2 * p;
        let c1 = c0 + 1;
        inits[c0][..12].copy_from_slice(&domain_prefix12(DomainTag::ChainStep, l_u8, u8::try_from(c0).unwrap(), i_global));
        inits[c0][16..32].copy_from_slice(&pair[..16]);
        inits[c1][..12].copy_from_slice(&domain_prefix12(DomainTag::ChainStep, l_u8, u8::try_from(c1).unwrap(), i_global));
        inits[c1][16..32].copy_from_slice(&pair[16..32]);
    }
    let mut endpoints = [[0u8; N]; WOTS_LEN];
    pub_eng.hash_chains_fixed(&inits, u32::from(WOTS_STEPS), &mut endpoints);
    let mut msgs64 = [[0u8; 64]; 16];
    for (u, dst) in msgs64.iter_mut().enumerate() {
        pack_64(
            dst,
            domain_header(DomainTag::WotsOtkNode, l_u8, 0, i_global, u32::try_from(u).unwrap()),
            &endpoints[3 * u],
            &endpoints[3 * u + 1],
            &endpoints[3 * u + 2],
        );
    }
    pub_eng.hash_many_64(&msgs64, out_h0);
}

/// Fold 4 leaves' `h = 0` arrays (`4 x 16` nodes) through 3-ary `h = 1..=3` in exact multiples of 4
/// (`20, 8, 4` — zero scalar tails on 4-lane Cortex-M55 Helium MVE!).
#[inline(never)]
fn fold_wots_quad_h1_to_pk(pub_eng: &HashEngine, layer: Layer, base_global: u64, h0: &[[[u8; N]; COMPACT_H0_LEN]; 4]) -> [[u8; N]; 4] {
    use crate::params::pack_64;
    let l_u8 = layer.as_u8();
    // h = 1: 4 x 5 = 20 triples (exact 5 x 4 MVE!), promoting h0[k][15]
    let mut msgs64 = [[0u8; 64]; 20];
    let mut out20 = [[0u8; N]; 20];
    for (k, leaf_h0) in h0.iter().enumerate() {
        let g = base_global + u64::try_from(k).unwrap();
        for u in 0..5usize {
            pack_64(
                &mut msgs64[k * 5 + u],
                domain_header(DomainTag::WotsOtkNode, l_u8, 1, g, u32::try_from(u).unwrap()),
                &leaf_h0[3 * u],
                &leaf_h0[3 * u + 1],
                &leaf_h0[3 * u + 2],
            );
        }
    }
    pub_eng.hash_many_64(&msgs64, &mut out20);

    // h = 2: 4 x 2 = 8 triples (exact 2 x 4 MVE!)
    let mut out8 = [[0u8; N]; 8];
    for (k, leaf_h0) in h0.iter().enumerate() {
        let g = base_global + u64::try_from(k).unwrap();
        let base = k * 5;
        pack_64(
            &mut msgs64[k * 2],
            domain_header(DomainTag::WotsOtkNode, l_u8, 2, g, 0),
            &out20[base],
            &out20[base + 1],
            &out20[base + 2],
        );
        pack_64(
            &mut msgs64[k * 2 + 1],
            domain_header(DomainTag::WotsOtkNode, l_u8, 2, g, 1),
            &out20[base + 3],
            &out20[base + 4],
            &leaf_h0[15],
        );
    }
    pub_eng.hash_many_64(&msgs64[..8], &mut out8);

    // h = 3: 4 x 1 = 4 pairs (exact 4 MVE!)
    let mut msgs48 = [[0u8; 48]; 4];
    for k in 0..4usize {
        let g = base_global + u64::try_from(k).unwrap();
        pack_48(&mut msgs48[k], domain_header(DomainTag::WotsOtkNode, l_u8, 3, g, 0), &out8[k * 2], &out8[k * 2 + 1]);
    }
    let mut pks = [[0u8; N]; 4];
    pub_eng.hash_many_48(&msgs48, &mut pks);
    pks
}

#[inline(never)]
fn compute_wots_quad_pks(
    secret: &SecretKey,
    pub_eng: &HashEngine,
    layer: Layer,
    base_global: u64,
    save_rel: Option<(usize, &mut [[u8; 32]; WOTS_PAIRS])>,
) -> [[u8; N]; 4] {
    let mut h0 = [[[0u8; N]; COMPACT_H0_LEN]; 4];
    let mut save_slot = save_rel;
    for (k, dst_h0) in h0.iter_mut().enumerate() {
        let save = match &mut save_slot {
            Some((rel, pairs_dst)) if *rel == k => Some(&mut **pairs_dst),
            _ => None,
        };
        compute_wots_leaf_h0(secret, pub_eng, layer, base_global + u64::try_from(k).unwrap(), save, dst_h0);
    }
    fold_wots_quad_h1_to_pk(pub_eng, layer, base_global, &h0)
}

#[inline(never)]
fn compute_wots_leaf_pk_single(secret: &SecretKey, pub_eng: &HashEngine, layer: Layer, i_global: u64) -> [u8; N] {
    use crate::params::pack_64;
    let mut h0 = [[0u8; N]; COMPACT_H0_LEN];
    compute_wots_leaf_h0(secret, pub_eng, layer, i_global, None, &mut h0);
    let l_u8 = layer.as_u8();
    let mut msgs64 = [[0u8; 64]; 5];
    let mut b6 = [[0u8; N]; 6];
    for (u, dst) in msgs64.iter_mut().enumerate() {
        pack_64(
            dst,
            domain_header(DomainTag::WotsOtkNode, l_u8, 1, i_global, u32::try_from(u).unwrap()),
            &h0[3 * u],
            &h0[3 * u + 1],
            &h0[3 * u + 2],
        );
    }
    pub_eng.hash_many_64(&msgs64, &mut b6[..5]);
    b6[5] = h0[15];
    for (u, dst) in msgs64[..2].iter_mut().enumerate() {
        pack_64(
            dst,
            domain_header(DomainTag::WotsOtkNode, l_u8, 2, i_global, u32::try_from(u).unwrap()),
            &b6[3 * u],
            &b6[3 * u + 1],
            &b6[3 * u + 2],
        );
    }
    let mut b2 = [[0u8; N]; 2];
    pub_eng.hash_many_64(&msgs64[..2], &mut b2);
    let pfx = domain_prefix12(DomainTag::WotsOtkNode, l_u8, 3, i_global);
    pub_eng.hash_merkle_path(&pfx, 3, 0, &b2[0], &b2[1..2])
}

// ---------- Streaming Layer-4 KeyGen / Top Cache Builder (`<4 KiB` SRAM) ----------

#[inline(never)]
fn build_layer4_root_streaming(secret: &SecretKey, public: &PublicKey, emit_cache_node: &mut impl FnMut(usize, &[u8; N])) -> [u8; N] {
    let pub_eng = public.engine(Dispatch::OnCore);
    let mut stack = [[0u8; N]; HT_TOP_HEIGHT + 1];
    let mut h1 = [[0u8; N]; 2];
    let mut h2 = [[0u8; N]; 1];

    for q in 0..(HT_TOP_LEAVES / 4) {
        let base_leaf = u64::try_from(q * 4).unwrap();
        let quad = compute_wots_quad_pks(secret, &pub_eng, Layer::TOP, base_leaf, None);

        let pfx0 = domain_prefix12(DomainTag::Node, Layer::TOP.as_u8(), 0, 0);
        pub_eng.hash_pairs_16(&pfx0, u32::try_from(q * 2).unwrap(), &quad, &mut h1);
        emit_cache_node(veb_top_slot(1, q * 2), &h1[0]);
        emit_cache_node(veb_top_slot(1, q * 2 + 1), &h1[1]);

        let pfx1 = domain_prefix12(DomainTag::Node, Layer::TOP.as_u8(), 1, 0);
        pub_eng.hash_pairs_16(&pfx1, u32::try_from(q).unwrap(), &h1, &mut h2);
        emit_cache_node(veb_top_slot(2, q), &h2[0]);

        let mut cur = h2[0];
        let mut idx = q;
        for (h, slot) in stack.iter_mut().enumerate().take(HT_TOP_HEIGHT).skip(2) {
            if (idx & 1) == 0 {
                *slot = cur;
                break;
            }
            let u = idx >> 1;
            let pfx = domain_prefix12(DomainTag::Node, Layer::TOP.as_u8(), u8::try_from(h).unwrap(), 0);
            let pair = [*slot, cur];
            let mut parent = [[0u8; N]; 1];
            pub_eng.hash_pairs_16(&pfx, u32::try_from(u).unwrap(), &pair, &mut parent);
            cur = parent[0];
            emit_cache_node(veb_top_slot(h + 1, u), &cur);
            idx = u;
        }
        if q + 1 == HT_TOP_LEAVES / 4 {
            return cur;
        }
    }
    unreachable!()
}

// ---------- Streaming Hypertree & FORS Sign (`~4.8 KiB` SRAM) ----------

#[inline(never)]
fn run_wots_sign_chains(
    pub_eng: &HashEngine,
    layer: Layer,
    i_global: u64,
    active_pairs: &[[u8; 32]; WOTS_PAIRS],
    digits: &[u8; WOTS_LEN],
    wots_out: &mut [u8],
) {
    let l_u8 = layer.as_u8();
    let mut inits = [[0u8; 32]; WOTS_LEN];
    let mut steps = [0u32; WOTS_LEN];
    for (p, pair) in active_pairs.iter().enumerate() {
        let c0 = 2 * p;
        let c1 = c0 + 1;
        inits[c0][..12].copy_from_slice(&domain_prefix12(DomainTag::ChainStep, l_u8, u8::try_from(c0).unwrap(), i_global));
        inits[c0][16..32].copy_from_slice(&pair[..16]);
        steps[c0] = u32::from(WOTS_STEPS - digits[c0]);

        inits[c1][..12].copy_from_slice(&domain_prefix12(DomainTag::ChainStep, l_u8, u8::try_from(c1).unwrap(), i_global));
        inits[c1][16..32].copy_from_slice(&pair[16..32]);
        steps[c1] = u32::from(WOTS_STEPS - digits[c1]);
    }
    let mut out = [[0u8; N]; WOTS_LEN];
    pub_eng.hash_chains_varlen(&inits, &steps, &mut out);
    for (c, node) in out.iter().enumerate() {
        wots_out[c * N..(c + 1) * N].copy_from_slice(node);
    }
}

#[inline(never)]
fn sign_wots_active(pub_eng: &HashEngine, layer: Layer, i_global: u64, active_pairs: &[[u8; 32]; WOTS_PAIRS], target: &[u8; N], wots_out: &mut [u8]) {
    // Run zero-ROM HC8 peel and WOTS chain advance sequentially so their stack frames never overlap.
    let digits = encode_wots_compact(target);
    run_wots_sign_chains(pub_eng, layer, i_global, active_pairs, &digits, wots_out);
}

#[inline(never)]
fn sign_subtree_streaming(
    secret: &SecretKey,
    pub_eng: &HashEngine,
    layer: Layer,
    tree: u64,
    local: usize,
    target: &[u8; N],
    sig: &mut [u8; IMPRINT_LEN],
) -> [u8; N] {
    let height = layer.height();
    let leaves = 1usize << height;
    let base_idx = tree << height;
    let l_u8 = layer.as_u8();
    let wots_off = layer.wots_offset();
    let auth_off = layer.sibs_offset();

    let mut stack = [[0u8; N]; HT_TOP_HEIGHT];
    let mut h1 = [[0u8; N]; 2];
    let mut h2 = [[0u8; N]; 1];
    let mut active_pairs = [[0u8; 32]; WOTS_PAIRS];
    let mut root = [0u8; N];

    for q in 0..(leaves / 4) {
        let q_base = q * 4;
        let save_rel = if local >= q_base && local < q_base + 4 { Some((local - q_base, &mut active_pairs)) } else { None };
        let quad = compute_wots_quad_pks(secret, pub_eng, layer, base_idx + u64::try_from(q_base).unwrap(), save_rel);
        if local >= q_base && local < q_base + 4 {
            let rel = local - q_base;
            sig[auth_off..auth_off + N].copy_from_slice(&quad[rel ^ 1]);
        }
        let pfx0 = domain_prefix12(DomainTag::Node, l_u8, 0, tree);
        pub_eng.hash_pairs_16(&pfx0, u32::try_from(q * 2).unwrap(), &quad, &mut h1);

        if local >= q_base && local < q_base + 4 {
            let rel = (local - q_base) >> 1;
            sig[auth_off + N..auth_off + 2 * N].copy_from_slice(&h1[rel ^ 1]);
        }
        let pfx1 = domain_prefix12(DomainTag::Node, l_u8, 1, tree);
        pub_eng.hash_pairs_16(&pfx1, u32::try_from(q).unwrap(), &h1, &mut h2);

        let mut cur = h2[0];
        let mut idx = q;
        for (h, slot) in stack.iter_mut().enumerate().take(height).skip(2) {
            if idx == ((local >> h) ^ 1) {
                sig[auth_off + h * N..auth_off + (h + 1) * N].copy_from_slice(&cur);
            }
            if (idx & 1) == 0 {
                *slot = cur;
                break;
            }
            let u = idx >> 1;
            let pfx = domain_prefix12(DomainTag::Node, l_u8, u8::try_from(h).unwrap(), tree);
            let pair = [*slot, cur];
            let mut parent = [[0u8; N]; 1];
            pub_eng.hash_pairs_16(&pfx, u32::try_from(u).unwrap(), &pair, &mut parent);
            cur = parent[0];
            idx = u;
        }
        if q + 1 == leaves / 4 {
            root = cur;
        }
    }

    let i_global = base_idx + u64::try_from(local).unwrap();
    sign_wots_active(pub_eng, layer, i_global, &active_pairs, target, &mut sig[wots_off..wots_off + WOTS_LEN * N]);
    root
}

/// Build all 12 FORS trees with `<2.5 KiB` working SRAM using 16-leaf 4-lane MVE mini-subtrees
/// (`h = 0..4`) AND 16-node buffered height-4/5 4-lane MVE folding (`h = 4..6`, converting 2,304
/// internal FORS hashes from scalar to 4-lane MVE).
#[inline(never)]
fn fors_sign_streaming(secret: &SecretKey, pub_eng: &HashEngine, j: BottomAddr, x: &[u8; 32], fors_out: &mut [u8; FORS_SECTION_LEN]) -> [u8; N] {
    let indices = extract_fors_indices(x);
    let j_u64 = j.as_u64();
    let leaf_pfx = domain_prefix12(DomainTag::ForsLeaf, 0, 0, j_u64);
    let mut roots = [[0u8; N]; FORS_K];

    let mut pairs = [[0u8; 32]; 8];
    let mut leaf_in = [[0u8; 32]; 16];
    let mut l0 = [[0u8; N]; 16];
    let mut l1 = [[0u8; N]; 8];
    let mut l2 = [[0u8; N]; 4];
    let mut l3 = [[0u8; N]; 2];
    let mut l4 = [[0u8; N]; 1];
    let mut h4_buf = [[0u8; N]; 16];
    let mut h5_buf = [[0u8; N]; 8];
    let mut h6_buf = [[0u8; N]; 4];
    let mut h7_buf = [[0u8; N]; 2];
    let mut h8_buf = [[0u8; N]; 1];
    let mut stack = [[0u8; N]; FORS_A];

    for (r, &x_r) in indices.iter().enumerate() {
        let base_g = r * FORS_T;
        let x_local = usize::from(x_r);
        let soa_slot = |h_strip: usize| h_strip * FORS_STRIP_LEN + r * N;

        // Process each 1,024-leaf tree as 4 chunks of 256 leaves (`16 × 16`-leaf blocks):
        // heights 0..=5 fold cleanly via 4-lane MVE quads, heights 8..10 via 2-slot treehash.
        for chunk256 in 0..(FORS_T / 256) {
            let chunk_blk_base = chunk256 * 16;
            for (sub, h4_slot) in h4_buf.iter_mut().enumerate() {
                let blk = chunk_blk_base + sub;
                let g_start = base_g + blk * 16;
                let pair_start = u32::try_from(g_start / 2).unwrap();
                secret.derive_fors_secret_pairs_range(j, pair_start, Dispatch::OnCore, &mut pairs);

                if (x_local >> 4) == blk {
                    let rel = x_local & 15;
                    let half = (rel & 1) * N;
                    let off = soa_slot(0);
                    fors_out[off..off + N].copy_from_slice(&pairs[rel >> 1][half..half + N]);
                }

                for (p, pair) in pairs.iter().enumerate() {
                    let g0 = u32::try_from(g_start + 2 * p).unwrap();
                    let d0 = &mut leaf_in[2 * p];
                    d0[..12].copy_from_slice(&leaf_pfx);
                    d0[12..16].copy_from_slice(&g0.to_le_bytes());
                    d0[16..32].copy_from_slice(&pair[..N]);
                    let d1 = &mut leaf_in[2 * p + 1];
                    d1[..12].copy_from_slice(&leaf_pfx);
                    d1[12..16].copy_from_slice(&(g0 + 1).to_le_bytes());
                    d1[16..32].copy_from_slice(&pair[N..]);
                }
                pub_eng.hash_many_32(&leaf_in, &mut l0);

                if (x_local >> 4) == blk {
                    let off = soa_slot(1);
                    fors_out[off..off + N].copy_from_slice(&l0[(x_local & 15) ^ 1]);
                }
                let pfx0 = domain_prefix12(DomainTag::Node, FORS_LAYER_BYTE, 0, j_u64);
                pub_eng.hash_pairs_16(&pfx0, u32::try_from(g_start >> 1).unwrap(), &l0, &mut l1);

                if (x_local >> 4) == blk {
                    let off = soa_slot(2);
                    fors_out[off..off + N].copy_from_slice(&l1[((x_local >> 1) & 7) ^ 1]);
                }
                let pfx1 = domain_prefix12(DomainTag::Node, FORS_LAYER_BYTE, 1, j_u64);
                pub_eng.hash_pairs_16(&pfx1, u32::try_from(g_start >> 2).unwrap(), &l1, &mut l2);

                if (x_local >> 4) == blk {
                    let off = soa_slot(3);
                    fors_out[off..off + N].copy_from_slice(&l2[((x_local >> 2) & 3) ^ 1]);
                }
                let pfx2 = domain_prefix12(DomainTag::Node, FORS_LAYER_BYTE, 2, j_u64);
                pub_eng.hash_pairs_16(&pfx2, u32::try_from(g_start >> 3).unwrap(), &l2, &mut l3);

                if (x_local >> 4) == blk {
                    let off = soa_slot(4);
                    fors_out[off..off + N].copy_from_slice(&l3[((x_local >> 3) & 1) ^ 1]);
                }
                let pfx3 = domain_prefix12(DomainTag::Node, FORS_LAYER_BYTE, 3, j_u64);
                pub_eng.hash_pairs_16(&pfx3, u32::try_from(g_start >> 4).unwrap(), &l3, &mut l4);
                *h4_slot = l4[0];
            }

            // Fold 16 height-4 nodes -> 8 (h=4) -> 4 (h=5) -> 2 (h=6) -> 1 (h=7)!
            let g_chunk = base_g + chunk256 * 256;
            if (x_local >> 8) == chunk256 {
                let off = soa_slot(5);
                fors_out[off..off + N].copy_from_slice(&h4_buf[((x_local >> 4) & 15) ^ 1]);
            }
            let pfx4 = domain_prefix12(DomainTag::Node, FORS_LAYER_BYTE, 4, j_u64);
            pub_eng.hash_pairs_16(&pfx4, u32::try_from(g_chunk >> 5).unwrap(), &h4_buf, &mut h5_buf);

            if (x_local >> 8) == chunk256 {
                let off = soa_slot(6);
                fors_out[off..off + N].copy_from_slice(&h5_buf[((x_local >> 5) & 7) ^ 1]);
            }
            let pfx5 = domain_prefix12(DomainTag::Node, FORS_LAYER_BYTE, 5, j_u64);
            pub_eng.hash_pairs_16(&pfx5, u32::try_from(g_chunk >> 6).unwrap(), &h5_buf, &mut h6_buf);

            if (x_local >> 8) == chunk256 {
                let off = soa_slot(7);
                fors_out[off..off + N].copy_from_slice(&h6_buf[((x_local >> 6) & 3) ^ 1]);
            }
            let pfx6 = domain_prefix12(DomainTag::Node, FORS_LAYER_BYTE, 6, j_u64);
            pub_eng.hash_pairs_16(&pfx6, u32::try_from(g_chunk >> 7).unwrap(), &h6_buf, &mut h7_buf);

            if (x_local >> 8) == chunk256 {
                let off = soa_slot(8);
                fors_out[off..off + N].copy_from_slice(&h7_buf[((x_local >> 7) & 1) ^ 1]);
            }
            let pfx7 = domain_prefix12(DomainTag::Node, FORS_LAYER_BYTE, 7, j_u64);
            pub_eng.hash_pairs_16(&pfx7, u32::try_from(g_chunk >> 8).unwrap(), &h7_buf, &mut h8_buf);

            let mut cur = h8_buf[0];
            let mut idx = chunk256;
            let global_base = base_g >> 8;
            for (h, slot) in stack.iter_mut().enumerate().take(FORS_A).skip(8) {
                if idx == ((x_local >> h) ^ 1) {
                    let off = soa_slot(1 + h);
                    fors_out[off..off + N].copy_from_slice(&cur);
                }
                if (idx & 1) == 0 {
                    *slot = cur;
                    break;
                }
                let u_local = idx >> 1;
                let u_global = (global_base >> (h - 7)) + u_local;
                let pfx = domain_prefix12(DomainTag::Node, FORS_LAYER_BYTE, u8::try_from(h).unwrap(), j_u64);
                let pair = [*slot, cur];
                let mut parent = [[0u8; N]; 1];
                pub_eng.hash_pairs_16(&pfx, u32::try_from(u_global).unwrap(), &pair, &mut parent);
                cur = parent[0];
                idx = u_local;
            }
            if chunk256 + 1 == FORS_T / 256 {
                roots[r] = cur;
            }
        }
    }

    h_commit(pub_eng, j, &roots)
}

#[inline(never)]
fn sign_once(
    secret: &SecretKey,
    public: &PublicKey,
    r: &[u8; SALT_LEN],
    j: BottomAddr,
    x: &[u8; 32],
    top_cache: Option<&[[u8; N]; TOP_CACHE_LEN]>,
    sig: &mut [u8; IMPRINT_LEN],
) {
    sig[WIRE_SALT_OFF..WIRE_SALT_OFF + SALT_LEN].copy_from_slice(r);
    let pub_eng = public.engine(Dispatch::OnCore);

    // 1. FORS streaming sign (`[0..2816)`).
    let fors_slice: &mut [u8; FORS_SECTION_LEN] = (&mut sig[WIRE_FORS_OFF..WIRE_FORS_OFF + FORS_SECTION_LEN]).try_into().unwrap();
    let mut cur = fors_sign_streaming(secret, &pub_eng, j, x, fors_slice);

    // 2. Lower 3 height-7 layers sequentially (each frees its stack before the next!).
    for layer in Layer::LOWER {
        let (_, tree, local) = j.layer_coords(layer);
        cur = sign_subtree_streaming(secret, &pub_eng, layer, tree, local, &cur, sig);
    }

    // 3. Layer-3 height-14 top layer: 2-level van Emde Boas Flash-cached fast path
    //    (1 sibling leaf + 7 reads in ONE 4 KiB Flash block + 6 reads in 2 KiB top block)
    //    or zero-Flash streaming fallback.
    let (top_i, top_tree, top_local) = j.layer_coords(Layer::TOP);
    if let Some(cache) = top_cache {
        let auth_off = Layer::TOP.sibs_offset();
        let sib0 = compute_wots_leaf_pk_single(secret, &pub_eng, Layer::TOP, u64::try_from(top_local ^ 1).unwrap());
        sig[auth_off..auth_off + N].copy_from_slice(&sib0);
        let sub = top_local >> 8;
        let sub_base = TOP_CACHE_TOP_SLOTS + sub * TOP_CACHE_SUB_SLOTS;
        let mut idx = (TOP_CACHE_SUB_SLOTS / 2) + ((top_local & 0xFF) >> 1);
        for h in 0..TOP_CACHE_SUB_HEIGHT {
            let dst = auth_off + (h + 1) * N;
            sig[dst..dst + N].copy_from_slice(&cache[sub_base + (idx ^ 1)]);
            idx >>= 1;
        }
        let mut top_idx = TOP_CACHE_SUBTREES + sub;
        for h in TOP_CACHE_SUB_HEIGHT..(HT_TOP_HEIGHT - 1) {
            let dst = auth_off + (h + 1) * N;
            sig[dst..dst + N].copy_from_slice(&cache[top_idx ^ 1]);
            top_idx >>= 1;
        }
        let mut active_pairs = [[0u8; 32]; WOTS_PAIRS];
        secret.derive_wots_secret_pairs_one(Layer::TOP, top_i, Dispatch::OnCore, &mut active_pairs);
        let top_wots_off = Layer::TOP.wots_offset();
        sign_wots_active(&pub_eng, Layer::TOP, top_i, &active_pairs, &cur, &mut sig[top_wots_off..top_wots_off + WOTS_LEN * N]);
    } else {
        let _ = sign_subtree_streaming(secret, &pub_eng, Layer::TOP, top_tree, top_local, &cur, sig);
    }
}
