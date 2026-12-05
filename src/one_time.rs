use std::cell::Cell;

use blake3_servil_core::throughput::Block;

use crate::coding::{encode_wots, extract_fors_indices};
use crate::engine::{BULK_BATCH_MIN, Dispatch, HashEngine};
use crate::few_time::fors_sign;
use crate::params::{
    BottomAddr, DomainTag, FORS_K, FORS_RECORD_LEN, FORS_SECTION_LEN, HT_LAYERS, HT_LOW_HEIGHT, HT_LOW_LAYERS, HT_LOW_LEAVES, HT_TOP_HEIGHT, HT_TOP_LEAVES,
    IMPRINT_LEN, Layer, N, PRF_PAIR_LEN, PublicKey, SecretKey, WIRE_FORS_OFF, WIRE_HT_TOP_OFF, WOTS_LEN, WOTS_PAIRS, WOTS_STEPS, domain_header,
    domain_prefix12, pack_40, write_64,
};

const WOTS_TILE_LEAVES: usize = 128;
pub(crate) const WOTS_SCRATCH_MAX_LEAVES: usize = WOTS_TILE_LEAVES + 1;
pub(crate) const WOTS_SCRATCH_PAIRS: usize = WOTS_SCRATCH_MAX_LEAVES * WOTS_PAIRS;
pub(crate) const WOTS_SCRATCH_CHAINS: usize = WOTS_SCRATCH_MAX_LEAVES * WOTS_LEN;
pub(crate) const WOTS_SCRATCH_BUF_A: usize = WOTS_SCRATCH_PAIRS;
pub(crate) const WOTS_SCRATCH_BUF_B: usize = WOTS_SCRATCH_MAX_LEAVES * (WOTS_PAIRS / 2);
const SIGN_BULK_LEAVES: usize = HT_LOW_LAYERS * HT_LOW_LEAVES + 1;
const SIGN_ACTIVE_CHAINS: usize = HT_LAYERS * WOTS_LEN;

const _: () = {
    assert!(HT_TOP_LEAVES.is_multiple_of(WOTS_TILE_LEAVES));
    assert!(HT_LOW_LEAVES == WOTS_TILE_LEAVES);
    assert!(SIGN_BULK_LEAVES == 513 && SIGN_ACTIVE_CHAINS == 260);
    assert!(WOTS_LEN == 2 * WOTS_PAIRS && WOTS_PAIRS == 26);
    assert!(WOTS_SCRATCH_MAX_LEAVES == 129 && WOTS_SCRATCH_PAIRS == 3_354 && WOTS_SCRATCH_CHAINS == 6_708);
    assert!(WOTS_SCRATCH_BUF_A == 3_354 && WOTS_SCRATCH_BUF_B == 1_677);
};

pub(crate) struct WotsTileScratch {
    pub(crate) prf_hdrs: Vec<[u8; 16]>,
    pub(crate) pairs: Vec<[u8; PRF_PAIR_LEN]>,
    pub(crate) chain_in: Vec<[u8; 40]>,
    pub(crate) blocks: Vec<Block>,
    pub(crate) states: Vec<[u8; N]>,
    hashed: Vec<[u8; N]>,
    pub(crate) buf_a: Vec<[u8; N]>,
    pub(crate) buf_b: Vec<[u8; N]>,
    tile_ids: Vec<(Layer, u64)>,
    leaf_pks: Vec<[u8; N]>,
    active_pairs: Vec<[u8; PRF_PAIR_LEN]>,
    active_steps: Vec<u32>,
}

impl WotsTileScratch {
    /// Allocate one reusable L2-resident heap scratch workspace across FORS, lower-HT,
    /// active-chain, and KeyGen tiling (`<= WOTS_SCRATCH_MAX_LEAVES` leaves per tile).
    fn new() -> Self {
        Self {
            prf_hdrs: vec![[0u8; 16]; WOTS_SCRATCH_PAIRS],
            pairs: vec![[0u8; PRF_PAIR_LEN]; WOTS_SCRATCH_PAIRS],
            chain_in: vec![[0u8; 40]; WOTS_SCRATCH_CHAINS],
            blocks: vec![Block::ZERO; WOTS_SCRATCH_PAIRS],
            states: vec![[0u8; N]; WOTS_SCRATCH_CHAINS],
            // Only odd-promotion levels (`h = 2`: 6 pairs/leaf, `h = 3`: 3 pairs/leaf) stage through `hashed`.
            hashed: vec![[0u8; N]; WOTS_SCRATCH_MAX_LEAVES * 6],
            buf_a: vec![[0u8; N]; WOTS_SCRATCH_BUF_A],
            buf_b: vec![[0u8; N]; WOTS_SCRATCH_BUF_B],
            tile_ids: Vec::with_capacity(WOTS_SCRATCH_MAX_LEAVES),
            leaf_pks: vec![[0u8; N]; SIGN_BULK_LEAVES],
            active_pairs: vec![[0u8; PRF_PAIR_LEN]; HT_LAYERS * WOTS_PAIRS],
            active_steps: vec![0u32; SIGN_ACTIVE_CHAINS],
        }
    }
}

thread_local! {
    /// Per-thread reusable scratch (`try_with` + `Cell::take()`/`set()` -> re-entrant safe,
    /// teardown-safe during TLS destruction, zero `Drop`, zero warm heap allocations).
    /// Retained until thread exit under Signet's crash-only no-zeroization policy (see `SECURITY.md`).
    static TILE_SCRATCH: Cell<Option<Box<WotsTileScratch>>> = const { Cell::new(None) };
}

fn with_tile_scratch<R>(f: impl FnOnce(&mut WotsTileScratch) -> R) -> R {
    let mut sc = TILE_SCRATCH.try_with(Cell::take).ok().flatten().unwrap_or_else(|| Box::new(WotsTileScratch::new()));
    let res = f(&mut sc);
    let _ = TILE_SCRATCH.try_with(|cell| cell.set(Some(sc)));
    res
}

/// Derive secret pairs, advance `15`-step Winternitz chains, and fold `WOTS_OTK_NODE` public keys
/// for one L2-resident tile (`leaves.len() <= WOTS_TILE_LEAVES + 1`), leaving `sc.pairs[..n*26]`
/// populated for the caller to extract any active leaf's secret pairs before the next tile.
fn compute_wots_tile(secret: &SecretKey, bulk: &HashEngine, leaves: &[(Layer, u64)], sc: &mut WotsTileScratch, out_pks: &mut [[u8; N]]) {
    let n_leaves = leaves.len();
    let n_pairs = n_leaves * WOTS_PAIRS;
    let n_chains = n_leaves * WOTS_LEN;
    assert_eq!(out_pks.len(), n_leaves);
    assert!(sc.pairs.len() >= n_pairs && sc.chain_in.len() >= n_chains);

    secret.derive_wots_secret_pairs_many(leaves, Dispatch::Bulk, &mut sc.prf_hdrs[..n_pairs], &mut sc.pairs[..n_pairs]);

    let mut slot = 0usize;
    for (idx, &(layer, global_idx)) in leaves.iter().enumerate() {
        let l_u8 = layer.as_u8();
        let pbase = idx * WOTS_PAIRS;
        for pair in 0..WOTS_PAIRS {
            let c0 = u8::try_from(2 * pair).unwrap();
            let c1 = c0 + 1;
            let s0: &[u8; N] = sc.pairs[pbase + pair][..N].try_into().unwrap();
            let s1: &[u8; N] = sc.pairs[pbase + pair][N..].try_into().unwrap();
            pack_40(&mut sc.chain_in[slot], domain_header(DomainTag::ChainStep, l_u8, c0, global_idx, 0), s0);
            pack_40(&mut sc.chain_in[slot + 1], domain_header(DomainTag::ChainStep, l_u8, c1, global_idx, 0), s1);
            slot += 2;
        }
    }
    assert_eq!(slot, n_chains);
    bulk.hash_chains_fixed(&sc.chain_in[..n_chains], u32::from(WOTS_STEPS), &mut sc.states[..n_chains]);
    let mut fold_sc = FoldScratch { blocks: &mut sc.blocks, hashed: &mut sc.hashed, buf_a: &mut sc.buf_a, buf_b: &mut sc.buf_b };
    fold_wots_otk_bulk(bulk, leaves, &sc.states[..n_chains], &mut fold_sc, out_pks);
}

struct FoldScratch<'a> {
    blocks: &'a mut [Block],
    hashed: &'a mut [[u8; N]],
    buf_a: &'a mut [[u8; N]],
    buf_b: &'a mut [[u8; N]],
}

/// Fold `leaves.len()` groups of 52 Winternitz endpoints into `leaves.len()` 24-byte public keys
/// using 6 SIMD-batched `08 WOTS_OTK_NODE` levels (64 B exact blocks) with odd-singleton
/// promotion at `h = 2, 3` (`52 -> 26 -> 13 -> 7 -> 4 -> 2 -> 1`, `BLINCS160_SPEC.pdf` §3.2).
fn fold_wots_otk_bulk(engine: &HashEngine, leaves: &[(Layer, u64)], endpoints: &[[u8; N]], sc: &mut FoldScratch<'_>, out: &mut [[u8; N]]) {
    let n_leaves = leaves.len();
    assert_eq!(endpoints.len(), n_leaves * WOTS_LEN);
    assert_eq!(out.len(), n_leaves);

    // h = 0: 52 -> 26 (26 calls/leaf, even) -> lands directly in `sc.buf_a[..n_leaves * 26]`.
    let count0 = n_leaves * WOTS_PAIRS;
    let mut slot = 0usize;
    for (idx, &(layer, global_idx)) in leaves.iter().enumerate() {
        let l_u8 = layer.as_u8();
        let src = idx * WOTS_LEN;
        for u in 0..WOTS_PAIRS {
            write_64(
                &mut sc.blocks[slot].0,
                domain_header(DomainTag::WotsOtkNode, l_u8, 0, global_idx, u32::try_from(u).unwrap()),
                &endpoints[src + 2 * u],
                &endpoints[src + 2 * u + 1],
            );
            slot += 1;
        }
    }
    assert_eq!(slot, count0);
    engine.hash_many_64(&sc.blocks[..count0], &mut sc.buf_a[..count0]);

    // h = 1..=5: 26 -> 13 -> 7 -> 4 -> 2 -> 1 (promoting trailing odd node unchanged at h = 2, 3).
    let mut width = WOTS_PAIRS;
    let mut h = 1u8;
    let mut cur_is_a = true;
    while width > 1 {
        let parents = width / 2;
        let has_odd = (width & 1) == 1;
        let next_width = parents + usize::from(has_odd);
        let total_hashes = n_leaves * parents;

        let (cur_buf, next_buf): (&[[u8; N]], &mut [[u8; N]]) = if cur_is_a { (sc.buf_a, sc.buf_b) } else { (sc.buf_b, sc.buf_a) };

        if next_width == 1 {
            assert!(!has_odd && parents == 1);
            for (idx, dst) in sc.blocks[..total_hashes].iter_mut().enumerate() {
                let (layer, global_idx) = leaves[idx];
                let src = idx * width;
                write_64(&mut dst.0, domain_header(DomainTag::WotsOtkNode, layer.as_u8(), h, global_idx, 0), &cur_buf[src], &cur_buf[src + 1]);
            }
            engine.hash_many_64(&sc.blocks[..total_hashes], out);
        } else {
            let mut slot = 0usize;
            for (idx, &(layer, global_idx)) in leaves.iter().enumerate() {
                let l_u8 = layer.as_u8();
                let src = idx * width;
                for u in 0..parents {
                    write_64(
                        &mut sc.blocks[slot].0,
                        domain_header(DomainTag::WotsOtkNode, l_u8, h, global_idx, u32::try_from(u).unwrap()),
                        &cur_buf[src + 2 * u],
                        &cur_buf[src + 2 * u + 1],
                    );
                    slot += 1;
                }
            }
            assert_eq!(slot, total_hashes);
            if has_odd {
                engine.hash_many_64(&sc.blocks[..total_hashes], &mut sc.hashed[..total_hashes]);
                for idx in 0..n_leaves {
                    let h_src = idx * parents;
                    let n_dst = idx * next_width;
                    next_buf[n_dst..n_dst + parents].copy_from_slice(&sc.hashed[h_src..h_src + parents]);
                    next_buf[n_dst + parents] = cur_buf[idx * width + width - 1];
                }
            } else {
                engine.hash_many_64(&sc.blocks[..total_hashes], &mut next_buf[..total_hashes]);
            }
        }

        cur_is_a = !cur_is_a;
        width = next_width;
        h += 1;
    }
    assert_eq!(h, 6);
}

/// Zero-allocation stack-batched single-leaf `WOTS_OTK_NODE` fold (`52 -> 26 -> 13 -> 7 -> 4 -> 2 -> 1`,
/// odd promotion at `h = 2, 3`) via zero-copy `hash_pairs_24_trunc24`.
#[inline(never)]
fn fold_wots_otk_single(engine: &HashEngine, layer: Layer, global_idx: u64, endpoints: &[[u8; N]; WOTS_LEN]) -> [u8; N] {
    let mut prefix = domain_prefix12(DomainTag::WotsOtkNode, layer.as_u8(), 0, global_idx);
    let mut buf_a = [[0u8; N]; WOTS_PAIRS];
    let mut buf_b = [[0u8; N]; WOTS_PAIRS / 2];

    // h = 0: 52 -> 26 (endpoints -> buf_a)
    engine.hash_pairs_24(&prefix, 0, endpoints, &mut buf_a);
    // h = 1: 26 -> 13 (buf_a -> buf_b)
    prefix[3] = 1;
    engine.hash_pairs_24(&prefix, 0, &buf_a, &mut buf_b);
    // h = 2: 13 -> 6 hashed + promote buf_b[12] = 7 (buf_b[..12] -> buf_a[..6], buf_a[6] = buf_b[12])
    prefix[3] = 2;
    engine.hash_pairs_24(&prefix, 0, &buf_b[..12], &mut buf_a[..6]);
    buf_a[6] = buf_b[12];
    // h = 3: 7 -> 3 hashed + promote buf_a[6] = 4 (buf_a[..6] -> buf_b[..3], buf_b[3] = buf_a[6])
    prefix[3] = 3;
    engine.hash_pairs_24(&prefix, 0, &buf_a[..6], &mut buf_b[..3]);
    buf_b[3] = buf_a[6];
    // h = 4: 4 -> 2 (buf_b[..4] -> buf_a[..2])
    prefix[3] = 4;
    engine.hash_pairs_24(&prefix, 0, &buf_b[..4], &mut buf_a[..2]);
    // h = 5: 2 -> 1 via pruned 1-level Merkle climb (zero copy)
    engine.hash_merkle_path(&prefix, 5, 0, &buf_a[0], &buf_a[1..2])
}

/// Build the `384 KiB` layer-4 internal-node Merkle cache (`16,383` internal 24-byte nodes stored
/// in 1-indexed heap slots `[1..16384]`, with `cache[1] == root`) using `128`-leaf L2-resident SIMD
/// tiling and zero-copy `hash_pairs_24_trunc24` (`BLINCS160_SPEC.pdf` §4.1 & §4.4: `14,057,471`
/// compressions exact, zero `Drop`).
#[inline(never)]
pub(crate) fn build_top_cache(secret: &SecretKey, public: &PublicKey) -> Box<[[u8; N]]> {
    let bulk = public.engine(Dispatch::Bulk);
    let core = public.engine(Dispatch::OnCore);

    let mut leaves = vec![[0u8; N]; HT_TOP_LEAVES];
    let top_u8 = Layer::TOP.as_u8();
    with_tile_scratch(|sc| {
        let mut leaf_ids = core::mem::take(&mut sc.tile_ids);
        let mut leaf_base = 0usize;
        while leaf_base < HT_TOP_LEAVES {
            let leaf_end = leaf_base + WOTS_TILE_LEAVES;
            leaf_ids.clear();
            for l in leaf_base..leaf_end {
                leaf_ids.push((Layer::TOP, u64::try_from(l).unwrap()));
            }
            compute_wots_tile(secret, &bulk, &leaf_ids, sc, &mut leaves[leaf_base..leaf_end]);
            leaf_base = leaf_end;
        }
        sc.tile_ids = leaf_ids;
    });

    // Fold height-14 Merkle tree directly via zero-copy `hash_pairs_24_trunc24`, retaining the
    // 16,383 internal nodes in 1-indexed `cache[1..16384]`.
    let mut cache = vec![[0u8; N]; HT_TOP_LEAVES].into_boxed_slice();
    let half = HT_TOP_LEAVES / 2;
    let prefix0 = domain_prefix12(DomainTag::Node, top_u8, 0, 0);
    bulk.hash_pairs_24(&prefix0, 0, &leaves, &mut cache[half..HT_TOP_LEAVES]);

    let mut child_start = half;
    let mut child_count = half;
    for h in 1..HT_TOP_HEIGHT {
        let h_u8 = u8::try_from(h).unwrap();
        let parents = child_count / 2;
        let parent_start = child_start / 2;
        let (parents_slice, children_slice) = cache.split_at_mut(child_start);
        let prefix = domain_prefix12(DomainTag::Node, top_u8, h_u8, 0);
        if parents == 1 {
            parents_slice[parent_start] = core.hash_merkle_path(&prefix, h_u8, 0, &children_slice[0], &children_slice[1..2]);
        } else {
            let eng = if parents >= BULK_BATCH_MIN { &bulk } else { &core };
            eng.hash_pairs_24(&prefix, 0, &children_slice[..child_count], &mut parents_slice[parent_start..parent_start + parents]);
        }
        child_start = parent_start;
        child_count = parents;
    }
    assert_eq!(child_start, 1);
    cache
}

/// Secret-keyed Pass-2 traversal permutation for `glitch-hardening` independent double signing:
/// permutes FORS tree order, lower-hypertree layer order, and height-7 leaf indices using bytes
/// from `K_salt` so deterministic-cycle glitches cannot replay identically across passes (`0` extra
/// BLAKE3 compressions, mathematically identical signature output).
#[cfg(any(feature = "glitch-hardening", test))]
pub(crate) struct ExecutionOrder {
    pub(crate) fors_order: [usize; FORS_K],
    pub(crate) lower_order: [usize; HT_LOW_LAYERS],
    pub(crate) leaf_xor_mask: usize,
}

#[cfg(any(feature = "glitch-hardening", test))]
impl ExecutionOrder {
    pub(crate) fn from_salt_key(k_salt: &[u8; 32]) -> Self {
        let mut fors_order: [usize; FORS_K] = core::array::from_fn(|i| i);
        for i in (1..FORS_K).rev() {
            let j = usize::from(k_salt[i]) % (i + 1);
            fors_order.swap(i, j);
        }
        if fors_order.iter().enumerate().all(|(i, &v)| i == v) {
            fors_order.reverse();
        }
        let mut lower_order: [usize; HT_LOW_LAYERS] = core::array::from_fn(|i| i);
        for i in (1..HT_LOW_LAYERS).rev() {
            let j = usize::from(k_salt[16 + i]) % (i + 1);
            lower_order.swap(i, j);
        }
        if lower_order.iter().enumerate().all(|(i, &v)| i == v) {
            lower_order.reverse();
        }
        let mut leaf_xor_mask = usize::from(k_salt[24] & 0x7F);
        if leaf_xor_mask == 0 {
            leaf_xor_mask = 0x55;
        }
        Self { fors_order, lower_order, leaf_xor_mask }
    }
}

/// Default DFA key-extraction defense (`+146` compressions = `+0.024%` of cached Sign):
/// independently re-derive the `k = 16` released FORS `PRF_PAIR`s and `5 * 26 = 130` active WOTS
/// `PRF_PAIR`s from `S` and verify constant-time equality before releasing raw secret outputs.
fn verify_released_prf_pairs(
    secret: &SecretKey,
    j: BottomAddr,
    x: &[u8; 32],
    coords: &[(u64, u64, usize); HT_LAYERS],
    fors_sig: &[u8; FORS_SECTION_LEN],
    active_pairs: &[[u8; PRF_PAIR_LEN]],
) {
    let indices = extract_fors_indices(x);
    let mut check_fors = [[0u8; PRF_PAIR_LEN]; FORS_K];
    secret.derive_fors_selected_secret_pairs(core::hint::black_box(j), &indices, &mut check_fors);
    let mut fors_ok = true;
    for (r, &x_r) in indices.iter().enumerate() {
        let sel_half = (usize::from(x_r) & 1) * N;
        let rec_off = r * FORS_RECORD_LEN;
        let emitted: &[u8; N] = fors_sig[rec_off..rec_off + N].try_into().unwrap();
        let expected: &[u8; N] = check_fors[r][sel_half..sel_half + N].try_into().unwrap();
        fors_ok &= constant_time_eq::constant_time_eq_n::<N>(emitted, expected);
    }
    assert!(fors_ok, "internal error: FORS PRF_PAIR fault detected");

    let active_leaves: [(Layer, u64); HT_LAYERS] = core::array::from_fn(|li| (Layer::ALL[li], coords[li].0));
    let mut check_in16 = [[0u8; 16]; HT_LAYERS * WOTS_PAIRS];
    let mut check_wots = [[0u8; PRF_PAIR_LEN]; HT_LAYERS * WOTS_PAIRS];
    secret.derive_wots_secret_pairs_many(core::hint::black_box(&active_leaves), Dispatch::OnCore, &mut check_in16, &mut check_wots);
    let mut wots_ok = true;
    for idx in 0..(HT_LAYERS * WOTS_PAIRS) {
        wots_ok &= constant_time_eq::constant_time_eq_n::<PRF_PAIR_LEN>(&active_pairs[idx], &check_wots[idx]);
    }
    assert!(wots_ok, "internal error: WOTS PRF_PAIR fault detected");
}

/// Produce a complete 12,272-byte `BLINCS-BLAKE3-q40-192-hc16-f16-7-7-7-7-14` (`PID = 0x5D`)
/// signature using a single thread-local L2-resident scratch workspace (zero per-call heap allocations
/// on warm signing, plus `+146` compressions for the default released/active `PRF_PAIR` DFA re-check).
#[inline(never)]
pub(crate) fn sign_superwave(
    secret: &SecretKey,
    public: &PublicKey,
    j: BottomAddr,
    x: &[u8; 32],
    top_cache: &[[u8; N]],
    sig: &mut [u8; IMPRINT_LEN],
    #[cfg(any(feature = "glitch-hardening", test))] perm: Option<&ExecutionOrder>,
) {
    assert_eq!(top_cache.len(), HT_TOP_LEAVES);
    let bulk = public.engine(Dispatch::Bulk);
    let core = public.engine(Dispatch::OnCore);

    with_tile_scratch(|sc| {
        // 1. Build the 16 FORS trees at J -> write `[32..5024)` and obtain `val_0`.
        let fors_slice: &mut [u8; FORS_SECTION_LEN] = (&mut sig[WIRE_FORS_OFF..WIRE_FORS_OFF + FORS_SECTION_LEN]).try_into().unwrap();
        #[cfg(any(feature = "glitch-hardening", test))]
        let fors_order = perm.map(|p| &p.fors_order);
        #[cfg(not(any(feature = "glitch-hardening", test)))]
        let fors_order: Option<&[usize; FORS_K]> = None;
        let val0 = fors_sign(secret, public, j, x, sc, fors_slice, fors_order);

        // 2. Compute coordinates across all 5 hypertree layers.
        let mut coords = [(0u64, 0u64, 0usize); HT_LAYERS];
        for layer in Layer::ALL {
            coords[layer.index()] = j.layer_coords(layer);
        }
        let (_, _, top_local) = coords[Layer::TOP.index()];
        let top_sib_leaf = top_local ^ 1;

        // 3–5. Process all 4 * 128 lower-HT leaves + layer-4 height-0 sibling in 4 L2-resident tiles.
        let mut tile_ids = core::mem::take(&mut sc.tile_ids);
        let mut leaf_pks = core::mem::take(&mut sc.leaf_pks);
        let mut active_pairs = core::mem::take(&mut sc.active_pairs);
        let mut tile_pks = [[0u8; N]; WOTS_SCRATCH_MAX_LEAVES];
        #[cfg(any(feature = "glitch-hardening", test))]
        let (lower_order, leaf_xor_mask) = perm.map_or(([0, 1, 2, 3], 0usize), |p| (p.lower_order, p.leaf_xor_mask));
        #[cfg(not(any(feature = "glitch-hardening", test)))]
        let (lower_order, leaf_xor_mask) = ([0, 1, 2, 3], 0usize);

        for (step_idx, &li) in lower_order.iter().enumerate() {
            let layer = Layer::LOWER[li];
            let (_, tree, local) = coords[li];
            let base_idx = tree << HT_LOW_HEIGHT;
            tile_ids.clear();
            for slot in 0..HT_LOW_LEAVES {
                let leaf = slot ^ leaf_xor_mask;
                tile_ids.push((layer, base_idx + u64::try_from(leaf).unwrap()));
            }
            let is_last_lower = step_idx == HT_LOW_LAYERS - 1;
            if is_last_lower {
                tile_ids.push((Layer::TOP, u64::try_from(top_sib_leaf).unwrap()));
            }
            let tile_len = tile_ids.len();
            compute_wots_tile(secret, &bulk, &tile_ids, sc, &mut tile_pks[..tile_len]);
            let dst_base = li * HT_LOW_LEAVES;
            for (slot, &pk) in tile_pks[..HT_LOW_LEAVES].iter().enumerate() {
                leaf_pks[dst_base + (slot ^ leaf_xor_mask)] = pk;
            }
            if is_last_lower {
                leaf_pks[SIGN_BULK_LEAVES - 1] = tile_pks[HT_LOW_LEAVES];
            }
            let local_slot = local ^ leaf_xor_mask;
            active_pairs[li * WOTS_PAIRS..(li + 1) * WOTS_PAIRS].copy_from_slice(&sc.pairs[local_slot * WOTS_PAIRS..(local_slot + 1) * WOTS_PAIRS]);
        }
        let top_sib0 = leaf_pks[SIGN_BULK_LEAVES - 1];

        // 6. Fold the 4 lower height-7 subtrees in lockstep (reusing `leaf_pks[..512]` and `sc.buf_b[..256]`).
        let low_cur = &mut leaf_pks[..HT_LOW_LAYERS * HT_LOW_LEAVES];
        let low_next = &mut sc.buf_b[..HT_LOW_LAYERS * (HT_LOW_LEAVES / 2)];
        let mut width = HT_LOW_LEAVES;

        for h in 0..HT_LOW_HEIGHT {
            let h_u8 = u8::try_from(h).unwrap();
            let parents = width / 2;
            for layer in Layer::LOWER {
                let li = layer.index();
                let (_, _, local) = coords[li];
                let base = li * width;
                let sib = &low_cur[base + ((local >> h) ^ 1)];
                let sib_off = layer.wire_offset() + WOTS_LEN * N + h * N;
                sig[sib_off..sib_off + N].copy_from_slice(sib);
            }
            let total = HT_LOW_LAYERS * parents;
            let mut slot = 0usize;
            for layer in Layer::LOWER {
                let li = layer.index();
                let l_u8 = layer.as_u8();
                let (_, tree, _) = coords[li];
                let base = li * width;
                for u in 0..parents {
                    write_64(
                        &mut sc.blocks[slot].0,
                        domain_header(DomainTag::Node, l_u8, h_u8, tree, u32::try_from(u).unwrap()),
                        &low_cur[base + 2 * u],
                        &low_cur[base + 2 * u + 1],
                    );
                    slot += 1;
                }
            }
            assert_eq!(slot, total);
            let eng = if total >= BULK_BATCH_MIN { &bulk } else { &core };
            eng.hash_many_64(&sc.blocks[..total], &mut low_next[..total]);
            low_cur[..total].copy_from_slice(&low_next[..total]);
            width = parents;
        }
        assert_eq!(width, 1);

        let targets: [[u8; N]; HT_LAYERS] = [val0, low_cur[0], low_cur[1], low_cur[2], low_cur[3]];
        sc.tile_ids = tile_ids;
        sc.leaf_pks = leaf_pks;

        // 7. Derive layer-4 active leaf's 26 secret pairs, verify all released FORS & active WOTS
        //    `PRF_PAIR` secrets against transient DFA faults (`+146` compressions), then advance
        //    ALL 5 * 52 = 260 active chains in one wave.
        let top_slot: &mut [[u8; PRF_PAIR_LEN]; WOTS_PAIRS] = (&mut active_pairs[Layer::TOP.index() * WOTS_PAIRS..]).try_into().unwrap();
        secret.derive_wots_secret_pairs_one(Layer::TOP, coords[Layer::TOP.index()].0, Dispatch::OnCore, top_slot);
        let fors_check: &[u8; FORS_SECTION_LEN] = sig[WIRE_FORS_OFF..WIRE_FORS_OFF + FORS_SECTION_LEN].try_into().unwrap();
        verify_released_prf_pairs(secret, j, x, &coords, fors_check, &active_pairs);

        let active_in = &mut sc.chain_in[..SIGN_ACTIVE_CHAINS];
        let active_steps = &mut sc.active_steps[..SIGN_ACTIVE_CHAINS];
        let active_out = &mut sc.states[..SIGN_ACTIVE_CHAINS];

        for layer in Layer::ALL {
            let li = layer.index();
            let (global_idx, _, _) = coords[li];
            let digits = encode_wots(&targets[li]);
            let pair_slice = &active_pairs[li * WOTS_PAIRS..(li + 1) * WOTS_PAIRS];
            let l_u8 = layer.as_u8();
            for c in 0..WOTS_LEN {
                let idx = li * WOTS_LEN + c;
                let half = (c & 1) * N;
                let s: &[u8; N] = pair_slice[c >> 1][half..half + N].try_into().unwrap();
                pack_40(&mut active_in[idx], domain_header(DomainTag::ChainStep, l_u8, u8::try_from(c).unwrap(), global_idx, 0), s);
                active_steps[idx] = u32::from(WOTS_STEPS - digits[c]);
            }
        }
        sc.active_pairs = active_pairs;
        bulk.hash_chains_varlen(active_in, active_steps, active_out);

        for layer in Layer::ALL {
            let li = layer.index();
            let wots_off = layer.wire_offset();
            for c in 0..WOTS_LEN {
                let dst = wots_off + c * N;
                sig[dst..dst + N].copy_from_slice(&active_out[li * WOTS_LEN + c]);
            }
        }

        // 8. Emit layer-4's 14 authentication siblings (height-0 computed sibling + 13 cached internal nodes).
        let top_sibs_off = WIRE_HT_TOP_OFF + WOTS_LEN * N;
        sig[top_sibs_off..top_sibs_off + N].copy_from_slice(&top_sib0);
        let mut cache_idx = (HT_TOP_LEAVES / 2) + (top_local >> 1);
        for h in 1..HT_TOP_HEIGHT {
            let dst = top_sibs_off + h * N;
            sig[dst..dst + N].copy_from_slice(&top_cache[cache_idx ^ 1]);
            cache_idx >>= 1;
        }
    });
}

/// Zero-allocation stack verification of one hypertree layer (`BLINCS160_SPEC.pdf` §3.2, §3.3 & §4.1):
/// unranks `val` into `S_{52, 16, 270}`, advances 52 variable-length chains from `15 - v_c` to `15`
/// (`270` steps exact), folds the 52 endpoints via `WOTS_OTK_NODE`, and climbs `h_l` `NODE` levels.
#[inline(never)]
pub(crate) fn verify_layer(engine: &HashEngine, layer: Layer, j: BottomAddr, val: &[u8; N], layer_sig: &[u8]) -> [u8; N] {
    assert_eq!(layer_sig.len(), layer.wire_len());
    let (global_idx, tree, local) = j.layer_coords(layer);
    let l_u8 = layer.as_u8();
    let digits = encode_wots(val);

    // 1. Advance all 52 variable-length Winternitz chains via native `hash_chains_varlen_40_trunc24`.
    let chain_pfx = domain_prefix12(DomainTag::ChainStep, l_u8, 0, global_idx);
    let mut init40 = [[0u8; 40]; WOTS_LEN];
    let mut steps = [0u32; WOTS_LEN];
    let mut endpoints = [[0u8; N]; WOTS_LEN];
    for (c, &v_c) in digits.iter().enumerate() {
        let start_pos = u32::from(WOTS_STEPS - v_c);
        let dst = &mut init40[c];
        dst[..12].copy_from_slice(&chain_pfx);
        dst[3] = u8::try_from(c).unwrap();
        dst[12..16].copy_from_slice(&start_pos.to_le_bytes());
        dst[16..40].copy_from_slice(&layer_sig[c * N..(c + 1) * N]);
        steps[c] = u32::from(v_c);
    }
    engine.hash_chains_varlen(&init40, &steps, &mut endpoints);

    // 2. Fold 52 endpoints -> Winternitz public key.
    let leaf = fold_wots_otk_single(engine, layer, global_idx, &endpoints);

    // 3. Climb `h_l` Merkle levels via zero-copy `hash_merkle_path_24` (`09 NODE`).
    let (sibs, rem) = layer_sig[WOTS_LEN * N..].as_chunks::<N>();
    assert!(rem.is_empty() && sibs.len() == layer.height());
    let node_pfx = domain_prefix12(DomainTag::Node, l_u8, 0, tree);
    engine.hash_merkle_path(&node_pfx, 0, u64::try_from(local).unwrap(), &leaf, sibs)
}
