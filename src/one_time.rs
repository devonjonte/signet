//! Zero-table `WOTS+C` (`w = 4, L = 64, σ = 72`, 4-ary `WOTS_OTK`), 3-layer hypertree `[7, 8, 16]`
//! with `1.0 MiB` cached top layer (`h = 1..=16`), wave-major `[20×7, 19×1, 16×2]` `6,520 B` wire
//! packing, and zero-copy ping-pong lockstep verification for `BLINCS-128` (`PID = 0x63`).

use crate::coding::{find_wots_counter, parse_subset, unpack_wots_digits, wots_digit_sum};
use crate::engine::{Dispatch, HashEngine};
use crate::few_time::fold_h_commit;
use crate::params::{
    CKPT_COUNT, CTR_W_LIMIT, FORS_A, FORS_K, FORS_T, H_L0, HT_LAYERS, HtCoords, IMPRINT_LEN, N, PK_SEED_LEN, SIGNET_ID_LEN, SecretKey, TOP_LOW_H,
    WIRE_CKPTS_OFF, WIRE_CTR_F_OFF, WIRE_CTR_W_OFF, WIRE_FORS_LEAVES_OFF, WIRE_MERKLE_OFF, WIRE_PK_SEED_OFF, WIRE_WOTS_OFF, WOTS_LAYER_LEN, WOTS_LEN,
    WOTS_SIGMA, WOTS_STEPS, ct_eq_4_nodes_and_vk, expand_pub_key, t_fors_leaf, t_fors_node, t_h_subset, t_h_wots, t_ht_node, t_k_v, t_wots_chain, t_wots_otk,
};
#[cfg(feature = "std")]
use crate::params::{H_L1, H_L2, HOST_TOP_SLOTS, L2_LEAVES, PublicKey, SALT_LEN, WIRE_SALT_OFF, top_heap_slot};
#[cfg(feature = "std")]
use std::cell::RefCell;

#[cfg(all(feature = "std", target_os = "macos"))]
const HOST_KG_TILE: usize = 64;
#[cfg(all(feature = "std", not(target_os = "macos")))]
const HOST_KG_TILE: usize = 256;

#[cfg(feature = "std")]
const MAX_WOTS_TILE: usize = HOST_KG_TILE;

#[cfg(feature = "std")]
struct WotsTileScratch {
    raw: Vec<[u8; N]>,
    cur: Vec<[u8; N]>,
    mid0: Vec<[u8; N]>,
    mid1: Vec<[u8; N]>,
    ctrs: Vec<u64>,
}

#[cfg(feature = "std")]
thread_local! {
    static WOTS_SCRATCH: RefCell<Option<WotsTileScratch>> = const { RefCell::new(None) };
}

#[cfg(feature = "std")]
impl WotsTileScratch {
    fn new() -> Self {
        Self {
            raw: vec![[0u8; N]; MAX_WOTS_TILE * WOTS_LEN],
            cur: vec![[0u8; N]; MAX_WOTS_TILE * WOTS_LEN],
            mid0: vec![[0u8; N]; MAX_WOTS_TILE * 16],
            mid1: vec![[0u8; N]; MAX_WOTS_TILE * 4],
            ctrs: vec![0u64; MAX_WOTS_TILE * 16],
        }
    }

    #[inline]
    fn with<R>(f: impl FnOnce(&mut Self) -> R) -> R {
        WOTS_SCRATCH.with(|cell| {
            let mut slot = cell.borrow_mut();
            let s = slot.get_or_insert_with(Self::new);
            f(s)
        })
    }
}

/// Host cached top-layer Merkle tree (`h = 1..=16`, binary-heap slots `1..65_536`, `1.0 MiB`),
/// fitting inside Zen 5 L2 and halving per-key RAM while requiring only 1 sibling L2 WOTS leaf
/// recomputation on Sign.
#[cfg(feature = "std")]
#[derive(Clone)]
pub(crate) struct TopCache {
    nodes: Vec<[u8; N]>,
}

#[cfg(feature = "std")]
impl TopCache {
    #[inline]
    pub(crate) fn root(&self) -> [u8; N] {
        self.nodes[1]
    }

    #[inline]
    pub(crate) fn node(&self, h: usize, u: usize) -> [u8; N] {
        assert!((1..=H_L2).contains(&h));
        self.nodes[top_heap_slot(h, u)]
    }

    /// Fill authentication siblings `h = 1..16` for `leaf_idx` (caller supplies `auth[0]`) and
    /// return `top_mid` (`h = 8`).
    pub(crate) fn fill_upper_auth_and_mid(&self, leaf_idx: usize, auth: &mut [[u8; N]; H_L2]) -> [u8; N] {
        for (h, slot) in auth.iter_mut().enumerate().skip(1) {
            *slot = self.node(h, (leaf_idx >> h) ^ 1);
        }
        self.node(TOP_LOW_H, leaf_idx >> TOP_LOW_H)
    }
}

/// Compute `count` (`<= MAX_WOTS_TILE`) contiguous WOTS+C public leaves at `(layer, gi_start..)`
/// using `64 B` XOF PRF, zero-counter strided chains, and 4-ary `WOTS_OTK`.
#[cfg(feature = "std")]
#[allow(clippy::too_many_arguments)]
fn gen_wots_leaves_tile(
    sc: &mut WotsTileScratch,
    sk: &SecretKey,
    pub_bulk: &HashEngine,
    layer: u8,
    gi_start: u32,
    count: usize,
    capture_rel: Option<usize>,
    captured_prf: Option<&mut [[u8; N]; WOTS_LEN]>,
    leaves_out: &mut [[u8; N]],
) {
    assert!(count <= MAX_WOTS_TILE && leaves_out.len() == count);
    let n_chains = count * WOTS_LEN;
    sk.wots_prf_range(layer, gi_start, 0, &mut sc.raw[..n_chains]);
    if let (Some(rel), Some(dst)) = (capture_rel, captured_prf) {
        dst.copy_from_slice(&sc.raw[rel * WOTS_LEN..(rel + 1) * WOTS_LEN]);
    }
    pub_bulk.compress_chains_16_strided(&sc.raw[..n_chains], t_wots_chain(layer, gi_start, 0, 0), 4, u32::from(WOTS_STEPS), &mut sc.cur[..n_chains]);

    let n0 = count * 16;
    for i in 0..count {
        let gi = gi_start + u32::try_from(i).expect("i < MAX_WOTS_TILE");
        let base = t_wots_otk(layer, gi, 0, 0);
        let dst = &mut sc.ctrs[i * 16..(i + 1) * 16];
        for (q, slot) in dst.iter_mut().enumerate() {
            *slot = base + u64::try_from(q).expect("q < 16");
        }
    }
    let (blk0, rem0) = sc.cur[..n_chains].as_flattened().as_chunks::<64>();
    assert!(rem0.is_empty());
    pub_bulk.compress_many_64(blk0, &sc.ctrs[..n0], &mut sc.mid0[..n0]);

    let n1 = count * 4;
    for i in 0..count {
        let gi = gi_start + u32::try_from(i).expect("i < MAX_WOTS_TILE");
        let base = t_wots_otk(layer, gi, 1, 0);
        let dst = &mut sc.ctrs[i * 4..(i + 1) * 4];
        dst[0] = base;
        dst[1] = base + 1;
        dst[2] = base + 2;
        dst[3] = base + 3;
    }
    let (blk1, rem1) = sc.mid0[..n0].as_flattened().as_chunks::<64>();
    assert!(rem1.is_empty());
    pub_bulk.compress_many_64(blk1, &sc.ctrs[..n1], &mut sc.mid1[..n1]);

    for (i, ctr) in sc.ctrs.iter_mut().take(count).enumerate() {
        let gi = gi_start + u32::try_from(i).expect("i < MAX_WOTS_TILE");
        *ctr = t_wots_otk(layer, gi, 2, 0);
    }
    let (blk2, rem2) = sc.mid1[..n1].as_flattened().as_chunks::<64>();
    assert!(rem2.is_empty());
    pub_bulk.compress_many_64(blk2, &sc.ctrs[..count], leaves_out);
}

/// Build the host's `1.0 MiB` L2 Merkle tree (`65,536` WOTS+C leaves, storing `h = 1..=16`).
#[cfg(feature = "std")]
pub(crate) fn build_top_cache(sk: &SecretKey, pub_key: [u8; 32]) -> TopCache {
    let pub_bulk = HashEngine::new(pub_key, Dispatch::Bulk);
    let pub_oc = HashEngine::new(pub_key, Dispatch::OnCore);
    let mut nodes = vec![[0u8; N]; HOST_TOP_SLOTS];
    let mut tile_leaves = vec![[0u8; N]; HOST_KG_TILE];

    WotsTileScratch::with(|sc| {
        for chunk_idx in 0..(L2_LEAVES / HOST_KG_TILE) {
            let gi_start = u32::try_from(chunk_idx * HOST_KG_TILE).expect("gi_start < 65536");
            gen_wots_leaves_tile(sc, sk, &pub_bulk, 2, gi_start, HOST_KG_TILE, None, None, &mut tile_leaves);

            let (pairs, rem) = tile_leaves.as_flattened().as_chunks::<32>();
            assert!(rem.is_empty());
            let base_u = u16::try_from(chunk_idx * (HOST_KG_TILE / 2)).expect("base_u < 32768");
            let h1_dst = top_heap_slot(1, usize::from(base_u));
            pub_bulk.compress_many_32_seq(pairs, t_ht_node(2, 0, 1, base_u), &mut nodes[h1_dst..h1_dst + HOST_KG_TILE / 2]);
        }
    });

    for h in 2..=H_L2 {
        let n_parents = 1usize << (H_L2 - h);
        let child_off = top_heap_slot(h - 1, 0);
        let parent_off = top_heap_slot(h, 0);
        let (parents_buf, children_buf) = nodes.split_at_mut(child_off);
        let (pairs, rem) = children_buf[..2 * n_parents].as_flattened().as_chunks::<32>();
        assert!(rem.is_empty());
        let eng = if n_parents >= 32 { &pub_bulk } else { &pub_oc };
        eng.compress_many_32_seq(pairs, t_ht_node(2, 0, u8::try_from(h).expect("h <= 16"), 0), &mut parents_buf[parent_off..parent_off + n_parents]);
    }
    TopCache { nodes }
}

/// Compute a single `WOTS+C` public leaf from its pre-fetched 64 secret chains using wide SIMD
/// (`1` 64-chain strided call + `3` 4-ary `WOTS_OTK` calls).
#[cfg(feature = "std")]
fn wots_pk_from_prf_host(pub_oc: &HashEngine, layer: u8, gi: u32, prf: &[[u8; N]; WOTS_LEN]) -> [u8; N] {
    let mut pk64 = [[0u8; N]; WOTS_LEN];
    pub_oc.compress_chains_16_strided(prf, t_wots_chain(layer, gi, 0, 0), 4, u32::from(WOTS_STEPS), &mut pk64);

    let base0 = t_wots_otk(layer, gi, 0, 0);
    let mut ctrs0 = [0u64; 16];
    for (q, slot) in ctrs0.iter_mut().enumerate() {
        *slot = base0 + u64::try_from(q).expect("q < 16");
    }
    let (blk0, rem0) = pk64.as_flattened().as_chunks::<64>();
    assert!(rem0.is_empty());
    let mut mid16 = [[0u8; N]; 16];
    pub_oc.compress_many_64(blk0, &ctrs0, &mut mid16);

    let base1 = t_wots_otk(layer, gi, 1, 0);
    let ctrs1 = [base1, base1 + 1, base1 + 2, base1 + 3];
    let (blk1, rem1) = mid16.as_flattened().as_chunks::<64>();
    assert!(rem1.is_empty());
    let mut mid4 = [[0u8; N]; 4];
    pub_oc.compress_many_64(blk1, &ctrs1, &mut mid4);

    pub_oc.compress_at_n(mid4.as_flattened(), t_wots_otk(layer, gi, 2, 0))
}

#[cfg(feature = "std")]
struct DynL0L1 {
    root_l0: [u8; N],
    sibs_l0: [[u8; N]; H_L0],
    root_l1: [u8; N],
    sibs_l1: [[u8; N]; H_L1],
}

/// Build BOTH dynamic hypertree layers `L0` (`128` leaves) and `L1` (`256` leaves): after reducing
/// `L1` `256 -> 128`, `L0` (`h = 0..7`) and `L1` (`h = 1..8`) run in exact lockstep width, fusing
/// their top 4 levels (`16 -> 8 -> 4 -> 2`) into single calls with zero 1-lane tail calls.
#[cfg(feature = "std")]
#[allow(clippy::too_many_arguments)]
fn build_dyn_trees_l0_l1(
    sk: &SecretKey,
    pub_bulk: &HashEngine,
    pub_oc: &HashEngine,
    tree0: u32,
    leaf0: usize,
    tree1: u32,
    leaf1: usize,
    prf_l0: &mut [[u8; N]; WOTS_LEN],
    prf_l1: &mut [[u8; N]; WOTS_LEN],
) -> DynL0L1 {
    const L0_LEAVES: usize = 1 << H_L0; // 128
    const L1_LEAVES: usize = 1 << H_L1; // 256
    let mut l0_a = [[0u8; N]; L0_LEAVES];
    let mut l1_leaves = [[0u8; N]; L1_LEAVES];

    WotsTileScratch::with(|sc| {
        let l0_base = tree0 << H_L0;
        let l0_tile = HOST_KG_TILE.min(L0_LEAVES);
        for chunk in 0..(L0_LEAVES / l0_tile) {
            let off = chunk * l0_tile;
            let cap = if leaf0 >= off && leaf0 < off + l0_tile { Some(leaf0 - off) } else { None };
            let prf_dst = if cap.is_some() { Some(&mut *prf_l0) } else { None };
            gen_wots_leaves_tile(sc, sk, pub_bulk, 0, l0_base + u32::try_from(off).expect("off < 128"), l0_tile, cap, prf_dst, &mut l0_a[off..off + l0_tile]);
        }
        let l1_base = tree1 << H_L1;
        let l1_tile = HOST_KG_TILE.min(L1_LEAVES);
        for chunk in 0..(L1_LEAVES / l1_tile) {
            let off = chunk * l1_tile;
            let cap = if leaf1 >= off && leaf1 < off + l1_tile { Some(leaf1 - off) } else { None };
            let prf_dst = if cap.is_some() { Some(&mut *prf_l1) } else { None };
            gen_wots_leaves_tile(
                sc,
                sk,
                pub_bulk,
                1,
                l1_base + u32::try_from(off).expect("off < 256"),
                l1_tile,
                cap,
                prf_dst,
                &mut l1_leaves[off..off + l1_tile],
            );
        }
    });

    let mut auth0 = [[0u8; N]; H_L0];
    let mut auth1 = [[0u8; N]; H_L1];
    let mut l1_a = [[0u8; N]; L0_LEAVES];

    // L1 h = 0 -> 1 (256 -> 128), aligning L1 height 1 with L0 height 0 (both 128 nodes).
    auth1[0] = l1_leaves[leaf1 ^ 1];
    let (p1_init, r1_init) = l1_leaves.as_flattened().as_chunks::<32>();
    assert!(r1_init.is_empty());
    pub_bulk.compress_many_32_seq(p1_init, t_ht_node(1, tree1, 1, 0), &mut l1_a);

    let mut l0_b = [[0u8; N]; 64];
    let mut l1_b = [[0u8; N]; 64];

    // L0 h=0->1, L1 h=1->2 (128 -> 64)
    auth0[0] = l0_a[leaf0 ^ 1];
    auth1[1] = l1_a[(leaf1 >> 1) ^ 1];
    let (p0, r0) = l0_a.as_flattened().as_chunks::<32>();
    let (p1, r1) = l1_a.as_flattened().as_chunks::<32>();
    assert!(r0.is_empty() && r1.is_empty());
    pub_bulk.compress_many_32_seq(p0, t_ht_node(0, tree0, 1, 0), &mut l0_b);
    pub_bulk.compress_many_32_seq(p1, t_ht_node(1, tree1, 2, 0), &mut l1_b);

    // L0 h=1->2, L1 h=2->3 (64 -> 32)
    auth0[1] = l0_b[(leaf0 >> 1) ^ 1];
    auth1[2] = l1_b[(leaf1 >> 2) ^ 1];
    let (p0, r0) = l0_b.as_flattened().as_chunks::<32>();
    let (p1, r1) = l1_b.as_flattened().as_chunks::<32>();
    assert!(r0.is_empty() && r1.is_empty());
    pub_bulk.compress_many_32_seq(p0, t_ht_node(0, tree0, 2, 0), &mut l0_a[..32]);
    pub_bulk.compress_many_32_seq(p1, t_ht_node(1, tree1, 3, 0), &mut l1_a[..32]);

    // L0 h=2->3, L1 h=3->4 (32 -> 16)
    auth0[2] = l0_a[(leaf0 >> 2) ^ 1];
    auth1[3] = l1_a[(leaf1 >> 3) ^ 1];
    let (p0, r0) = l0_a[..32].as_flattened().as_chunks::<32>();
    let (p1, r1) = l1_a[..32].as_flattened().as_chunks::<32>();
    assert!(r0.is_empty() && r1.is_empty());
    pub_oc.compress_many_32_seq(p0, t_ht_node(0, tree0, 3, 0), &mut l0_b[..16]);
    pub_oc.compress_many_32_seq(p1, t_ht_node(1, tree1, 4, 0), &mut l1_b[..16]);

    // Top 4 levels fused: L0 h=3..7 (target 4..=7) + L1 h=4..8 (target 5..=8) in single 16, 8, 4, 2-lane calls!
    let mut comb_a = [[0u8; N]; 32];
    let mut comb_b = [[0u8; N]; 16];
    comb_a[..16].copy_from_slice(&l0_b[..16]);
    comb_a[16..32].copy_from_slice(&l1_b[..16]);
    let mut ctrs = [0u64; 16];
    let mut per_tree = 16usize;
    let mut in_a = true;
    for h in 3..7 {
        let np = per_tree / 2;
        let tot = np * 2;
        let h0_u8 = u8::try_from(h + 1).expect("h + 1 <= 7");
        let h1_u8 = u8::try_from(h + 2).expect("h + 2 <= 8");
        let b0 = t_ht_node(0, tree0, h0_u8, 0);
        let b1 = t_ht_node(1, tree1, h1_u8, 0);
        for u in 0..np {
            let u64v = u64::try_from(u).expect("u < 8");
            ctrs[u] = b0 + u64v;
            ctrs[np + u] = b1 + u64v;
        }
        if in_a {
            auth0[h] = comb_a[(leaf0 >> h) ^ 1];
            auth1[h + 1] = comb_a[per_tree + ((leaf1 >> (h + 1)) ^ 1)];
            let (pairs, rem) = comb_a[..2 * per_tree].as_flattened().as_chunks::<32>();
            assert!(rem.is_empty());
            pub_oc.compress_many_32(pairs, &ctrs[..tot], &mut comb_b[..tot]);
        } else {
            auth0[h] = comb_b[(leaf0 >> h) ^ 1];
            auth1[h + 1] = comb_b[per_tree + ((leaf1 >> (h + 1)) ^ 1)];
            let (pairs, rem) = comb_b[..2 * per_tree].as_flattened().as_chunks::<32>();
            assert!(rem.is_empty());
            pub_oc.compress_many_32(pairs, &ctrs[..tot], &mut comb_a[..tot]);
        }
        in_a = !in_a;
        per_tree = np;
    }
    let (root_l0, root_l1) = if in_a { (comb_a[0], comb_a[1]) } else { (comb_b[0], comb_b[1]) };
    DynL0L1 { root_l0, sibs_l0: auth0, root_l1, sibs_l1: auth1 }
}

#[cfg(feature = "std")]
pub(crate) struct HypertreeSigned {
    pub(crate) ctr_w: [u32; HT_LAYERS],
    pub(crate) ckpts: [[u8; N]; CKPT_COUNT],
    pub(crate) wots: [[[u8; N]; WOTS_LEN]; HT_LAYERS],
    pub(crate) sibs_l0: [[u8; N]; H_L0],
    pub(crate) sibs_l1: [[u8; N]; H_L1],
    pub(crate) sibs_l2: [[u8; N]; H_L2],
}

/// Host 3-layer hypertree signing: builds `L0` (`128`) & `L1` (`256`), fetches `L2` leaf + sibling
/// PRF in one contiguous XOF call to compute `sibs_l2[0]` via wide SIMD, reads `sibs_l2[1..16]` +
/// `top_mid` from `TopCache`, grinds all 3 `WOTS+C` counters (`σ = 72`), and signs all 3 WOTS layers.
#[cfg(feature = "std")]
pub(crate) fn sign_hypertree_host(sk: &SecretKey, pk: &PublicKey, top_cache: &TopCache, coords: HtCoords, val0: &[u8; N]) -> HypertreeSigned {
    let pub_bulk = pk.engine(Dispatch::Bulk);
    let pub_oc = pk.engine(Dispatch::OnCore);

    let mut prf_l0 = [[0u8; N]; WOTS_LEN];
    let mut prf_l1 = [[0u8; N]; WOTS_LEN];
    let DynL0L1 { root_l0, sibs_l0, root_l1, sibs_l1 } = build_dyn_trees_l0_l1(
        sk,
        &pub_bulk,
        &pub_oc,
        coords.tree[0],
        usize::from(coords.leaf[0]),
        coords.tree[1],
        usize::from(coords.leaf[1]),
        &mut prf_l0,
        &mut prf_l1,
    );

    // Fetch both L2 signing key and its adjacent h=0 sibling in one contiguous 128-secret XOF call.
    let gi2 = coords.gi[2];
    let gi2_pair = gi2 & !1u32;
    let mut pair128 = [[0u8; N]; 2 * WOTS_LEN];
    sk.wots_prf_range(2, gi2_pair, 0, &mut pair128);
    let (prf_l2, sib_prf_l2): (&[[u8; N]; WOTS_LEN], &[[u8; N]; WOTS_LEN]) = if (gi2 & 1) == 0 {
        (pair128[..WOTS_LEN].try_into().expect("64"), pair128[WOTS_LEN..].try_into().expect("64"))
    } else {
        (pair128[WOTS_LEN..].try_into().expect("64"), pair128[..WOTS_LEN].try_into().expect("64"))
    };

    let mut sibs_l2 = [[0u8; N]; H_L2];
    sibs_l2[0] = wots_pk_from_prf_host(&pub_oc, 2, gi2 ^ 1, sib_prf_l2);
    let top_mid = top_cache.fill_upper_auth_and_mid(usize::from(coords.leaf[2]), &mut sibs_l2);

    let vals = [*val0, root_l0, root_l1];
    let mut ctr_w = [0u32; HT_LAYERS];
    let mut digits = [[0u8; WOTS_LEN]; HT_LAYERS];
    for l in 0..HT_LAYERS {
        let (cw, d) = find_wots_counter(&pub_bulk, u8::try_from(l).expect("l < 3"), coords.gi[l], &vals[l]);
        ctr_w[l] = cw;
        digits[l] = d;
    }

    let wots = wots_sign_all_host(&pub_bulk, &pub_oc, &coords.gi, &digits, [&prf_l0, &prf_l1, prf_l2]);
    let ckpts = [*val0, root_l0, root_l1, top_mid];
    HypertreeSigned { ctr_w, ckpts, wots, sibs_l0, sibs_l1, sibs_l2 }
}

/// Batch-sign all 3 WOTS+C layers across 3 exact-step buckets (`steps = 1, 2, 3`).
#[cfg(feature = "std")]
fn wots_sign_all_host(
    pub_bulk: &HashEngine,
    pub_oc: &HashEngine,
    gis: &[u32; HT_LAYERS],
    digits: &[[u8; WOTS_LEN]; HT_LAYERS],
    prfs: [&[[u8; N]; WOTS_LEN]; HT_LAYERS],
) -> [[[u8; N]; WOTS_LEN]; HT_LAYERS] {
    const TOTAL: usize = HT_LAYERS * WOTS_LEN;
    let mut sig = [[[0u8; N]; WOTS_LEN]; HT_LAYERS];
    let mut in_b = [[[0u8; N]; TOTAL]; 3];
    let mut ctr_b = [[0u64; TOTAL]; 3];
    let mut pos_b = [[(0u8, 0u8); TOTAL]; 3];
    let mut len_b = [0usize; 3];

    for l in 0..HT_LAYERS {
        let l_u8 = u8::try_from(l).expect("l < 3");
        let gi = gis[l];
        for (c, &d) in digits[l].iter().enumerate() {
            let steps = usize::from(WOTS_STEPS - d);
            if steps == 0 {
                sig[l][c] = prfs[l][c];
            } else {
                let b = steps - 1;
                let idx = len_b[b];
                in_b[b][idx] = prfs[l][c];
                ctr_b[b][idx] = t_wots_chain(l_u8, gi, u8::try_from(c).expect("c < 64"), 0);
                pos_b[b][idx] = (l_u8, u8::try_from(c).expect("c < 64"));
                len_b[b] = idx + 1;
            }
        }
    }

    let mut out_b = [[0u8; N]; TOTAL];
    for b in 0..3 {
        let n = len_b[b];
        if n > 0 {
            let eng = if n >= 32 { pub_bulk } else { pub_oc };
            eng.compress_chains_16(&in_b[b][..n], &ctr_b[b][..n], u32::try_from(b + 1).expect("steps <= 3"), &mut out_b[..n]);
            for i in 0..n {
                let (l, c) = pos_b[b][i];
                sig[usize::from(l)][usize::from(c)] = out_b[i];
            }
        }
    }
    sig
}

/// Compute a single `WOTS+C` public leaf at `(layer, gi)` with minimal stack (`#![no_std]` `CompactSignet`).
pub(crate) fn wots_pk_single(sk: &SecretKey, pub_eng: &HashEngine, layer: u8, gi: u32) -> [u8; N] {
    let mut quad4 = [[0u8; N]; 4];
    let mut pk4 = [[0u8; N]; 4];
    let mut mid16 = [[0u8; N]; 16];
    let base0 = t_wots_otk(layer, gi, 0, 0);

    // 16 exact 64-byte XOF quads = 64 chains -> 16 level-0 OTK nodes (4-lane MVE aligned!).
    for (q, slot) in mid16.iter_mut().enumerate() {
        let q_u8 = u8::try_from(q).expect("q < 16");
        let c_base = u8::try_from(q * 4).expect("c < 64");
        sk.wots_prf_range(layer, gi, q_u8, &mut quad4);
        pub_eng.compress_chains_16_strided(&quad4, t_wots_chain(layer, gi, c_base, 0), 4, u32::from(WOTS_STEPS), &mut pk4);
        *slot = pub_eng.compress_at_n(pk4.as_flattened(), base0 + u64::from(q_u8));
    }

    let base1 = t_wots_otk(layer, gi, 1, 0);
    let ctr1 = [base1, base1 + 1, base1 + 2, base1 + 3];
    let (blk1, rem1) = mid16.as_flattened().as_chunks::<64>();
    assert!(rem1.is_empty());
    let mut mid4 = [[0u8; N]; 4];
    pub_eng.compress_many_64(blk1, &ctr1, &mut mid4);
    pub_eng.compress_at_n(mid4.as_flattened(), t_wots_otk(layer, gi, 2, 0))
}

/// Sign one `WOTS+C` layer (`1,024 B`) directly into `out_wire` (`#![no_std]` `CompactSignet`).
pub(crate) fn wots_sign_single(sk: &SecretKey, pub_eng: &HashEngine, layer: u8, gi: u32, val: &[u8; N], out_wire: &mut [u8]) -> u32 {
    assert_eq!(out_wire.len(), WOTS_LAYER_LEN);
    let (ctr_w, digits) = find_wots_counter(pub_eng, layer, gi, val);
    let mut quad4 = [[0u8; N]; 4];

    for q in 0..16usize {
        let q_u8 = u8::try_from(q).expect("q < 16");
        sk.wots_prf_range(layer, gi, q_u8, &mut quad4);
        for (k, &seed_val) in quad4.iter().enumerate() {
            let c = q * 4 + k;
            let c_u8 = u8::try_from(c).expect("c < 64");
            let steps = WOTS_STEPS - digits[c];
            let mut cur = seed_val;
            for step in 0..steps {
                cur = pub_eng.compress_at_n(&cur, t_wots_chain(layer, gi, c_u8, step));
            }
            let off = c * N;
            out_wire[off..off + N].copy_from_slice(&cur);
        }
    }
    ctr_w
}

/// Pack all signature sections into the normative `6,520 B` wave-major wire layout (`[20×7, 19×1, 16×2]`).
#[cfg(feature = "std")]
#[allow(clippy::too_many_arguments)]
pub(crate) fn pack_wave_major_wire(
    r: &[u8; SALT_LEN],
    pk_seed: &[u8; PK_SEED_LEN],
    ctr_f: u32,
    ctr_w: &[u32; HT_LAYERS],
    ckpts: &[[u8; N]; CKPT_COUNT],
    raw_leaves: &[[u8; N]; FORS_K],
    wots: &[[[u8; N]; WOTS_LEN]; HT_LAYERS],
    fors_sibs: &[[[u8; N]; FORS_A]; FORS_K],
    sibs_l0: &[[u8; N]; H_L0],
    sibs_l1: &[[u8; N]; H_L1],
    sibs_l2: &[[u8; N]; H_L2],
    out: &mut [u8; IMPRINT_LEN],
) {
    out[WIRE_SALT_OFF..WIRE_SALT_OFF + SALT_LEN].copy_from_slice(r);
    out[WIRE_PK_SEED_OFF..WIRE_PK_SEED_OFF + PK_SEED_LEN].copy_from_slice(pk_seed);
    out[WIRE_CTR_F_OFF..WIRE_CTR_F_OFF + 4].copy_from_slice(&ctr_f.to_le_bytes());
    for (l, &cw) in ctr_w.iter().enumerate() {
        let off = WIRE_CTR_W_OFF + l * 4;
        out[off..off + 4].copy_from_slice(&cw.to_le_bytes());
    }
    out[WIRE_CKPTS_OFF..WIRE_CKPTS_OFF + CKPT_COUNT * N].copy_from_slice(ckpts.as_flattened());
    out[WIRE_FORS_LEAVES_OFF..WIRE_FORS_LEAVES_OFF + FORS_K * N].copy_from_slice(raw_leaves.as_flattened());
    for (l, layer_wots) in wots.iter().enumerate() {
        let base = WIRE_WOTS_OFF + l * WOTS_LAYER_LEN;
        out[base..base + WOTS_LAYER_LEN].copy_from_slice(layer_wots.as_flattened());
    }

    let mut pos = WIRE_MERKLE_OFF;
    for w in 0..FORS_A {
        for fors_path in fors_sibs.iter() {
            out[pos..pos + N].copy_from_slice(&fors_path[w]);
            pos += N;
        }
        if w < H_L0 {
            out[pos..pos + N].copy_from_slice(&sibs_l0[w]);
            pos += N;
            out[pos..pos + N].copy_from_slice(&sibs_l1[w]);
            pos += N;
            out[pos..pos + N].copy_from_slice(&sibs_l2[w]);
            pos += N;
            out[pos..pos + N].copy_from_slice(&sibs_l2[TOP_LOW_H + w]);
            pos += N;
        } else if w < TOP_LOW_H {
            out[pos..pos + N].copy_from_slice(&sibs_l1[w]);
            pos += N;
            out[pos..pos + N].copy_from_slice(&sibs_l2[w]);
            pos += N;
            out[pos..pos + N].copy_from_slice(&sibs_l2[TOP_LOW_H + w]);
            pos += N;
        }
    }
    assert_eq!(pos, IMPRINT_LEN);
}

#[inline]
fn pack_merkle_pair(dst: &mut [u8; 32], cur: &[u8; N], sib: &[u8; N], bit: usize) {
    if bit == 0 {
        dst[..N].copy_from_slice(cur);
        dst[N..].copy_from_slice(sib);
    } else {
        dst[..N].copy_from_slice(sib);
        dst[N..].copy_from_slice(cur);
    }
}

/// Core wave-major lockstep verification of a `6,520 B` `BLINCS-128` (`PID = 0x63`) wire signature
/// given prepared `kv_eng` (keyed by `vk = K_V`), `vk`, and message digest `mu`.
pub(crate) fn verify_core(kv_eng: &HashEngine, vk: &[u8; SIGNET_ID_LEN], mu: &[u8; 32], sig: &[u8; IMPRINT_LEN]) -> bool {
    let ctr_f = u32::from_le_bytes([sig[WIRE_CTR_F_OFF], sig[WIRE_CTR_F_OFF + 1], sig[WIRE_CTR_F_OFF + 2], sig[WIRE_CTR_F_OFF + 3]]);
    let x0 = kv_eng.compress_at(mu, t_h_subset(ctr_f));
    let Some(subset) = parse_subset(&x0) else {
        return false;
    };
    let coords = HtCoords::from_j(subset.j);

    let mut ctr_w = [0u32; HT_LAYERS];
    for (l, slot) in ctr_w.iter_mut().enumerate() {
        let off = WIRE_CTR_W_OFF + l * 4;
        *slot = u32::from_le_bytes([sig[off], sig[off + 1], sig[off + 2], sig[off + 3]]);
        if *slot >= CTR_W_LIMIT {
            return false;
        }
    }

    let mut pk_seed = [0u8; PK_SEED_LEN];
    pk_seed.copy_from_slice(&sig[WIRE_PK_SEED_OFF..WIRE_PK_SEED_OFF + PK_SEED_LEN]);
    let pub_eng = HashEngine::new(expand_pub_key(&pk_seed), Dispatch::OnCore);

    let (ckpt_slice, rem_c) = sig[WIRE_CKPTS_OFF..WIRE_FORS_LEAVES_OFF].as_chunks::<N>();
    assert!(rem_c.is_empty() && ckpt_slice.len() == CKPT_COUNT);
    let ckpts: [[u8; N]; CKPT_COUNT] = [ckpt_slice[0], ckpt_slice[1], ckpt_slice[2], ckpt_slice[3]];

    let (fors_leaves, rem_f) = sig[WIRE_FORS_LEAVES_OFF..WIRE_WOTS_OFF].as_chunks::<N>();
    assert!(rem_f.is_empty() && fors_leaves.len() == FORS_K);

    // Phase 1: 19 parallel 16-byte compressions (16 FORS leaves + 3 H_WOTS).
    let mut p1_in = [[0u8; N]; FORS_K + HT_LAYERS];
    let mut p1_ctr = [0u64; FORS_K + HT_LAYERS];
    p1_in[..FORS_K].copy_from_slice(fors_leaves);
    for (m, &fidx) in subset.fors_idx.iter().enumerate() {
        let leaf = u16::try_from(m * FORS_T + usize::from(fidx)).expect("leaf < 16384");
        p1_ctr[m] = t_fors_leaf(coords.j, leaf);
    }
    for l in 0..HT_LAYERS {
        p1_in[FORS_K + l] = ckpts[l];
        p1_ctr[FORS_K + l] = t_h_wots(u8::try_from(l).expect("l < 3"), coords.gi[l], ctr_w[l]);
    }
    let mut p1_out = [[0u8; N]; FORS_K + HT_LAYERS];
    pub_eng.compress_many_16(&p1_in, &p1_ctr, &mut p1_out);

    let mut digits = [[0u8; WOTS_LEN]; HT_LAYERS];
    for l in 0..HT_LAYERS {
        let digest = &p1_out[FORS_K + l];
        if wots_digit_sum(digest) != WOTS_SIGMA {
            return false;
        }
        digits[l] = unpack_wots_digits(digest);
    }

    // Phase 2 & 3: Zero-copy ping-pong WOTS+C chains + 4-ary WOTS_OTK (or low-stack ARM path).
    let ht_leaves = verify_wots_all(&pub_eng, &coords.gi, &digits, &sig[WIRE_WOTS_OFF..WIRE_MERKLE_OFF]);

    // Phase 4: 10 lockstep Merkle waves `[20 x 7, 19 x 1, 16 x 2]` directly in-place over `cur`.
    let (sibs, rem_m) = sig[WIRE_MERKLE_OFF..].as_chunks::<N>();
    assert!(rem_m.is_empty());

    let mut cur = [[0u8; N]; 20];
    cur[..FORS_K].copy_from_slice(&p1_out[..FORS_K]);
    cur[16] = ht_leaves[0];
    cur[17] = ht_leaves[1];
    cur[18] = ht_leaves[2];
    cur[19] = ckpts[3];

    let mut m_in = [[0u8; 32]; 20];
    let mut m_ctr = [0u64; 20];
    let mut si = 0usize;

    // Waves 0..7: 20 lanes [FORS_0..15, L0, L1, L2_lo, L2_hi].
    for w in 0..H_L0 {
        let h_u8 = u8::try_from(w + 1).expect("h <= 7");
        let shift_m = FORS_A - 1 - w;
        for (m, &fidx) in subset.fors_idx.iter().enumerate() {
            let idx = usize::from(fidx) >> w;
            pack_merkle_pair(&mut m_in[m], &cur[m], &sibs[si], idx & 1);
            let u_global = u16::try_from((m << shift_m) + (idx >> 1)).expect("u < 8192");
            m_ctr[m] = t_fors_node(coords.j, h_u8, u_global);
            si += 1;
        }
        let i0 = usize::from(coords.leaf[0]) >> w;
        pack_merkle_pair(&mut m_in[16], &cur[16], &sibs[si], i0 & 1);
        m_ctr[16] = t_ht_node(0, coords.tree[0], h_u8, u16::try_from(i0 >> 1).expect("u < 64"));
        si += 1;

        let i1 = usize::from(coords.leaf[1]) >> w;
        pack_merkle_pair(&mut m_in[17], &cur[17], &sibs[si], i1 & 1);
        m_ctr[17] = t_ht_node(1, coords.tree[1], h_u8, u16::try_from(i1 >> 1).expect("u < 128"));
        si += 1;

        let i2lo = usize::from(coords.leaf[2]) >> w;
        pack_merkle_pair(&mut m_in[18], &cur[18], &sibs[si], i2lo & 1);
        m_ctr[18] = t_ht_node(2, 0, h_u8, u16::try_from(i2lo >> 1).expect("u < 32768"));
        si += 1;

        let hi_h = TOP_LOW_H + w;
        let i2hi = usize::from(coords.leaf[2]) >> hi_h;
        pack_merkle_pair(&mut m_in[19], &cur[19], &sibs[si], i2hi & 1);
        m_ctr[19] = t_ht_node(2, 0, u8::try_from(hi_h + 1).expect("h <= 15"), u16::try_from(i2hi >> 1).expect("u < 128"));
        si += 1;

        pub_eng.compress_many_32(&m_in, &m_ctr, &mut cur);
    }
    let cur_l0 = cur[16];

    // Wave 7: 19 lanes [FORS_0..15, L1 (h=8), L2_lo (h=8), L2_hi (h=16)].
    {
        let w = H_L0;
        let h_u8 = u8::try_from(w + 1).expect("h == 8");
        let shift_m = FORS_A - 1 - w;
        for (m, &fidx) in subset.fors_idx.iter().enumerate() {
            let idx = usize::from(fidx) >> w;
            pack_merkle_pair(&mut m_in[m], &cur[m], &sibs[si], idx & 1);
            let u_global = u16::try_from((m << shift_m) + (idx >> 1)).expect("u < 8192");
            m_ctr[m] = t_fors_node(coords.j, h_u8, u_global);
            si += 1;
        }
        let i1 = usize::from(coords.leaf[1]) >> w;
        pack_merkle_pair(&mut m_in[16], &cur[17], &sibs[si], i1 & 1);
        m_ctr[16] = t_ht_node(1, coords.tree[1], h_u8, u16::try_from(i1 >> 1).expect("u == 0"));
        si += 1;

        let i2lo = usize::from(coords.leaf[2]) >> w;
        pack_merkle_pair(&mut m_in[17], &cur[18], &sibs[si], i2lo & 1);
        m_ctr[17] = t_ht_node(2, 0, h_u8, u16::try_from(i2lo >> 1).expect("u < 256"));
        si += 1;

        let hi_h = TOP_LOW_H + w;
        let i2hi = usize::from(coords.leaf[2]) >> hi_h;
        pack_merkle_pair(&mut m_in[18], &cur[19], &sibs[si], i2hi & 1);
        m_ctr[18] = t_ht_node(2, 0, u8::try_from(hi_h + 1).expect("h == 16"), u16::try_from(i2hi >> 1).expect("u == 0"));
        si += 1;

        pub_eng.compress_many_32(&m_in[..19], &m_ctr[..19], &mut cur[..19]);
    }
    let cur_l1 = cur[16];
    let cur_l2_lo = cur[17];
    let cur_l2_hi = cur[18];

    // Waves 8..10: 16 lanes [FORS_0..15].
    for w in TOP_LOW_H..FORS_A {
        let h_u8 = u8::try_from(w + 1).expect("h <= 10");
        let shift_m = FORS_A - 1 - w;
        for (m, &fidx) in subset.fors_idx.iter().enumerate() {
            let idx = usize::from(fidx) >> w;
            pack_merkle_pair(&mut m_in[m], &cur[m], &sibs[si], idx & 1);
            let u_global = u16::try_from((m << shift_m) + (idx >> 1)).expect("u < 8192");
            m_ctr[m] = t_fors_node(coords.j, h_u8, u_global);
            si += 1;
        }
        pub_eng.compress_many_32(&m_in[..FORS_K], &m_ctr[..FORS_K], &mut cur[..FORS_K]);
    }
    assert_eq!(si, sibs.len());

    let fors_roots: &[[u8; N]; FORS_K] = cur[..FORS_K].try_into().expect("16 FORS roots");
    let computed_val0 = fold_h_commit(&pub_eng, coords.j, fors_roots);
    let computed_vk = pub_eng.compress_at(&cur_l2_hi, t_k_v());

    ct_eq_4_nodes_and_vk(&[computed_val0, cur_l0, cur_l1, cur_l2_lo], &ckpts, &computed_vk, vk)
}

/// Zero-copy ping-pong WOTS+C verification across all 3 layers (non-ARM targets):
/// - `d = 3` -> `w_a[0..c3]` -> step 1 writes `w_b[0..c3]`
/// - `d = 2` -> pre-placed in `w_b[c3..c32]` -> step 2 reads `w_b[0..c32]`, writes `w_a[0..c32]`
/// - `d = 1` -> pre-placed in `w_a[c32..n_nz]` -> step 3 reads `w_a[0..n_nz]`, writes `w_b[0..n_nz]`
///
/// Eliminates all 2,304 B of chain memcpy and reuses `w_b`/`w_a` for 4-ary `WOTS_OTK`.
#[cfg(not(target_arch = "arm"))]
#[inline]
pub(crate) fn verify_wots_all(pub_eng: &HashEngine, gis: &[u32; HT_LAYERS], digits: &[[u8; WOTS_LEN]; HT_LAYERS], wots_wire: &[u8]) -> [[u8; N]; HT_LAYERS] {
    const TOTAL: usize = HT_LAYERS * WOTS_LEN;
    let (wots_chunks, rem) = wots_wire.as_chunks::<N>();
    assert!(rem.is_empty() && wots_chunks.len() == TOTAL);

    let mut cnt = [0usize; 4];
    for layer_digits in digits.iter() {
        for &d in layer_digits {
            cnt[usize::from(d)] += 1;
        }
    }
    let c3 = cnt[3];
    let c32 = c3 + cnt[2];
    let n_nz = c32 + cnt[1];

    let mut buf = [[0u8; N]; TOTAL];
    let mut w_a = [[0u8; N]; TOTAL];
    let mut w_b = [[0u8; N]; TOTAL];
    let mut w_ctr = [0u64; TOTAL];
    let mut w_dst = [0u16; TOTAL];
    let mut cur_pos = [0usize, c32, c3, 0];

    for (l, layer_digits) in digits.iter().enumerate() {
        let l_u8 = u8::try_from(l).expect("l < 3");
        let gi = gis[l];
        let base = l * WOTS_LEN;
        for (c, &d) in layer_digits.iter().enumerate() {
            let g_idx = base + c;
            match d {
                0 => buf[g_idx] = wots_chunks[g_idx],
                2 => {
                    let slot = cur_pos[2];
                    cur_pos[2] = slot + 1;
                    w_b[slot] = wots_chunks[g_idx];
                    w_ctr[slot] = t_wots_chain(l_u8, gi, u8::try_from(c).expect("c < 64"), 1);
                    w_dst[slot] = u16::try_from(g_idx).expect("g_idx < 192");
                }
                _ => {
                    let slot = cur_pos[usize::from(d)];
                    cur_pos[usize::from(d)] = slot + 1;
                    w_a[slot] = wots_chunks[g_idx];
                    w_ctr[slot] = t_wots_chain(l_u8, gi, u8::try_from(c).expect("c < 64"), WOTS_STEPS - d);
                    w_dst[slot] = u16::try_from(g_idx).expect("g_idx < 192");
                }
            }
        }
    }

    if c3 > 0 {
        pub_eng.compress_many_16(&w_a[..c3], &w_ctr[..c3], &mut w_b[..c3]);
        for ctr in &mut w_ctr[..c3] {
            *ctr += 1;
        }
    }
    if c32 > 0 {
        pub_eng.compress_many_16(&w_b[..c32], &w_ctr[..c32], &mut w_a[..c32]);
        for ctr in &mut w_ctr[..c32] {
            *ctr += 1;
        }
    }
    if n_nz > 0 {
        pub_eng.compress_many_16(&w_a[..n_nz], &w_ctr[..n_nz], &mut w_b[..n_nz]);
        for i in 0..n_nz {
            buf[usize::from(w_dst[i])] = w_b[i];
        }
    }

    // 4-ary WOTS_OTK across all 3 layers: 48 -> 12 -> 3 (reusing `w_b` and `w_a`).
    for (l, &gi) in gis.iter().enumerate() {
        let base = t_wots_otk(u8::try_from(l).expect("l < 3"), gi, 0, 0);
        for q in 0..16 {
            w_ctr[l * 16 + q] = base + u64::try_from(q).expect("q < 16");
        }
    }
    let (blk0, rem0) = buf.as_flattened().as_chunks::<64>();
    assert!(rem0.is_empty());
    pub_eng.compress_many_64(blk0, &w_ctr[..48], &mut w_b[..48]);

    for (l, &gi) in gis.iter().enumerate() {
        let base = t_wots_otk(u8::try_from(l).expect("l < 3"), gi, 1, 0);
        w_ctr[l * 4] = base;
        w_ctr[l * 4 + 1] = base + 1;
        w_ctr[l * 4 + 2] = base + 2;
        w_ctr[l * 4 + 3] = base + 3;
    }
    let (blk1, rem1) = w_b[..48].as_flattened().as_chunks::<64>();
    assert!(rem1.is_empty());
    pub_eng.compress_many_64(blk1, &w_ctr[..12], &mut w_a[..12]);

    for (l, &gi) in gis.iter().enumerate() {
        w_ctr[l] = t_wots_otk(u8::try_from(l).expect("l < 3"), gi, 2, 0);
    }
    let (blk2, rem2) = w_a[..12].as_flattened().as_chunks::<64>();
    assert!(rem2.is_empty());
    let mut ht_leaves = [[0u8; N]; HT_LAYERS];
    pub_eng.compress_many_64(blk2, &w_ctr[..HT_LAYERS], &mut ht_leaves);
    ht_leaves
}

/// Low-stack WOTS+C verification for 32-bit ARM targets (Cortex-M33/M55): processes each layer
/// in 16-chain (`256 B` = 4 OTK quad) chunks to keep peak stack RAM tiny.
#[cfg(any(target_arch = "arm", all(test, feature = "std")))]
#[inline(never)]
pub(crate) fn verify_wots_low_stack(
    pub_eng: &HashEngine,
    gis: &[u32; HT_LAYERS],
    digits: &[[u8; WOTS_LEN]; HT_LAYERS],
    wots_wire: &[u8],
) -> [[u8; N]; HT_LAYERS] {
    let mut ht_leaves = [[0u8; N]; HT_LAYERS];
    for l in 0..HT_LAYERS {
        let l_u8 = u8::try_from(l).expect("l < 3");
        let gi = gis[l];
        let layer_off = l * WOTS_LAYER_LEN;
        let mut mid4 = [[0u8; N]; 4];
        for (g, mid_slot) in mid4.iter_mut().enumerate() {
            let mut grp = [[0u8; N]; 16];
            for (c_off, grp_slot) in grp.iter_mut().enumerate() {
                let c = g * 16 + c_off;
                let off = layer_off + c * N;
                let mut cur = [0u8; N];
                cur.copy_from_slice(&wots_wire[off..off + N]);
                let start = WOTS_STEPS - digits[l][c];
                for step in start..WOTS_STEPS {
                    cur = pub_eng.compress_at_n(&cur, t_wots_chain(l_u8, gi, u8::try_from(c).expect("c < 64"), step));
                }
                *grp_slot = cur;
            }
            let (blk0, rem0) = grp.as_flattened().as_chunks::<64>();
            assert!(rem0.is_empty());
            let base0 = t_wots_otk(l_u8, gi, 0, u8::try_from(g * 4).expect("q < 16"));
            let ctr0 = [base0, base0 + 1, base0 + 2, base0 + 3];
            let mut q4 = [[0u8; N]; 4];
            pub_eng.compress_many_64(blk0, &ctr0, &mut q4);
            *mid_slot = pub_eng.compress_at_n(q4.as_flattened(), t_wots_otk(l_u8, gi, 1, u8::try_from(g).expect("g < 4")));
        }
        ht_leaves[l] = pub_eng.compress_at_n(mid4.as_flattened(), t_wots_otk(l_u8, gi, 2, 0));
    }
    ht_leaves
}

#[cfg(target_arch = "arm")]
#[inline]
fn verify_wots_all(pub_eng: &HashEngine, gis: &[u32; HT_LAYERS], digits: &[[u8; WOTS_LEN]; HT_LAYERS], wots_wire: &[u8]) -> [[u8; N]; HT_LAYERS] {
    verify_wots_low_stack(pub_eng, gis, digits, wots_wire)
}
