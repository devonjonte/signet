//! Zero-table `WOTS+C` (`w = 4, L = 64, σ = 72`, 4-ary `WOTS_OTK`), 3-layer hypertree `[7, 8, 16]`
//! with `1.0 MiB` cached top layer (`h = 1..=16`), and wave-major `[20×7, 19×1, 16×2]` `6,520 B`
//! wire packing for `BLINCS-128` (`PID = 0x63`).

use crate::coding::find_wots_counter;
#[cfg(feature = "std")]
use crate::engine::Dispatch;
use crate::engine::HashEngine;
#[cfg(feature = "std")]
use crate::params::{
    CKPT_COUNT, FORS_A, FORS_K, H_L0, H_L1, H_L2, HOST_TOP_SLOTS, HT_LAYERS, HtCoords, IMPRINT_LEN, L2_LEAVES, PK_SEED_LEN, PublicKey, SALT_LEN, TOP_LOW_H,
    WIRE_CKPTS_OFF, WIRE_CTR_F_OFF, WIRE_CTR_W_OFF, WIRE_FORS_LEAVES_OFF, WIRE_MERKLE_OFF, WIRE_PK_SEED_OFF, WIRE_SALT_OFF, WIRE_WOTS_OFF, WOTS_LEN, t_ht_node,
    top_heap_slot,
};
use crate::params::{N, SecretKey, WOTS_LAYER_LEN, WOTS_STEPS, t_wots_chain, t_wots_otk};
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
