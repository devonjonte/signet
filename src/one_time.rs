//! Hypertree (`[7, 8, 16]`, `H = 31`), zero-table `WOTS+C` (`w = 4, L = 64, σ = 68`),
//! 4-ary `WOTS_OTK` (`64 -> 16 -> 4 -> 1`), wave-major wire packing, and unified `< 3.5 KiB`
//! stack Verify for `BLINCS-128` (`PID = 0x60`).

use crate::coding::{decode_wots_digits, find_wots_counter, parse_subset};
use crate::engine::{Dispatch, HashEngine};
use crate::few_time::fold_h_commit;
use crate::params::{
    CKPT_COUNT, CTR_W_LIMIT, FORS_A, FORS_K, FORS_T, H_L0, H_L1, H_L2, HT_LAYERS, HtCoords,
    IMPRINT_LEN, N, PublicKey, SALT_LEN, SecretKey, TOP_HIGH_H, TOP_LOW_H, WAVE_LANES,
    WIRE_CKPTS_OFF, WIRE_CTR_F_OFF, WIRE_CTR_W_OFF, WIRE_FORS_LEAVES_OFF, WIRE_MERKLE_OFF,
    WIRE_SALT_OFF, WIRE_WOTS_OFF, WOTS_LAYER_LEN, WOTS_LEN, WOTS_SIGMA, WOTS_STEPS,
    t_fors_leaf, t_fors_node, t_h_subset, t_h_wots, t_ht_node, t_wots_chain, t_wots_otk,
};
#[cfg(feature = "std")]
use crate::params::{HOST_TOP_SLOTS, L2_LEAVES, WOTS_PAIRS, top_heap_slot};

/// Compute a single WOTS public key leaf in 16 four-chain groups (exact 4-lane Helium MVE quad
/// width, zero heap, `< 800 B` stack RAM on Cortex-M4/M33/M55).
#[inline(never)]
pub(crate) fn wots_pk_single(sk: &SecretKey, pub_eng: &HashEngine, layer: u8, gi: u32) -> [u8; N] {
    let mut mid16 = [[0u8; N]; 16];
    let mut prf2 = [[0u8; 32]; 2];
    let mut init4 = [[0u8; N]; 4];
    let mut bc4 = [0u64; 4];
    let mut pk4 = [[0u8; N]; 4];
    for (q, mid_slot) in mid16.iter_mut().enumerate() {
        let pair_base = u8::try_from(q * 2).expect("pair < 32");
        sk.wots_prf_range(Dispatch::OnCore, layer, gi, pair_base, &mut prf2);
        init4[0].copy_from_slice(&prf2[0][..N]);
        init4[1].copy_from_slice(&prf2[0][N..]);
        init4[2].copy_from_slice(&prf2[1][..N]);
        init4[3].copy_from_slice(&prf2[1][N..]);
        for (k, bc_slot) in bc4.iter_mut().enumerate() {
            let c = u8::try_from(q * 4 + k).expect("c < 64");
            *bc_slot = t_wots_chain(layer, gi, c, 0);
        }
        pub_eng.compress_chains_16(&init4, &bc4, u32::from(WOTS_STEPS), &mut pk4);
        let mut blk64 = [0u8; 64];
        blk64[0..16].copy_from_slice(&pk4[0]);
        blk64[16..32].copy_from_slice(&pk4[1]);
        blk64[32..48].copy_from_slice(&pk4[2]);
        blk64[48..64].copy_from_slice(&pk4[3]);
        *mid_slot = pub_eng.compress_at_n(&blk64, t_wots_otk(layer, gi, 0, u8::try_from(q).expect("q < 16")));
    }

    let mut blk1 = [[0u8; 64]; 4];
    let mut ctr1 = [0u64; 4];
    for q in 0..4 {
        let base = q * 4;
        blk1[q][0..16].copy_from_slice(&mid16[base]);
        blk1[q][16..32].copy_from_slice(&mid16[base + 1]);
        blk1[q][32..48].copy_from_slice(&mid16[base + 2]);
        blk1[q][48..64].copy_from_slice(&mid16[base + 3]);
        ctr1[q] = t_wots_otk(layer, gi, 1, u8::try_from(q).expect("q < 4"));
    }
    let mut mid4 = [[0u8; N]; 4];
    pub_eng.compress_many_64(&blk1, &ctr1, &mut mid4);

    let mut blk2 = [0u8; 64];
    blk2[0..16].copy_from_slice(&mid4[0]);
    blk2[16..32].copy_from_slice(&mid4[1]);
    blk2[32..48].copy_from_slice(&mid4[2]);
    blk2[48..64].copy_from_slice(&mid4[3]);
    pub_eng.compress_at_n(&blk2, t_wots_otk(layer, gi, 2, 0))
}

/// Sign a 16-byte `val` with WOTS key `(layer, gi)` using the normative smallest valid `ctr_w < 2^21`.
/// Writes the 64x16 B WOTS signature into `sig_out` and returns `ctr_w`.
#[inline(never)]
pub(crate) fn wots_sign_single(
    sk: &SecretKey,
    pub_eng: &HashEngine,
    layer: u8,
    gi: u32,
    val: &[u8; N],
    sig_out: &mut [[u8; N]; WOTS_LEN],
) -> u32 {
    let (ctr_w, digits) = find_wots_counter(pub_eng, layer, gi, val);

    // Embedded #![no_std]: 4-chain streaming groups (< 700 B stack, 4-lane Helium MVE).
    let mut prf2 = [[0u8; 32]; 2];
    let mut grp = [[0u8; N]; 4];
    let mut in_buf = [[0u8; N]; 4];
    let mut ctr_buf = [0u64; 4];
    let mut idx_buf = [0usize; 4];
    let mut out_buf = [[0u8; N]; 4];
    for q in 0..16 {
        sk.wots_prf_range(Dispatch::OnCore, layer, gi, u8::try_from(q * 2).expect("pair < 32"), &mut prf2);
        grp[0].copy_from_slice(&prf2[0][..N]);
        grp[1].copy_from_slice(&prf2[0][N..]);
        grp[2].copy_from_slice(&prf2[1][..N]);
        grp[3].copy_from_slice(&prf2[1][N..]);
        for step in 0..WOTS_STEPS {
            let max_d = (WOTS_STEPS - 1) - step;
            let mut count = 0usize;
            for (k, &elem) in grp.iter().enumerate() {
                let c = q * 4 + k;
                if digits[c] <= max_d {
                    in_buf[count] = elem;
                    ctr_buf[count] = t_wots_chain(layer, gi, u8::try_from(c).expect("c < 64"), step);
                    idx_buf[count] = k;
                    count += 1;
                }
            }
            if count > 0 {
                pub_eng.compress_many_16(&in_buf[..count], &ctr_buf[..count], &mut out_buf[..count]);
                for i in 0..count {
                    grp[idx_buf[i]] = out_buf[i];
                }
            }
        }
        sig_out[q * 4..q * 4 + 4].copy_from_slice(&grp);
    }
    ctr_w
}

/// Sign all 3 hypertree WOTS layers (`L0`, `L1`, `L2`) in one bulk-accelerated pass:
/// - `find_wots_counter` runs under `Dispatch::Bulk` (`512`-wide waves -> full SME2 / AVX-512 `x32`),
/// - L0 & L1 WOTS PRF secrets are reused directly from tree construction (saving 64 PRFs),
/// - all 192 chains across all 3 layers are bucket-sorted by step count (`1`, `2`, `3`) into
///   three fused `compress_chains_16` calls!
#[cfg(feature = "std")]
fn wots_sign_all_host(
    sk: &SecretKey,
    bulk: &HashEngine,
    on_core: &HashEngine,
    gis: [u32; HT_LAYERS],
    vals: [&[u8; N]; HT_LAYERS],
    captured_prfs: [&[[u8; 32]; WOTS_PAIRS]; 2],
    wots_out: &mut [[[u8; N]; WOTS_LEN]; HT_LAYERS],
) -> [u32; HT_LAYERS] {
    let mut prf_l2 = [[0u8; 32]; WOTS_PAIRS];
    sk.wots_prf_range(Dispatch::OnCore, 2, gis[2], 0, &mut prf_l2);
    let prfs = [captured_prfs[0], captured_prfs[1], &prf_l2];

    let mut ctr_w = [0u32; HT_LAYERS];
    let mut digits = [[0u8; WOTS_LEN]; HT_LAYERS];
    for l in 0..HT_LAYERS {
        let (cw, d) = find_wots_counter(bulk, u8::try_from(l).expect("l < 3"), gis[l], vals[l]);
        ctr_w[l] = cw;
        digits[l] = d;
    }

    const TOTAL: usize = HT_LAYERS * WOTS_LEN; // 192
    // Bucket chains by required step count (1, 2, or 3); 0-step chains write straight to wots_out.
    let mut in_b = [[[0u8; N]; TOTAL]; 3];
    let mut ctr_b = [[0u64; TOTAL]; 3];
    let mut pos_b = [[(0usize, 0usize); TOTAL]; 3];
    let mut len_b = [0usize; 3];

    for (l, prf_layer) in prfs.iter().enumerate() {
        let l_u8 = u8::try_from(l).expect("l < 3");
        let gi = gis[l];
        for (p, pair) in prf_layer.iter().enumerate() {
            for half in 0..2 {
                let c = 2 * p + half;
                let mut init = [0u8; N];
                init.copy_from_slice(&pair[half * N..(half + 1) * N]);
                let steps = usize::from(WOTS_STEPS - digits[l][c]);
                if steps == 0 {
                    wots_out[l][c] = init;
                } else {
                    let b = steps - 1;
                    let idx = len_b[b];
                    in_b[b][idx] = init;
                    ctr_b[b][idx] = t_wots_chain(l_u8, gi, u8::try_from(c).expect("c < 64"), 0);
                    pos_b[b][idx] = (l, c);
                    len_b[b] = idx + 1;
                }
            }
        }
    }

    let mut out_b = [[0u8; N]; TOTAL];
    for b in 0..3 {
        let n = len_b[b];
        if n > 0 {
            let eng = if n >= 32 { bulk } else { on_core };
            eng.compress_chains_16(&in_b[b][..n], &ctr_b[b][..n], u32::try_from(b + 1).expect("b < 3"), &mut out_b[..n]);
            for i in 0..n {
                let (l, c) = pos_b[b][i];
                wots_out[l][c] = out_b[i];
            }
        }
    }
    ctr_w
}

/// Host 128-leaf L2-hot zero-copy WOTS leaf tile generator (`128` leaves = `4,096` fused
/// `tweak_range0` PRF + `8,192` fused 3-step `tweak_chain16` + `2,688` zero-copy 4-ary OTK).
#[cfg(feature = "std")]
struct HostTileScratch {
    prf: std::vec::Vec<[u8; 32]>,      // 128 * 32 = 4,096 pairs (128 KiB)
    chains2: std::vec::Vec<[u8; N]>,   // 128 * 64 = 8,192 elems (128 KiB)
    ctrs: std::vec::Vec<u64>,          // 8,192 counters (64 KiB)
    otk_mid: std::vec::Vec<[u8; N]>,   // 2,048 elems (32 KiB)
    otk_lvl1: std::vec::Vec<[u8; N]>,  // 512 elems (8 KiB)
}

#[cfg(feature = "std")]
std::thread_local! {
    static HOST_TILE_SCRATCH: core::cell::RefCell<Option<HostTileScratch>> = const { core::cell::RefCell::new(None) };
}

#[cfg(feature = "std")]
impl HostTileScratch {
    const TILE_LEAVES: usize = 128;

    fn new() -> Self {
        let leaves = Self::TILE_LEAVES;
        Self {
            prf: std::vec![[0u8; 32]; leaves * WOTS_PAIRS],
            chains2: std::vec![[0u8; N]; leaves * WOTS_LEN],
            ctrs: std::vec![0u64; leaves * WOTS_LEN],
            otk_mid: std::vec![[0u8; N]; leaves * 16],
            otk_lvl1: std::vec![[0u8; N]; leaves * 4],
        }
    }

    /// Compute `count` (`<= 128`) contiguous WOTS public-key leaves starting at `(layer, gi_start)`.
    /// When `capture_prf` is `Some((local_idx, dst))`, copies leaf `local_idx`'s 32 PRF pairs
    /// into `dst` so signing reuses them without recomputing `WOTS_PRF`.
    #[allow(clippy::too_many_arguments)]
    fn build_leaves(
        &mut self,
        sk: &SecretKey,
        bulk: &HashEngine,
        dispatch: Dispatch,
        layer: u8,
        gi_start: u32,
        count: usize,
        out: &mut [[u8; N]],
        capture_prf: Option<(usize, &mut [[u8; 32]; WOTS_PAIRS])>,
    ) {
        assert!(count <= Self::TILE_LEAVES && out.len() == count);
        let total_pairs = count * WOTS_PAIRS;
        let total_chains = count * WOTS_LEN;

        // 1. 0 B fused `tweak_range0` WOTS_PRF across all `count` keys (zero-copy view!).
        sk.wots_prf_range(dispatch, layer, gi_start, 0, &mut self.prf[..total_pairs]);
        if let Some((local_idx, dst)) = capture_prf {
            let start = local_idx * WOTS_PAIRS;
            dst.copy_from_slice(&self.prf[start..start + WOTS_PAIRS]);
        }
        let (prf_elems, rem_p) = self.prf[..total_pairs].as_flattened().as_chunks::<N>();
        assert!(rem_p.is_empty());

        // 2. Single fused 3-step `tweak_chain16` across all `count * 64` lanes (ZERO inter-step RAM!).
        for k in 0..count {
            let gi = gi_start + u32::try_from(k).expect("k < 128");
            let base = k * WOTS_LEN;
            for c in 0..WOTS_LEN {
                self.ctrs[base + c] = t_wots_chain(layer, gi, u8::try_from(c).expect("c < 64"), 0);
            }
        }
        bulk.compress_chains_16(prf_elems, &self.ctrs[..total_chains], u32::from(WOTS_STEPS), &mut self.chains2[..total_chains]);

        // 3. Zero-copy 4-ary WOTS_OTK: lvl 0 (16*count), lvl 1 (4*count), lvl 2 (count).
        let n0 = count * 16;
        for k in 0..count {
            let gi = gi_start + u32::try_from(k).expect("k < 128");
            for q in 0..16 {
                self.ctrs[k * 16 + q] = t_wots_otk(layer, gi, 0, u8::try_from(q).expect("q < 16"));
            }
        }
        let (blk0, rem0) = self.chains2[..total_chains].as_flattened().as_chunks::<64>();
        assert!(rem0.is_empty());
        bulk.compress_many_64(blk0, &self.ctrs[..n0], &mut self.otk_mid[..n0]);

        let n1 = count * 4;
        for k in 0..count {
            let gi = gi_start + u32::try_from(k).expect("k < 128");
            for q in 0..4 {
                self.ctrs[k * 4 + q] = t_wots_otk(layer, gi, 1, u8::try_from(q).expect("q < 4"));
            }
        }
        let (blk1, rem1) = self.otk_mid[..n0].as_flattened().as_chunks::<64>();
        assert!(rem1.is_empty());
        bulk.compress_many_64(blk1, &self.ctrs[..n1], &mut self.otk_lvl1[..n1]);

        for k in 0..count {
            let gi = gi_start + u32::try_from(k).expect("k < 128");
            self.ctrs[k] = t_wots_otk(layer, gi, 2, 0);
        }
        let (blk2, rem2) = self.otk_lvl1[..n1].as_flattened().as_chunks::<64>();
        assert!(rem2.is_empty());
        bulk.compress_many_64(blk2, &self.ctrs[..count], out);
    }

    /// Fold one binary Merkle level `cur[0..2*pairs] -> next[0..pairs]` zero-copy.
    #[allow(clippy::too_many_arguments)]
    fn fold_ht_level(
        &mut self,
        bulk: &HashEngine,
        on_core: &HashEngine,
        layer: u8,
        tree: u32,
        h: u8,
        u_base: usize,
        cur: &[[u8; N]],
        next: &mut [[u8; N]],
    ) {
        let pairs = next.len();
        assert_eq!(cur.len(), pairs * 2);
        let (pairs32, rem) = cur.as_flattened().as_chunks::<32>();
        assert!(rem.is_empty());
        for (i, slot) in self.ctrs[..pairs].iter_mut().enumerate() {
            *slot = t_ht_node(layer, tree, h, u16::try_from(u_base + i).expect("u < 32768"));
        }
        let eng = if pairs >= 32 { bulk } else { on_core };
        eng.compress_many_32(pairs32, &self.ctrs[..pairs], next);
    }
}

/// Host cached internal Merkle nodes for top layer L2 (`h = 1..=16`, binary-heap slots `1..65_536`, 1.0 MiB).
#[cfg(feature = "std")]
#[derive(Clone)]
pub(crate) struct TopCache {
    nodes: std::boxed::Box<[[u8; N]]>,
}

#[cfg(feature = "std")]
impl TopCache {
    #[inline]
    pub(crate) fn root(&self) -> [u8; N] {
        self.nodes[top_heap_slot(H_L2, 0)]
    }

    #[inline]
    pub(crate) fn node(&self, h: usize, u: usize) -> [u8; N] {
        self.nodes[top_heap_slot(h, u)]
    }
}

/// Build the host `TopCache` (`h = 1..=16`, 1.0 MiB) using 1,024 L1D-hot tiles of 64 leaves each.
#[cfg(feature = "std")]
pub(crate) fn build_top_cache(sk: &SecretKey, pub_key: [u8; 32]) -> TopCache {
    HOST_TILE_SCRATCH.with(|cell| {
        let mut guard = cell.borrow_mut();
        let scratch = guard.get_or_insert_with(HostTileScratch::new);
        build_top_cache_with(scratch, sk, pub_key)
    })
}

#[cfg(feature = "std")]
fn build_top_cache_with(scratch: &mut HostTileScratch, sk: &SecretKey, pub_key: [u8; 32]) -> TopCache {
    let bulk = HashEngine::new(pub_key, Dispatch::Bulk);
    let on_core = HashEngine::new(pub_key, Dispatch::OnCore);
    let mut nodes = std::vec![[0u8; N]; HOST_TOP_SLOTS].into_boxed_slice();
    let mut cur = [[0u8; N]; HostTileScratch::TILE_LEAVES];
    let mut nxt = [[0u8; N]; HostTileScratch::TILE_LEAVES / 2];

    // 512 tiles x 128 leaves = 65,536 leaves -> fills heights h = 1..=7 directly in `nodes`.
    let tiles = L2_LEAVES / HostTileScratch::TILE_LEAVES;
    for tile in 0..tiles {
        let gi_start = u32::try_from(tile * HostTileScratch::TILE_LEAVES).expect("gi < 65536");
        scratch.build_leaves(sk, &bulk, Dispatch::Bulk, 2, gi_start, HostTileScratch::TILE_LEAVES, &mut cur, None);

        let mut width = HostTileScratch::TILE_LEAVES;
        for h in 1..=7 {
            let pairs = width / 2;
            let u_base = tile * pairs;
            scratch.fold_ht_level(&bulk, &on_core, 2, 0, u8::try_from(h).expect("h <= 7"), u_base, &cur[..width], &mut nxt[..pairs]);
            let dst_base = top_heap_slot(h, u_base);
            nodes[dst_base..dst_base + pairs].copy_from_slice(&nxt[..pairs]);
            cur[..pairs].copy_from_slice(&nxt[..pairs]);
            width = pairs;
        }
    }

    // Fold remaining top heights h = 8..=16 (511 total compressions across 512 -> 1 nodes).
    let mut pairs_buf = [[0u8; 32]; 256];
    let mut ctrs_buf = [0u64; 256];
    let mut out_buf = [[0u8; N]; 256];
    for h in 8..=H_L2 {
        let total_pairs = L2_LEAVES >> h;
        let child_base = top_heap_slot(h - 1, 0);
        let dst_base = top_heap_slot(h, 0);
        let mut off = 0usize;
        while off < total_pairs {
            let take = (total_pairs - off).min(256);
            for i in 0..take {
                pairs_buf[i][..N].copy_from_slice(&nodes[child_base + 2 * (off + i)]);
                pairs_buf[i][N..].copy_from_slice(&nodes[child_base + 2 * (off + i) + 1]);
                ctrs_buf[i] = t_ht_node(2, 0, u8::try_from(h).expect("h <= 16"), u16::try_from(off + i).expect("u < 512"));
            }
            let eng = if take >= 32 { &bulk } else { &on_core };
            eng.compress_many_32(&pairs_buf[..take], &ctrs_buf[..take], &mut out_buf[..take]);
            nodes[dst_base + off..dst_base + off + take].copy_from_slice(&out_buf[..take]);
            off += take;
        }
    }

    TopCache { nodes }
}

/// Build an entire L0 (128 leaves) or L1 (256 leaves) subtree on host (zero per-call heap allocation),
/// capturing the active `target_leaf`'s WOTS PRF secrets for free so signing skips recomputing them.
#[cfg(feature = "std")]
fn build_low_tree_host<const H: usize>(
    scratch: &mut HostTileScratch,
    sk: &SecretKey,
    bulk: &HashEngine,
    on_core: &HashEngine,
    layer: u8,
    tree: u32,
    target_leaf: usize,
) -> ([u8; N], [[u8; N]; H], [[u8; 32]; WOTS_PAIRS]) {
    let total_leaves = 1usize << H;
    let gi_base = tree << H;
    let mut cur = [[0u8; N]; 256];
    let mut nxt = [[0u8; N]; 128];
    let mut active_prf = [[0u8; 32]; WOTS_PAIRS];

    let mut off = 0usize;
    while off < total_leaves {
        let take = (total_leaves - off).min(HostTileScratch::TILE_LEAVES);
        let capture = if target_leaf >= off && target_leaf < off + take {
            Some((target_leaf - off, &mut active_prf))
        } else {
            None
        };
        scratch.build_leaves(
            sk,
            bulk,
            Dispatch::Bulk,
            layer,
            gi_base + u32::try_from(off).expect("off < 256"),
            take,
            &mut cur[off..off + take],
            capture,
        );
        off += take;
    }

    let mut sibs = [[0u8; N]; H];
    let mut width = total_leaves;
    for (h, sib_slot) in sibs.iter_mut().enumerate() {
        *sib_slot = cur[(target_leaf >> h) ^ 1];
        let pairs = width / 2;
        scratch.fold_ht_level(bulk, on_core, layer, tree, u8::try_from(h + 1).expect("h <= 8"), 0, &cur[..width], &mut nxt[..pairs]);
        cur[..pairs].copy_from_slice(&nxt[..pairs]);
        width = pairs;
    }
    (cur[0], sibs, active_prf)
}

#[cfg(feature = "std")]
pub(crate) struct HtSignOutput {
    pub(crate) ctr_w: [u32; HT_LAYERS],
    pub(crate) ckpts: [[u8; N]; CKPT_COUNT],
    pub(crate) wots: [[[u8; N]; WOTS_LEN]; HT_LAYERS],
    pub(crate) sibs_l0: [[u8; N]; H_L0],
    pub(crate) sibs_l1: [[u8; N]; H_L1],
    pub(crate) sibs_l2: [[u8; N]; H_L2],
}

/// Host hypertree signing for `[7, 8, 16]` using `TopCache` for L2 and thread-local scratch reuse.
#[cfg(feature = "std")]
pub(crate) fn sign_hypertree_host(
    sk: &SecretKey,
    pk: &PublicKey,
    top_cache: &TopCache,
    coords: HtCoords,
    val0: &[u8; N],
) -> HtSignOutput {
    HOST_TILE_SCRATCH.with(|cell| {
        let mut guard = cell.borrow_mut();
        let scratch = guard.get_or_insert_with(HostTileScratch::new);
        sign_hypertree_host_with(scratch, sk, pk, top_cache, coords, val0)
    })
}

#[cfg(feature = "std")]
fn sign_hypertree_host_with(
    scratch: &mut HostTileScratch,
    sk: &SecretKey,
    pk: &PublicKey,
    top_cache: &TopCache,
    coords: HtCoords,
    val0: &[u8; N],
) -> HtSignOutput {
    let bulk = pk.engine(Dispatch::Bulk);
    let on_core = pk.engine(Dispatch::OnCore);

    // L0 (height 7, 128 leaves in 1 single tile!): signs val0 -> root_l0 + 7 siblings + active PRF.
    let (root_l0, sibs_l0, prf_l0) =
        build_low_tree_host::<H_L0>(scratch, sk, &bulk, &on_core, 0, coords.tree[0], usize::from(coords.leaf[0]));
    // L1 (height 8, 256 leaves in 2 tiles): signs root_l0 -> root_l1 + 8 siblings + active PRF.
    let (root_l1, sibs_l1, prf_l1) =
        build_low_tree_host::<H_L1>(scratch, sk, &bulk, &on_core, 1, coords.tree[1], usize::from(coords.leaf[1]));

    // L2 (height 16, cached h = 1..=16): recompute only the single h = 0 sibling leaf in wide SIMD!
    let leaf2 = usize::from(coords.leaf[2]);
    let mut sibs_l2 = [[0u8; N]; H_L2];
    scratch.build_leaves(
        sk,
        &on_core,
        Dispatch::OnCore,
        2,
        u32::try_from(leaf2 ^ 1).expect("leaf < 65536"),
        1,
        core::slice::from_mut(&mut sibs_l2[0]),
        None,
    );
    for (h, slot) in sibs_l2.iter_mut().enumerate().skip(1) {
        *slot = top_cache.node(h, (leaf2 >> h) ^ 1);
    }
    let top_mid = top_cache.node(TOP_LOW_H, leaf2 >> TOP_LOW_H);

    // Batched WOTS+C signatures for L0, L1, L2 (normative smallest valid ctr_w < 2^21).
    let mut wots = [[[0u8; N]; WOTS_LEN]; HT_LAYERS];
    let ctr_w = wots_sign_all_host(sk, &bulk, &on_core, coords.gi, [val0, &root_l0, &root_l1], [&prf_l0, &prf_l1], &mut wots);

    let ckpts = [*val0, root_l0, root_l1, top_mid];
    HtSignOutput { ctr_w, ckpts, wots, sibs_l0, sibs_l1, sibs_l2 }
}

/// Pack all signature sections into the normative `6,240 B` forward-streaming wave-major wire format.
#[allow(clippy::too_many_arguments)]
pub(crate) fn pack_wave_major_wire(
    r: &[u8; SALT_LEN],
    ctr_f: u32,
    ctr_w: &[u32; HT_LAYERS],
    ckpts: &[[u8; N]; CKPT_COUNT],
    fors_leaves: &[[u8; N]; FORS_K],
    wots: &[[[u8; N]; WOTS_LEN]; HT_LAYERS],
    fors_sibs: &[[[u8; N]; FORS_K]; FORS_A],
    sibs_l0: &[[u8; N]; H_L0],
    sibs_l1: &[[u8; N]; H_L1],
    sibs_l2: &[[u8; N]; H_L2],
    out: &mut [u8; IMPRINT_LEN],
) {
    out[WIRE_SALT_OFF..WIRE_SALT_OFF + SALT_LEN].copy_from_slice(r);
    out[WIRE_CTR_F_OFF..WIRE_CTR_F_OFF + 4].copy_from_slice(&ctr_f.to_le_bytes());
    for (l, &cw) in ctr_w.iter().enumerate() {
        let off = WIRE_CTR_W_OFF + l * 4;
        out[off..off + 4].copy_from_slice(&cw.to_le_bytes());
    }
    for (c, ckpt) in ckpts.iter().enumerate() {
        let off = WIRE_CKPTS_OFF + c * N;
        out[off..off + N].copy_from_slice(ckpt);
    }
    for (m, leaf) in fors_leaves.iter().enumerate() {
        let off = WIRE_FORS_LEAVES_OFF + m * N;
        out[off..off + N].copy_from_slice(leaf);
    }
    for (l, layer_wots) in wots.iter().enumerate() {
        let l_off = WIRE_WOTS_OFF + l * WOTS_LAYER_LEN;
        for (c, elem) in layer_wots.iter().enumerate() {
            out[l_off + c * N..l_off + (c + 1) * N].copy_from_slice(elem);
        }
    }

    // Wave-major interleaved Merkle siblings:
    //   w = 0..7 : [FORS_0..15, L0[w], L1[w], L2[w], L2[8+w]] (20 lanes)
    //   w = 7    : [FORS_0..15, L1[7], L2[7], L2[15]]         (19 lanes)
    //   w = 8    : [FORS_0..15]                               (16 lanes)
    let mut pos = WIRE_MERKLE_OFF;
    let mut push = |node: &[u8; N]| {
        out[pos..pos + N].copy_from_slice(node);
        pos += N;
    };
    for (w, fors_row) in fors_sibs.iter().enumerate() {
        for sib in fors_row {
            push(sib);
        }
        if w < H_L0 {
            push(&sibs_l0[w]);
        }
        if w < H_L1 {
            push(&sibs_l1[w]);
        }
        if w < TOP_LOW_H {
            push(&sibs_l2[w]);
        }
        if w < TOP_HIGH_H {
            push(&sibs_l2[TOP_LOW_H + w]);
        }
    }
    assert_eq!(pos, IMPRINT_LEN);
}

#[cfg(target_arch = "arm")]
#[inline(never)]
fn verify_wots_all(
    pub_eng: &HashEngine,
    coords: &HtCoords,
    digits: &[[u8; WOTS_LEN]; HT_LAYERS],
    sig: &[u8; IMPRINT_LEN],
) -> [[u8; N]; HT_LAYERS] {
    let mut ht_leaves = [[0u8; N]; HT_LAYERS];
    for (l, leaf_out) in ht_leaves.iter_mut().enumerate() {
        let l_u8 = u8::try_from(l).expect("l < 3");
        let gi = coords.gi[l];
        let l_off = WIRE_WOTS_OFF + l * WOTS_LAYER_LEN;
        let mut mid16 = [[0u8; N]; 16];
        let mut grp = [[0u8; N]; 4];
        let mut s_in = [[0u8; N]; 4];
        let mut s_ctr = [0u64; 4];
        let mut s_idx = [0usize; 4];
        let mut s_out = [[0u8; N]; 4];
        for (q, mid_slot) in mid16.iter_mut().enumerate() {
            let base = l_off + q * 4 * N;
            for (k, g) in grp.iter_mut().enumerate() {
                g.copy_from_slice(&sig[base + k * N..base + (k + 1) * N]);
            }
            for step in 0..WOTS_STEPS {
                let min_d = WOTS_STEPS - step;
                let mut cnt = 0usize;
                for (k, &elem) in grp.iter().enumerate() {
                    let c = q * 4 + k;
                    if digits[l][c] >= min_d {
                        s_in[cnt] = elem;
                        s_ctr[cnt] = t_wots_chain(l_u8, gi, u8::try_from(c).expect("c < 64"), step);
                        s_idx[cnt] = k;
                        cnt += 1;
                    }
                }
                if cnt > 0 {
                    pub_eng.compress_many_16(&s_in[..cnt], &s_ctr[..cnt], &mut s_out[..cnt]);
                    for i in 0..cnt {
                        grp[s_idx[i]] = s_out[i];
                    }
                }
            }
            let mut blk64 = [0u8; 64];
            blk64[0..16].copy_from_slice(&grp[0]);
            blk64[16..32].copy_from_slice(&grp[1]);
            blk64[32..48].copy_from_slice(&grp[2]);
            blk64[48..64].copy_from_slice(&grp[3]);
            *mid_slot = pub_eng.compress_at_n(&blk64, t_wots_otk(l_u8, gi, 0, u8::try_from(q).expect("q < 16")));
        }
        let mut blk1 = [[0u8; 64]; 4];
        let mut ctr1 = [0u64; 4];
        for q in 0..4 {
            blk1[q][0..16].copy_from_slice(&mid16[q * 4]);
            blk1[q][16..32].copy_from_slice(&mid16[q * 4 + 1]);
            blk1[q][32..48].copy_from_slice(&mid16[q * 4 + 2]);
            blk1[q][48..64].copy_from_slice(&mid16[q * 4 + 3]);
            ctr1[q] = t_wots_otk(l_u8, gi, 1, u8::try_from(q).expect("q < 4"));
        }
        let mut mid4 = [[0u8; N]; 4];
        pub_eng.compress_many_64(&blk1, &ctr1, &mut mid4);
        let mut blk2 = [0u8; 64];
        blk2[0..16].copy_from_slice(&mid4[0]);
        blk2[16..32].copy_from_slice(&mid4[1]);
        blk2[32..48].copy_from_slice(&mid4[2]);
        blk2[48..64].copy_from_slice(&mid4[3]);
        *leaf_out = pub_eng.compress_at_n(&blk2, t_wots_otk(l_u8, gi, 2, 0));
    }
    ht_leaves
}

#[cfg(not(target_arch = "arm"))]
#[inline(never)]
fn verify_wots_all(
    pub_eng: &HashEngine,
    coords: &HtCoords,
    digits: &[[u8; WOTS_LEN]; HT_LAYERS],
    sig: &[u8; IMPRINT_LEN],
) -> [[u8; N]; HT_LAYERS] {
    let mut cnt = [0usize; 4];
    for l_digits in digits {
        for &d in l_digits {
            cnt[usize::from(d)] += 1;
        }
    }
    let c3 = cnt[3];
    let c32 = c3 + cnt[2];
    let n_nz = c32 + cnt[1];
    let mut cur_pos = [0usize, c32, c3, 0];

    let mut buf64 = [[0u8; 64]; 48];
    let mut w_in = [[0u8; N]; HT_LAYERS * WOTS_LEN];
    let mut w_out = [[0u8; N]; HT_LAYERS * WOTS_LEN];
    let mut w_ctr = [0u64; HT_LAYERS * WOTS_LEN];
    let mut w_dst = [0u16; HT_LAYERS * WOTS_LEN];
    let (wots_chunks, rem) = sig[WIRE_WOTS_OFF..WIRE_WOTS_OFF + HT_LAYERS * WOTS_LEN * N].as_chunks::<N>();
    assert!(rem.is_empty());
    {
        let flat = buf64.as_flattened_mut();
        for (l, l_digits) in digits.iter().enumerate() {
            let l_u8 = u8::try_from(l).expect("l < 3");
            let gi = coords.gi[l];
            let base = l * WOTS_LEN;
            for (c, &d) in l_digits.iter().enumerate() {
                let g_idx = base + c;
                if d == 0 {
                    flat[g_idx * N..(g_idx + 1) * N].copy_from_slice(&wots_chunks[g_idx]);
                } else {
                    let slot = cur_pos[usize::from(d)];
                    cur_pos[usize::from(d)] = slot + 1;
                    w_in[slot] = wots_chunks[g_idx];
                    w_ctr[slot] = t_wots_chain(l_u8, gi, u8::try_from(c).expect("c < 64"), WOTS_STEPS - d);
                    w_dst[slot] = u16::try_from(g_idx).expect("g_idx < 192");
                }
            }
        }
    }

    if c3 > 0 {
        pub_eng.compress_many_16(&w_in[..c3], &w_ctr[..c3], &mut w_out[..c3]);
        w_in[..c3].copy_from_slice(&w_out[..c3]);
        for ctr in &mut w_ctr[..c3] {
            *ctr += 1;
        }
    }
    if c32 > 0 {
        pub_eng.compress_many_16(&w_in[..c32], &w_ctr[..c32], &mut w_out[..c32]);
        w_in[..c32].copy_from_slice(&w_out[..c32]);
        for ctr in &mut w_ctr[..c32] {
            *ctr += 1;
        }
    }
    if n_nz > 0 {
        pub_eng.compress_many_16(&w_in[..n_nz], &w_ctr[..n_nz], &mut w_out[..n_nz]);
        let flat = buf64.as_flattened_mut();
        for i in 0..n_nz {
            let g_idx = usize::from(w_dst[i]);
            flat[g_idx * N..(g_idx + 1) * N].copy_from_slice(&w_out[i]);
        }
    }

    for l in 0..HT_LAYERS {
        let l_u8 = u8::try_from(l).expect("l < 3");
        let gi = coords.gi[l];
        for q in 0..16 {
            w_ctr[l * 16 + q] = t_wots_otk(l_u8, gi, 0, u8::try_from(q).expect("q < 16"));
        }
    }
    let mut mid48 = [[0u8; N]; 48];
    pub_eng.compress_many_64(&buf64, &w_ctr[..48], &mut mid48);

    for l in 0..HT_LAYERS {
        let l_u8 = u8::try_from(l).expect("l < 3");
        let gi = coords.gi[l];
        for q in 0..4 {
            w_ctr[l * 4 + q] = t_wots_otk(l_u8, gi, 1, u8::try_from(q).expect("q < 4"));
        }
    }
    let (blk1, rem1) = mid48.as_flattened().as_chunks::<64>();
    assert!(rem1.is_empty());
    let mut mid12 = [[0u8; N]; 12];
    pub_eng.compress_many_64(blk1, &w_ctr[..12], &mut mid12);

    for (l, ctr) in w_ctr.iter_mut().enumerate().take(HT_LAYERS) {
        *ctr = t_wots_otk(u8::try_from(l).expect("l < 3"), coords.gi[l], 2, 0);
    }
    let (blk2, rem2) = mid12.as_flattened().as_chunks::<64>();
    assert!(rem2.is_empty());
    let mut ht_leaves = [[0u8; N]; HT_LAYERS];
    pub_eng.compress_many_64(blk2, &w_ctr[..HT_LAYERS], &mut ht_leaves);
    ht_leaves
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn verify_merkle_waves(
    pub_eng: &HashEngine,
    coords: &HtCoords,
    fors_idx: &[u16; FORS_K],
    cur_fors: &mut [[u8; N]; FORS_K],
    ht_leaves: &[[u8; N]; HT_LAYERS],
    top_mid: &[u8; N],
    sig: &[u8; IMPRINT_LEN],
) -> [[u8; N]; 4] {
    let mut cur_l0 = ht_leaves[0];
    let mut cur_l1 = ht_leaves[1];
    let mut cur_l2_lo = ht_leaves[2];
    let mut cur_l2_hi = *top_mid;

    let mut m_in = [[0u8; 32]; 20];
    let mut m_ctr = [0u64; 20];
    let mut m_out = [[0u8; N]; 20];
    let mut sib_pos = WIRE_MERKLE_OFF;

    let next_sib = |pos: &mut usize| -> &[u8] {
        let s = &sig[*pos..*pos + N];
        *pos += N;
        s
    };

    for (w, &expected_lanes) in WAVE_LANES.iter().enumerate() {
        let mut lane = 0usize;
        let h_u8 = u8::try_from(w + 1).expect("w + 1 <= 9");
        for (m, cur_m) in cur_fors.iter().enumerate() {
            let sib = next_sib(&mut sib_pos);
            let node_idx = usize::from(fors_idx[m]) >> w;
            if (node_idx & 1) == 0 {
                m_in[lane][..N].copy_from_slice(cur_m);
                m_in[lane][N..].copy_from_slice(sib);
            } else {
                m_in[lane][..N].copy_from_slice(sib);
                m_in[lane][N..].copy_from_slice(cur_m);
            }
            let u_global = (m << (FORS_A - 1 - w)) + (node_idx >> 1);
            m_ctr[lane] = t_fors_node(coords.j, h_u8, u16::try_from(u_global).expect("u < 4096"));
            lane += 1;
        }
        let l0_lane = if w < H_L0 {
            let sib = next_sib(&mut sib_pos);
            let idx = usize::from(coords.leaf[0]) >> w;
            if (idx & 1) == 0 {
                m_in[lane][..N].copy_from_slice(&cur_l0);
                m_in[lane][N..].copy_from_slice(sib);
            } else {
                m_in[lane][..N].copy_from_slice(sib);
                m_in[lane][N..].copy_from_slice(&cur_l0);
            }
            m_ctr[lane] = t_ht_node(0, coords.tree[0], h_u8, u16::try_from(idx >> 1).expect("u < 64"));
            let at = lane;
            lane += 1;
            Some(at)
        } else {
            None
        };
        let l1_lane = if w < H_L1 {
            let sib = next_sib(&mut sib_pos);
            let idx = usize::from(coords.leaf[1]) >> w;
            if (idx & 1) == 0 {
                m_in[lane][..N].copy_from_slice(&cur_l1);
                m_in[lane][N..].copy_from_slice(sib);
            } else {
                m_in[lane][..N].copy_from_slice(sib);
                m_in[lane][N..].copy_from_slice(&cur_l1);
            }
            m_ctr[lane] = t_ht_node(1, coords.tree[1], h_u8, u16::try_from(idx >> 1).expect("u < 128"));
            let at = lane;
            lane += 1;
            Some(at)
        } else {
            None
        };
        let l2_lo_lane = if w < TOP_LOW_H {
            let sib = next_sib(&mut sib_pos);
            let idx = usize::from(coords.leaf[2]) >> w;
            if (idx & 1) == 0 {
                m_in[lane][..N].copy_from_slice(&cur_l2_lo);
                m_in[lane][N..].copy_from_slice(sib);
            } else {
                m_in[lane][..N].copy_from_slice(sib);
                m_in[lane][N..].copy_from_slice(&cur_l2_lo);
            }
            m_ctr[lane] = t_ht_node(2, 0, h_u8, u16::try_from(idx >> 1).expect("u < 32768"));
            let at = lane;
            lane += 1;
            Some(at)
        } else {
            None
        };
        let l2_hi_lane = if w < TOP_HIGH_H {
            let sib = next_sib(&mut sib_pos);
            let hi_h = TOP_LOW_H + w;
            let idx = usize::from(coords.leaf[2]) >> hi_h;
            if (idx & 1) == 0 {
                m_in[lane][..N].copy_from_slice(&cur_l2_hi);
                m_in[lane][N..].copy_from_slice(sib);
            } else {
                m_in[lane][..N].copy_from_slice(sib);
                m_in[lane][N..].copy_from_slice(&cur_l2_hi);
            }
            m_ctr[lane] = t_ht_node(2, 0, u8::try_from(hi_h + 1).expect("h <= 16"), u16::try_from(idx >> 1).expect("u < 128"));
            let at = lane;
            lane += 1;
            Some(at)
        } else {
            None
        };
        assert_eq!(lane, expected_lanes);

        pub_eng.compress_many_32(&m_in[..lane], &m_ctr[..lane], &mut m_out[..lane]);
        cur_fors.copy_from_slice(&m_out[..FORS_K]);
        if let Some(at) = l0_lane {
            cur_l0 = m_out[at];
        }
        if let Some(at) = l1_lane {
            cur_l1 = m_out[at];
        }
        if let Some(at) = l2_lo_lane {
            cur_l2_lo = m_out[at];
        }
        if let Some(at) = l2_hi_lane {
            cur_l2_hi = m_out[at];
        }
    }
    assert_eq!(sib_pos, IMPRINT_LEN);
    [cur_l0, cur_l1, cur_l2_lo, cur_l2_hi]
}

/// Constant-time verification of a `6,240 B` `BLINCS-128` (`PID = 0x60`) signature given the
/// precomputed message hash `mu = BLAKE3_keyed(K_1, msg)`.
///
/// Zero heap allocations, zero `unsafe`, zero lookup tables; non-overlapping phase stack frames
/// keep peak embedded Cortex-M stack under `2.5 KiB`.
pub(crate) fn verify_core(pk: &PublicKey, mu: &[u8; 32], sig: &[u8; IMPRINT_LEN]) -> bool {
    let kv_eng = pk.kv_engine(Dispatch::OnCore);
    let pub_eng = pk.engine(Dispatch::OnCore);

    // Phase 0: H_SUBSET (0x3) + SUF-CMA canonicality check on ctr_w[0..3] < 2^21.
    let ctr_f = u32::from_le_bytes([
        sig[WIRE_CTR_F_OFF],
        sig[WIRE_CTR_F_OFF + 1],
        sig[WIRE_CTR_F_OFF + 2],
        sig[WIRE_CTR_F_OFF + 3],
    ]);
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

    let mut ckpts = [[0u8; N]; CKPT_COUNT];
    for (c, slot) in ckpts.iter_mut().enumerate() {
        let off = WIRE_CKPTS_OFF + c * N;
        slot.copy_from_slice(&sig[off..off + N]);
    }

    // Phase 1 (19 lanes, 16 B w4): 16 FORS leaves (0x5) + 3 H_WOTS (0xC) in ONE batch!
    let mut p1_in = [[0u8; N]; 19];
    let mut p1_ctr = [0u64; 19];
    for m in 0..FORS_K {
        let off = WIRE_FORS_LEAVES_OFF + m * N;
        p1_in[m].copy_from_slice(&sig[off..off + N]);
        let leaf = u16::try_from(m * FORS_T + usize::from(subset.fors_idx[m])).expect("leaf < 8192");
        p1_ctr[m] = t_fors_leaf(coords.j, leaf);
    }
    for l in 0..HT_LAYERS {
        p1_in[FORS_K + l] = ckpts[l];
        p1_ctr[FORS_K + l] = t_h_wots(u8::try_from(l).expect("l < 3"), coords.gi[l], ctr_w[l]);
    }
    let mut p1_out = [[0u8; N]; 19];
    pub_eng.compress_many_16(&p1_in, &p1_ctr, &mut p1_out);

    let mut digits = [[0u8; WOTS_LEN]; HT_LAYERS];
    for l in 0..HT_LAYERS {
        let (d, sum) = decode_wots_digits(&p1_out[FORS_K + l]);
        if sum != WOTS_SIGMA {
            return false;
        }
        digits[l] = d;
    }

    let mut cur_fors = [[0u8; N]; FORS_K];
    cur_fors.copy_from_slice(&p1_out[..FORS_K]);

    // Phase 2+3: WOTS+C chains + 4-ary WOTS_OTK (4-chain streaming on ARM, wide SIMD on host).
    let ht_leaves = verify_wots_all(&pub_eng, &coords, &digits, sig);

    // Phase 4: 9 lockstep wave-major Merkle waves [20 x 7, 19, 16].
    let [cur_l0, cur_l1, cur_l2_lo, cur_l2_hi] =
        verify_merkle_waves(&pub_eng, &coords, &subset.fors_idx, &mut cur_fors, &ht_leaves, &ckpts[3], sig);

    // Phase 5: 4-ary h_commit (16 -> 4 -> 1).
    let computed_val0 = fold_h_commit(&pub_eng, coords.j, &cur_fors);

    // Phase 6: Constant-time 5-way checkpoint + root check!
    let mut diff = 0u8;
    for i in 0..N {
        diff |= computed_val0[i] ^ ckpts[0][i];
        diff |= cur_l0[i] ^ ckpts[1][i];
        diff |= cur_l1[i] ^ ckpts[2][i];
        diff |= cur_l2_lo[i] ^ ckpts[3][i];
        diff |= cur_l2_hi[i] ^ pk.root()[i];
    }
    diff == 0
}
