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
    WIRE_SALT_OFF, WIRE_WOTS_OFF, WOTS_LAYER_LEN, WOTS_LEN, WOTS_PAIRS, WOTS_SIGMA, WOTS_STEPS,
    t_fors_leaf, t_fors_node, t_h_subset, t_h_wots, t_ht_node, t_wots_chain, t_wots_otk,
};
#[cfg(feature = "std")]
use crate::params::{HOST_TOP_SLOTS, L2_LEAVES, top_heap_slot};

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

    #[cfg(not(feature = "std"))]
    {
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
    }

    #[cfg(feature = "std")]
    {
        let mut prf = [[0u8; 32]; WOTS_PAIRS];
        sk.wots_prf_range(Dispatch::OnCore, layer, gi, 0, &mut prf);
        for p in 0..WOTS_PAIRS {
            sig_out[2 * p].copy_from_slice(&prf[p][..N]);
            sig_out[2 * p + 1].copy_from_slice(&prf[p][N..]);
        }
        let mut in_buf = [[0u8; N]; WOTS_LEN];
        let mut ctr_buf = [0u64; WOTS_LEN];
        let mut idx_buf = [0usize; WOTS_LEN];
        let mut out_buf = [[0u8; N]; WOTS_LEN];
        for step in 0..WOTS_STEPS {
            let max_d = (WOTS_STEPS - 1) - step;
            let mut count = 0usize;
            for c in 0..WOTS_LEN {
                if digits[c] <= max_d {
                    in_buf[count] = sig_out[c];
                    ctr_buf[count] = t_wots_chain(layer, gi, u8::try_from(c).expect("c < 64"), step);
                    idx_buf[count] = c;
                    count += 1;
                }
            }
            if count > 0 {
                pub_eng.compress_many_16(&in_buf[..count], &ctr_buf[..count], &mut out_buf[..count]);
                for k in 0..count {
                    sig_out[idx_buf[k]] = out_buf[k];
                }
            }
        }
    }
    ctr_w
}

/// Host 128-leaf L1D-hot WOTS leaf tile generator (`128` leaves = `4,096` PRF + `8,192` x 3 chains +
/// `2,688` 4-ary OTK compressions).
#[cfg(feature = "std")]
struct HostTileScratch {
    prf: std::vec::Vec<[u8; 32]>,    // 128 * 32 = 4,096 pairs (128 KiB)
    chains: std::vec::Vec<[u8; N]>,  // 128 * 64 = 8,192 elems (128 KiB)
    chains2: std::vec::Vec<[u8; N]>, // 128 * 64 = 8,192 elems (128 KiB)
    ctrs: std::vec::Vec<u64>,        // 8,192 counters (64 KiB)
    blk64: std::vec::Vec<[u8; 64]>,  // 2,048 64 B blocks (128 KiB)
    otk_mid: std::vec::Vec<[u8; N]>, // 2,048 elems (32 KiB)
    pairs32: std::vec::Vec<[u8; 32]>,// 128 pairs (4 KiB)
}

#[cfg(feature = "std")]
std::thread_local! {
    static HOST_TILE_SCRATCH: core::cell::RefCell<Option<HostTileScratch>> = const { core::cell::RefCell::new(None) };
}

#[cfg(feature = "std")]
impl HostTileScratch {
    const TILE_LEAVES: usize = 64;

    fn new() -> Self {
        let leaves = Self::TILE_LEAVES;
        Self {
            prf: std::vec![[0u8; 32]; leaves * WOTS_PAIRS],
            chains: std::vec![[0u8; N]; leaves * WOTS_LEN],
            chains2: std::vec![[0u8; N]; leaves * WOTS_LEN],
            ctrs: std::vec![0u64; leaves * WOTS_LEN],
            blk64: std::vec![[0u8; 64]; leaves * 16],
            otk_mid: std::vec![[0u8; N]; leaves * 16],
            pairs32: std::vec![[0u8; 32]; 256],
        }
    }

    /// Compute `count` (`<= 64`) contiguous WOTS public-key leaves starting at `(layer, gi_start)`.
    fn build_leaves(&mut self, sk: &SecretKey, bulk: &HashEngine, layer: u8, gi_start: u32, count: usize, out: &mut [[u8; N]]) {
        assert!(count <= Self::TILE_LEAVES && out.len() == count);
        let total_pairs = count * WOTS_PAIRS;
        let total_chains = count * WOTS_LEN;

        // 1. 0 B WOTS_PRF across all `count` keys in one contiguous counter sweep.
        sk.wots_prf_range(Dispatch::Bulk, layer, gi_start, 0, &mut self.prf[..total_pairs]);
        for p in 0..total_pairs {
            self.chains[2 * p].copy_from_slice(&self.prf[p][..N]);
            self.chains[2 * p + 1].copy_from_slice(&self.prf[p][N..]);
        }

        // 2. 3-step 16 B WOTS chains across all `count * 64` lanes (ping-pong buffers + fast c += 1).
        for k in 0..count {
            let gi = gi_start + u32::try_from(k).expect("k < 64");
            let base = k * WOTS_LEN;
            for c in 0..WOTS_LEN {
                self.ctrs[base + c] = t_wots_chain(layer, gi, u8::try_from(c).expect("c < 64"), 0);
            }
        }
        for step in 0..WOTS_STEPS {
            if step % 2 == 0 {
                bulk.compress_many_16(&self.chains[..total_chains], &self.ctrs[..total_chains], &mut self.chains2[..total_chains]);
            } else {
                bulk.compress_many_16(&self.chains2[..total_chains], &self.ctrs[..total_chains], &mut self.chains[..total_chains]);
            }
            if step + 1 < WOTS_STEPS {
                for ctr in &mut self.ctrs[..total_chains] {
                    *ctr += 1;
                }
            }
        }
        // After 3 steps (step = 0 -> chains2, step = 1 -> chains, step = 2 -> chains2), result sits in `self.chains2`.
        // 3. 4-ary WOTS_OTK: lvl 0 (16*count), lvl 1 (4*count), lvl 2 (count).
        let n0 = count * 16;
        for k in 0..count {
            let gi = gi_start + u32::try_from(k).expect("k < 128");
            for q in 0..16 {
                let dst = k * 16 + q;
                let src = k * WOTS_LEN + q * 4;
                self.blk64[dst][0..16].copy_from_slice(&self.chains2[src]);
                self.blk64[dst][16..32].copy_from_slice(&self.chains2[src + 1]);
                self.blk64[dst][32..48].copy_from_slice(&self.chains2[src + 2]);
                self.blk64[dst][48..64].copy_from_slice(&self.chains2[src + 3]);
                self.ctrs[dst] = t_wots_otk(layer, gi, 0, u8::try_from(q).expect("q < 16"));
            }
        }
        bulk.compress_many_64(&self.blk64[..n0], &self.ctrs[..n0], &mut self.otk_mid[..n0]);

        let n1 = count * 4;
        for k in 0..count {
            let gi = gi_start + u32::try_from(k).expect("k < 128");
            for q in 0..4 {
                let dst = k * 4 + q;
                let src = k * 16 + q * 4;
                self.blk64[dst][0..16].copy_from_slice(&self.otk_mid[src]);
                self.blk64[dst][16..32].copy_from_slice(&self.otk_mid[src + 1]);
                self.blk64[dst][32..48].copy_from_slice(&self.otk_mid[src + 2]);
                self.blk64[dst][48..64].copy_from_slice(&self.otk_mid[src + 3]);
                self.ctrs[dst] = t_wots_otk(layer, gi, 1, u8::try_from(q).expect("q < 4"));
            }
        }
        bulk.compress_many_64(&self.blk64[..n1], &self.ctrs[..n1], &mut self.chains[..n1]);

        for k in 0..count {
            let gi = gi_start + u32::try_from(k).expect("k < 128");
            let src = k * 4;
            self.blk64[k][0..16].copy_from_slice(&self.chains[src]);
            self.blk64[k][16..32].copy_from_slice(&self.chains[src + 1]);
            self.blk64[k][32..48].copy_from_slice(&self.chains[src + 2]);
            self.blk64[k][48..64].copy_from_slice(&self.chains[src + 3]);
            self.ctrs[k] = t_wots_otk(layer, gi, 2, 0);
        }
        bulk.compress_many_64(&self.blk64[..count], &self.ctrs[..count], out);
    }

    /// Fold one binary Merkle level `cur[0..2*pairs] -> next[0..pairs]` for `(layer, tree, h, u_base)`.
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
        for i in 0..pairs {
            self.pairs32[i][..N].copy_from_slice(&cur[2 * i]);
            self.pairs32[i][N..].copy_from_slice(&cur[2 * i + 1]);
            self.ctrs[i] = t_ht_node(layer, tree, h, u16::try_from(u_base + i).expect("u < 32768"));
        }
        let eng = if pairs >= 32 { bulk } else { on_core };
        eng.compress_many_32(&self.pairs32[..pairs], &self.ctrs[..pairs], next);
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

    // 1,024 tiles x 64 leaves = 65,536 leaves -> fills heights h = 1..=6 directly in `nodes`.
    let tiles = L2_LEAVES / HostTileScratch::TILE_LEAVES;
    for tile in 0..tiles {
        let gi_start = u32::try_from(tile * HostTileScratch::TILE_LEAVES).expect("gi < 65536");
        scratch.build_leaves(sk, &bulk, 2, gi_start, HostTileScratch::TILE_LEAVES, &mut cur);

        let mut width = HostTileScratch::TILE_LEAVES;
        for h in 1..=6 {
            let pairs = width / 2;
            let u_base = tile * pairs;
            scratch.fold_ht_level(&bulk, &on_core, 2, 0, u8::try_from(h).expect("h <= 6"), u_base, &cur[..width], &mut nxt[..pairs]);
            let dst_base = top_heap_slot(h, u_base);
            nodes[dst_base..dst_base + pairs].copy_from_slice(&nxt[..pairs]);
            cur[..pairs].copy_from_slice(&nxt[..pairs]);
            width = pairs;
        }
    }

    // Fold remaining top heights h = 7..=16 (1,023 total compressions across 1,024 -> 1 nodes).
    let mut pairs_buf = [[0u8; 32]; 256];
    let mut ctrs_buf = [0u64; 256];
    let mut out_buf = [[0u8; N]; 256];
    for h in 7..=H_L2 {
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

/// Build an entire L0 (128 leaves) or L1 (256 leaves) subtree on host (zero per-call heap allocation).
#[cfg(feature = "std")]
fn build_low_tree_host<const H: usize>(
    scratch: &mut HostTileScratch,
    sk: &SecretKey,
    bulk: &HashEngine,
    on_core: &HashEngine,
    layer: u8,
    tree: u32,
    target_leaf: usize,
) -> ([u8; N], [[u8; N]; H]) {
    let total_leaves = 1usize << H;
    let gi_base = tree << H;
    let mut cur = [[0u8; N]; 256];
    let mut nxt = [[0u8; N]; 128];

    let mut off = 0usize;
    while off < total_leaves {
        let take = (total_leaves - off).min(HostTileScratch::TILE_LEAVES);
        scratch.build_leaves(sk, bulk, layer, gi_base + u32::try_from(off).expect("off < 256"), take, &mut cur[off..off + take]);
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
    (cur[0], sibs)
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

    // L0 (height 7, 128 leaves): signs val0 -> root_l0 + 7 siblings.
    let (root_l0, sibs_l0) = build_low_tree_host::<H_L0>(scratch, sk, &bulk, &on_core, 0, coords.tree[0], usize::from(coords.leaf[0]));
    // L1 (height 8, 256 leaves): signs root_l0 -> root_l1 + 8 siblings.
    let (root_l1, sibs_l1) = build_low_tree_host::<H_L1>(scratch, sk, &bulk, &on_core, 1, coords.tree[1], usize::from(coords.leaf[1]));

    // L2 (height 16, cached h = 1..=16): recompute only the single h = 0 sibling leaf!
    let leaf2 = usize::from(coords.leaf[2]);
    let mut sibs_l2 = [[0u8; N]; H_L2];
    sibs_l2[0] = wots_pk_single(sk, &on_core, 2, u32::try_from(leaf2 ^ 1).expect("leaf < 65536"));
    for (h, slot) in sibs_l2.iter_mut().enumerate().skip(1) {
        *slot = top_cache.node(h, (leaf2 >> h) ^ 1);
    }
    let top_mid = top_cache.node(TOP_LOW_H, leaf2 >> TOP_LOW_H);

    // WOTS+C signatures for L0, L1, L2 (normative smallest valid ctr_w < 2^21).
    let mut wots = [[[0u8; N]; WOTS_LEN]; HT_LAYERS];
    let ctr_w0 = wots_sign_single(sk, &on_core, 0, coords.gi[0], val0, &mut wots[0]);
    let ctr_w1 = wots_sign_single(sk, &on_core, 1, coords.gi[1], &root_l0, &mut wots[1]);
    let ctr_w2 = wots_sign_single(sk, &on_core, 2, coords.gi[2], &root_l1, &mut wots[2]);

    let ckpts = [*val0, root_l0, root_l1, top_mid];
    HtSignOutput { ctr_w: [ctr_w0, ctr_w1, ctr_w2], ckpts, wots, sibs_l0, sibs_l1, sibs_l2 }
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
    let mut chains = [[0u8; N]; HT_LAYERS * WOTS_LEN];
    for (idx, slot) in chains.iter_mut().enumerate() {
        let off = WIRE_WOTS_OFF + idx * N;
        slot.copy_from_slice(&sig[off..off + N]);
    }
    let mut w_in = [[0u8; N]; 64];
    let mut w_ctr = [0u64; 64];
    let mut w_dst = [0usize; 64];
    let mut w_out = [[0u8; N]; 64];
    for step in 0..WOTS_STEPS {
        let min_d = WOTS_STEPS - step;
        let mut count = 0usize;
        for (l, l_digits) in digits.iter().enumerate() {
            let l_u8 = u8::try_from(l).expect("l < 3");
            let gi = coords.gi[l];
            for (c, &d) in l_digits.iter().enumerate() {
                if d >= min_d {
                    let flat = l * WOTS_LEN + c;
                    w_in[count] = chains[flat];
                    w_ctr[count] = t_wots_chain(l_u8, gi, u8::try_from(c).expect("c < 64"), step);
                    w_dst[count] = flat;
                    count += 1;
                    if count == 64 {
                        pub_eng.compress_many_16(&w_in, &w_ctr, &mut w_out);
                        for k in 0..64 {
                            chains[w_dst[k]] = w_out[k];
                        }
                        count = 0;
                    }
                }
            }
        }
        if count > 0 {
            pub_eng.compress_many_16(&w_in[..count], &w_ctr[..count], &mut w_out[..count]);
            for k in 0..count {
                chains[w_dst[k]] = w_out[k];
            }
        }
    }

    let mut otk_blk = [[0u8; 64]; 48];
    let mut otk_ctr = [0u64; 48];
    let mut otk_mid48 = [[0u8; N]; 48];
    for l in 0..HT_LAYERS {
        let l_u8 = u8::try_from(l).expect("l < 3");
        let gi = coords.gi[l];
        for q in 0..16 {
            let dst = l * 16 + q;
            let src = l * WOTS_LEN + q * 4;
            otk_blk[dst][0..16].copy_from_slice(&chains[src]);
            otk_blk[dst][16..32].copy_from_slice(&chains[src + 1]);
            otk_blk[dst][32..48].copy_from_slice(&chains[src + 2]);
            otk_blk[dst][48..64].copy_from_slice(&chains[src + 3]);
            otk_ctr[dst] = t_wots_otk(l_u8, gi, 0, u8::try_from(q).expect("q < 16"));
        }
    }
    pub_eng.compress_many_64(&otk_blk, &otk_ctr, &mut otk_mid48);

    let mut otk_mid12 = [[0u8; N]; 12];
    for l in 0..HT_LAYERS {
        let l_u8 = u8::try_from(l).expect("l < 3");
        let gi = coords.gi[l];
        for q in 0..4 {
            let dst = l * 4 + q;
            let src = l * 16 + q * 4;
            otk_blk[dst][0..16].copy_from_slice(&otk_mid48[src]);
            otk_blk[dst][16..32].copy_from_slice(&otk_mid48[src + 1]);
            otk_blk[dst][32..48].copy_from_slice(&otk_mid48[src + 2]);
            otk_blk[dst][48..64].copy_from_slice(&otk_mid48[src + 3]);
            otk_ctr[dst] = t_wots_otk(l_u8, gi, 1, u8::try_from(q).expect("q < 4"));
        }
    }
    pub_eng.compress_many_64(&otk_blk[..12], &otk_ctr[..12], &mut otk_mid12);

    let mut ht_leaves = [[0u8; N]; HT_LAYERS];
    for l in 0..HT_LAYERS {
        let l_u8 = u8::try_from(l).expect("l < 3");
        let gi = coords.gi[l];
        let src = l * 4;
        otk_blk[l][0..16].copy_from_slice(&otk_mid12[src]);
        otk_blk[l][16..32].copy_from_slice(&otk_mid12[src + 1]);
        otk_blk[l][32..48].copy_from_slice(&otk_mid12[src + 2]);
        otk_blk[l][48..64].copy_from_slice(&otk_mid12[src + 3]);
        otk_ctr[l] = t_wots_otk(l_u8, gi, 2, 0);
    }
    pub_eng.compress_many_64(&otk_blk[..HT_LAYERS], &otk_ctr[..HT_LAYERS], &mut ht_leaves);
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
