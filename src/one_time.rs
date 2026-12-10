#[cfg(feature = "std")]
use crate::params::bin_fold_wots;
#[cfg(feature = "std")]
use crate::params::{
    CKPT_COUNT, DOM_HT_ROOT, DOM_WOTS_CHAIN, DOM_WOTS_SK, FORS_A, FORS_K, H_L0, H_L1, H_L2, H_L3, H_LAYERS, HOST_TOP_SLOTS, HT_LAYERS, HtCoords, IMPRINT_LEN,
    L3_LEAVES, N, PublicKey, R_LEN, SecretKey, WIRE_CKPTS_OFF, WIRE_FORS_AUTH_OFF, WIRE_FORS_SK_OFF, WIRE_HT_AUTH_OFF, WIRE_HT_WOTS_OFF, WIRE_R_OFF, WOTS_LEN,
    WOTS_PAIRS, WOTS_STEPS, addr_ht_node, addr_simple, addr_wots, addr_wots_otk, hash_c2_single_32, heap_id, pack_c2, wots_digits,
};
#[cfg(not(feature = "std"))]
use crate::params::{DOM_WOTS_CHAIN, N, SecretKey, WOTS_LEN, WOTS_PAIRS, WOTS_STEPS, addr_wots, bin_fold_wots, wots_digits};
#[cfg(feature = "std")]
use blake3_servil_core::Mode;
use blake3_servil_core::throughput::TreeHasher;

/// Compute a single WOTS+ public key (`68` chains × 3 steps via `chain24_addr8`, then in-place `BinFold` `0xA`).
pub(crate) fn wots_pk_single(sk: &SecretKey, sk_th: &TreeHasher, pub_th: &TreeHasher, layer: u8, gkp: u64) -> [u8; N] {
    let mut pairs = [[0u8; 32]; WOTS_PAIRS];
    sk.wots_prf_single_key(sk_th, layer, gkp, &mut pairs);
    let (init, rem) = pairs.as_flattened().as_chunks::<N>();
    assert!(rem.is_empty());
    let mut base_addrs = [0u64; WOTS_LEN];
    for (c, dst) in base_addrs.iter_mut().enumerate() {
        *dst = addr_wots(DOM_WOTS_CHAIN, layer, gkp, u8::try_from(c).expect("c < 68"), 0);
    }
    let mut ends = [[0u8; N]; WOTS_LEN];
    pub_th.compress_chains_24_addr8_trunc16(init, &base_addrs, u32::from(WOTS_STEPS), &mut ends);
    bin_fold_wots(pub_th, layer, gkp, &mut ends)
}

/// Sign a single 16-byte message with WOTS+ on-core (`CompactSignet`), bucketing by `d in 1..=3`
/// through `chain24_addr8` and writing `68 × 16 = 1,088` bytes directly into `out_wots`.
pub(crate) fn wots_sign_single_into(sk: &SecretKey, sk_th: &TreeHasher, pub_th: &TreeHasher, layer: u8, gkp: u64, msg: &[u8; N], out_wots: &mut [u8]) {
    let digits = wots_digits(msg);
    let mut pairs = [[0u8; 32]; WOTS_PAIRS];
    sk.wots_prf_single_key(sk_th, layer, gkp, &mut pairs);
    let flat = pairs.as_flattened();

    let mut b_in = [[0u8; N]; WOTS_LEN];
    let mut b_addr = [0u64; WOTS_LEN];
    let mut b_idx = [0u8; WOTS_LEN];
    let mut b_out = [[0u8; N]; WOTS_LEN];

    // Copy d == 0 directly; bucket d == 1, 2, 3 into dense chain24_addr8 calls.
    for (c, &d) in digits.iter().enumerate() {
        if d == 0 {
            out_wots[c * N..(c + 1) * N].copy_from_slice(&flat[c * N..(c + 1) * N]);
        }
    }
    for steps in 1u8..=WOTS_STEPS {
        let mut n = 0usize;
        for (c, &d) in digits.iter().enumerate() {
            if d == steps {
                let c_u8 = u8::try_from(c).expect("c < 68");
                b_in[n].copy_from_slice(&flat[c * N..(c + 1) * N]);
                b_addr[n] = addr_wots(DOM_WOTS_CHAIN, layer, gkp, c_u8, 0);
                b_idx[n] = c_u8;
                n += 1;
            }
        }
        if n > 0 {
            pub_th.compress_chains_24_addr8_trunc16(&b_in[..n], &b_addr[..n], u32::from(steps), &mut b_out[..n]);
            for i in 0..n {
                let c = usize::from(b_idx[i]);
                out_wots[c * N..(c + 1) * N].copy_from_slice(&b_out[i]);
            }
        }
    }
}

/// Host `64 KiB` top-layer (`L3`, `H = 12`, `4,096` leaves) internal Merkle cache storing
/// binary-heap slots `0..4096` (slots `2..4096` hold `h = 1..=11`; slot `0` and `1` unused;
/// `root32` stored separately). Fits inside L1/L2 cache!
#[cfg(feature = "std")]
#[derive(Clone)]
pub(crate) struct TopCache {
    nodes: std::vec::Vec<[u8; N]>,
    root32: [u8; 32],
}

#[cfg(feature = "std")]
impl TopCache {
    #[inline]
    pub(crate) fn root32(&self) -> [u8; 32] {
        self.root32
    }

    #[inline]
    pub(crate) fn slot(&self, hid: usize) -> [u8; N] {
        self.nodes[hid]
    }
}

/// Generate `TILE` (`<= 32`) consecutive WOTS+ leaf public keys simultaneously using:
/// - `TILE * 34` `Packed<8>` secret pairs (`hash_many`)
/// - `TILE * 68` fused 3-step `chain24_addr8` chains (e.g. `2,176` lanes = `68 × x32` / `136 × SME2`!)
/// - Simultaneous `BinFold` across all `TILE` keys (`1,088 -> 544 -> 256 -> 128 -> 64 -> 32 -> 32` `Packed<40>`!)
#[cfg(feature = "std")]
const WOTS_TILE: usize = 32;

#[cfg(feature = "std")]
struct WotsTileScratch {
    prf_addrs: std::vec::Vec<[u8; 8]>,
    prf_pairs: std::vec::Vec<[u8; 32]>,
    ch_addrs: std::vec::Vec<u64>,
    ch_ends: std::vec::Vec<[u8; N]>,
    fold_in: std::vec::Vec<[u8; 40]>,
    fold_out: std::vec::Vec<[u8; N]>,
}

#[cfg(feature = "std")]
impl WotsTileScratch {
    fn new() -> Self {
        Self {
            prf_addrs: std::vec![[0u8; 8]; WOTS_TILE * WOTS_PAIRS],
            prf_pairs: std::vec![[0u8; 32]; WOTS_TILE * WOTS_PAIRS],
            ch_addrs: std::vec![0u64; WOTS_TILE * WOTS_LEN],
            ch_ends: std::vec![[0u8; N]; WOTS_TILE * WOTS_LEN],
            fold_in: std::vec![[0u8; 40]; WOTS_TILE * 34],
            fold_out: std::vec![[0u8; N]; WOTS_TILE * 34],
        }
    }
}

#[cfg(feature = "std")]
fn gen_wots_leaves_tiled(
    sk: &SecretKey,
    (sk_th, pub_th): (&TreeHasher, &TreeHasher),
    sc: &mut WotsTileScratch,
    layer: u8,
    gkp_start: u64,
    out_leaves: &mut [[u8; N]],
) {
    let mut done = 0usize;
    while done < out_leaves.len() {
        let take = (out_leaves.len() - done).min(WOTS_TILE);
        let n_pairs = take * WOTS_PAIRS;
        let n_chains = take * WOTS_LEN;

        // 1. Packed<8> WOTS_SK pairs (`0x8`), laid out directly as contiguous 16 B secrets!
        let mut pi = 0usize;
        for k in 0..take {
            let gkp = gkp_start + u64::try_from(done + k).expect("fits u64");
            for p in 0..WOTS_PAIRS {
                sc.prf_addrs[pi] = addr_wots(DOM_WOTS_SK, layer, gkp, u8::try_from(p).expect("p < 34"), 0).to_le_bytes();
                pi += 1;
            }
        }
        sk.wots_prf_addrs_bulk(sk_th, &sc.prf_addrs[..n_pairs], &mut sc.prf_pairs[..n_pairs]);

        // 2. Zero-copy fused 3-step `chain24_addr8` directly from `sc.prf_pairs`!
        let mut ci = 0usize;
        for k in 0..take {
            let gkp = gkp_start + u64::try_from(done + k).expect("fits u64");
            for c in 0..WOTS_LEN {
                sc.ch_addrs[ci] = addr_wots(DOM_WOTS_CHAIN, layer, gkp, u8::try_from(c).expect("c < 68"), 0);
                ci += 1;
            }
        }
        let (ch_init, rem) = sc.prf_pairs[..n_pairs].as_flattened().as_chunks::<N>();
        assert!(rem.is_empty());
        pub_th.compress_chains_24_addr8_trunc16(ch_init, &sc.ch_addrs[..n_chains], u32::from(WOTS_STEPS), &mut sc.ch_ends[..n_chains]);

        // 3. Simultaneous BinFold (`0xA`) across all `take` WOTS pubkeys (68->34->17->9->5->3->2->1).
        let mut m = WOTS_LEN;
        let mut lv = 0u8;
        while m > 1 {
            let pairs = m / 2;
            let mut fi = 0usize;
            for k in 0..take {
                let gkp = gkp_start + u64::try_from(done + k).expect("fits u64");
                let base = k * WOTS_LEN;
                for grp in 0..pairs {
                    pack_c2(
                        &mut sc.fold_in[fi],
                        &sc.ch_ends[base + 2 * grp],
                        &sc.ch_ends[base + 2 * grp + 1],
                        addr_wots_otk(layer, gkp, lv, u8::try_from(grp).expect("grp < 34")),
                    );
                    fi += 1;
                }
            }
            pub_th.hash_many_trunc16(&sc.fold_in[..fi], &mut sc.fold_out[..fi]);
            let mut fo = 0usize;
            for k in 0..take {
                let base = k * WOTS_LEN;
                sc.ch_ends[base..base + pairs].copy_from_slice(&sc.fold_out[fo..fo + pairs]);
                fo += pairs;
                if (m & 1) != 0 {
                    sc.ch_ends[base + pairs] = sc.ch_ends[base + m - 1];
                }
            }
            m = pairs + (m & 1);
            lv += 1;
        }

        for k in 0..take {
            out_leaves[done + k] = sc.ch_ends[k * WOTS_LEN];
        }
        done += take;
    }
    // Scrub raw WOTS+ secret pairs before returning scratch to thread-local storage.
    sc.prf_pairs.fill([0u8; 32]);
    core::hint::black_box(&sc.prf_pairs);
}

#[cfg(feature = "std")]
std::thread_local! {
    static WOTS_SCRATCH: core::cell::RefCell<Option<std::boxed::Box<WotsTileScratch>>> = const { core::cell::RefCell::new(None) };
}

#[cfg(feature = "std")]
fn with_wots_scratch<R>(f: impl FnOnce(&mut WotsTileScratch) -> R) -> R {
    WOTS_SCRATCH.with(|cell| {
        if let Ok(mut guard) = cell.try_borrow_mut() {
            let sc = guard.get_or_insert_with(|| std::boxed::Box::new(WotsTileScratch::new()));
            f(sc)
        } else {
            let mut fallback = WotsTileScratch::new();
            f(&mut fallback)
        }
    })
}

/// Build the `64 KiB` host top-layer (`L3`, `H = 12`, `4,096` leaves) internal Merkle cache.
#[cfg(feature = "std")]
pub(crate) fn build_top_cache(sk: &SecretKey, pk_seed: &[u8; 32]) -> TopCache {
    with_wots_scratch(|sc| {
        let sk_th = sk.sk_bulk();
        let pub_th = TreeHasher::new(Mode::Keyed(pk_seed));

        let mut leaves = std::vec![[0u8; N]; L3_LEAVES];
        gen_wots_leaves_tiled(sk, (&sk_th, &pub_th), sc, 3, 0, &mut leaves);

        let mut nodes = std::vec![[0u8; N]; HOST_TOP_SLOTS];
        let mut c2_in = std::vec![[0u8; 40]; L3_LEAVES / 2];

        // Level h = 1 (`2,048` internal nodes stored in heap slots `2048..4096`).
        for (u, slot) in c2_in.iter_mut().enumerate() {
            let hid = heap_id(H_L3, 1, u);
            pack_c2(slot, &leaves[2 * u], &leaves[2 * u + 1], addr_ht_node(3, 0, hid));
        }
        pub_th.hash_many_trunc16(c2_in.as_slice(), &mut nodes[(L3_LEAVES / 2)..L3_LEAVES]);

        // Levels h = 2..=11 (`1024 -> 512 -> ... -> 2`, heap slots `2..2048`), zero-copy via `split_at_mut`!
        for h in 2..H_L3 {
            let cnt = 1usize << (H_L3 - h);
            let (dst_part, src_part) = nodes.split_at_mut(2 * cnt);
            for (u, slot) in c2_in.iter_mut().enumerate().take(cnt) {
                let hid = heap_id(H_L3, h, u);
                pack_c2(slot, &src_part[2 * u], &src_part[2 * u + 1], addr_ht_node(3, 0, hid));
            }
            pub_th.hash_many_trunc16(&c2_in[..cnt], &mut dst_part[cnt..2 * cnt]);
        }

        // Final top-tree root merge (`0xC HT_ROOT`, 32 B).
        let root32 = hash_c2_single_32(&pub_th, &nodes[2], &nodes[3], addr_simple(DOM_HT_ROOT));
        TopCache { nodes, root32 }
    })
}

/// Build an internal HT subtree (`layer in 0..3`, `hl in {7, 7, 8}`) via wide-SIMD `Packed<40>`,
/// returning `(root, auth_path[0..hl])`.
#[cfg(feature = "std")]
fn build_subtree_and_auth(
    sk: &SecretKey,
    (sk_th, pub_th): (&TreeHasher, &TreeHasher),
    sc: &mut WotsTileScratch,
    layer: u8,
    tree: u64,
    (hl, target_idx): (usize, usize),
    auth_out: &mut [[u8; N]],
) -> [u8; N] {
    let n_leaves = 1usize << hl; // 128 or 256
    let gkp_start = tree << hl;
    let mut cur = [[0u8; N]; 256];
    let mut nxt = [[0u8; N]; 128];
    let mut c2_in = [[0u8; 40]; 128];

    gen_wots_leaves_tiled(sk, (sk_th, pub_th), sc, layer, gkp_start, &mut cur[..n_leaves]);

    let mut pos = target_idx;
    let mut count = n_leaves;
    for h in 1..=hl {
        auth_out[h - 1] = cur[pos ^ 1];
        let parent_cnt = count >> 1;
        for u in 0..parent_cnt {
            let hid = heap_id(hl, h, u);
            pack_c2(&mut c2_in[u], &cur[2 * u], &cur[2 * u + 1], addr_ht_node(layer, tree, hid));
        }
        pub_th.hash_many_trunc16(&c2_in[..parent_cnt], &mut nxt[..parent_cnt]);
        cur[..parent_cnt].copy_from_slice(&nxt[..parent_cnt]);
        count = parent_cnt;
        pos >>= 1;
    }
    cur[0]
}

#[cfg(feature = "std")]
pub(crate) struct HtSigHost {
    pub(crate) ckpts: [[u8; N]; CKPT_COUNT],
    pub(crate) wots: [[[u8; N]; WOTS_LEN]; HT_LAYERS],
    pub(crate) ht_auth_l0: [[u8; N]; H_L0],
    pub(crate) ht_auth_l1: [[u8; N]; H_L1],
    pub(crate) ht_auth_l2: [[u8; N]; H_L2],
    pub(crate) ht_auth_l3: [[u8; N]; H_L3],
}

/// Host wide-SIMD hypertree signing across all 4 layers `[7, 7, 8, 12]`:
/// - Computes L0 (`128`), L1 (`128`), L2 (`256`) subtrees + 1 single L3 sibling leaf
/// - Reads L3 auth levels `h = 1..=11` directly from the `64 KiB` L2-hot `TopCache`
/// - Signs ALL 4 WOTS+ signatures (`272` chains) together in ONE `Packed<8>` call + 3 dense
///   bucketed `chain24_addr8` calls!
#[cfg(feature = "std")]
pub(crate) fn sign_hypertree_host(sk: &SecretKey, pk: &PublicKey, top_cache: &TopCache, coords: HtCoords, fors_root: &[u8; N]) -> HtSigHost {
    with_wots_scratch(|sc| sign_hypertree_host_with(sk, pk, top_cache, coords, fors_root, sc))
}

#[cfg(feature = "std")]
fn sign_hypertree_host_with(
    sk: &SecretKey,
    pk: &PublicKey,
    top_cache: &TopCache,
    coords: HtCoords,
    fors_root: &[u8; N],
    sc: &mut WotsTileScratch,
) -> HtSigHost {
    let sk_th = sk.sk_bulk();
    let pub_th = pk.pub_bulk();

    let mut ht_auth_l0 = [[0u8; N]; H_L0];
    let mut ht_auth_l1 = [[0u8; N]; H_L1];
    let mut ht_auth_l2 = [[0u8; N]; H_L2];
    let mut ht_auth_l3 = [[0u8; N]; H_L3];

    let root0 = build_subtree_and_auth(sk, (&sk_th, &pub_th), sc, 0, coords.tree[0], (H_L0, usize::from(coords.idx[0])), &mut ht_auth_l0);
    let root1 = build_subtree_and_auth(sk, (&sk_th, &pub_th), sc, 1, coords.tree[1], (H_L1, usize::from(coords.idx[1])), &mut ht_auth_l1);
    let root2 = build_subtree_and_auth(sk, (&sk_th, &pub_th), sc, 2, coords.tree[2], (H_L2, usize::from(coords.idx[2])), &mut ht_auth_l2);

    // Layer 3: only compute the single h = 0 sibling leaf; read h = 1..=11 from the 64 KiB cache!
    let idx3 = usize::from(coords.idx[3]);
    let sib0_gkp = u64::try_from(idx3 ^ 1).expect("idx3 < 4096");
    ht_auth_l3[0] = wots_pk_single(sk, &sk_th, &pub_th, 3, sib0_gkp);
    let mut pos = (1usize << H_L3) + idx3;
    for slot in &mut ht_auth_l3[1..H_L3] {
        pos >>= 1;
        *slot = top_cache.slot(pos ^ 1);
    }

    let ckpts = [*fors_root, root0, root1, root2];

    // Sign all 4 WOTS+ signatures simultaneously (`136` Packed<8> pairs + 3 bucketed `chain24_addr8` calls!).
    let mut prf_addrs = [[0u8; 8]; HT_LAYERS * WOTS_PAIRS];
    let mut prf_pairs = [[0u8; 32]; HT_LAYERS * WOTS_PAIRS];
    let mut pi = 0usize;
    for l in 0..HT_LAYERS {
        let l_u8 = u8::try_from(l).expect("l < 4");
        for p in 0..WOTS_PAIRS {
            prf_addrs[pi] = addr_wots(DOM_WOTS_SK, l_u8, coords.gkp[l], u8::try_from(p).expect("p < 34"), 0).to_le_bytes();
            pi += 1;
        }
    }
    sk.wots_prf_addrs_bulk(&sk_th, &prf_addrs, &mut prf_pairs);

    let mut wots = [[[0u8; N]; WOTS_LEN]; HT_LAYERS];
    let mut all_digits = [[0u8; WOTS_LEN]; HT_LAYERS];
    for l in 0..HT_LAYERS {
        all_digits[l] = wots_digits(&ckpts[l]);
        let flat = prf_pairs[l * WOTS_PAIRS..(l + 1) * WOTS_PAIRS].as_flattened();
        for c in 0..WOTS_LEN {
            if all_digits[l][c] == 0 {
                wots[l][c].copy_from_slice(&flat[c * N..(c + 1) * N]);
            }
        }
    }

    let mut b_in = [[0u8; N]; HT_LAYERS * WOTS_LEN];
    let mut b_addr = [0u64; HT_LAYERS * WOTS_LEN];
    let mut b_dst = [0u16; HT_LAYERS * WOTS_LEN];
    let mut b_out = [[0u8; N]; HT_LAYERS * WOTS_LEN];

    for steps in 1u8..=WOTS_STEPS {
        let mut n = 0usize;
        for l in 0..HT_LAYERS {
            let l_u8 = u8::try_from(l).expect("l < 4");
            let flat = prf_pairs[l * WOTS_PAIRS..(l + 1) * WOTS_PAIRS].as_flattened();
            for c in 0..WOTS_LEN {
                if all_digits[l][c] == steps {
                    b_in[n].copy_from_slice(&flat[c * N..(c + 1) * N]);
                    b_addr[n] = addr_wots(DOM_WOTS_CHAIN, l_u8, coords.gkp[l], u8::try_from(c).expect("c < 68"), 0);
                    b_dst[n] = u16::try_from((l << 8) | c).expect("fits u16");
                    n += 1;
                }
            }
        }
        if n > 0 {
            pub_th.compress_chains_24_addr8_trunc16(&b_in[..n], &b_addr[..n], u32::from(steps), &mut b_out[..n]);
            for i in 0..n {
                let tag = usize::from(b_dst[i]);
                wots[tag >> 8][tag & 0xFF] = b_out[i];
            }
        }
    }

    HtSigHost { ckpts, wots, ht_auth_l0, ht_auth_l1, ht_auth_l2, ht_auth_l3 }
}

/// Pack all signature sections into the frozen interleaved `7,632 B` wire layout (`93f0411`).
#[cfg(feature = "std")]
pub(crate) fn pack_wire(r: &[u8; R_LEN], fors_sk: &[[u8; N]; FORS_K], fors_auth: &[[[u8; N]; FORS_K]; FORS_A], ht: &HtSigHost, out: &mut [u8; IMPRINT_LEN]) {
    out[WIRE_R_OFF..WIRE_R_OFF + R_LEN].copy_from_slice(r);
    out[WIRE_CKPTS_OFF..WIRE_CKPTS_OFF + CKPT_COUNT * N].copy_from_slice(ht.ckpts.as_flattened());
    out[WIRE_FORS_SK_OFF..WIRE_FORS_SK_OFF + FORS_K * N].copy_from_slice(fors_sk.as_flattened());
    for (h, wave) in fors_auth.iter().enumerate() {
        let off = WIRE_FORS_AUTH_OFF + h * FORS_K * N;
        out[off..off + FORS_K * N].copy_from_slice(wave.as_flattened());
    }
    let auths: [&[[u8; N]]; HT_LAYERS] = [&ht.ht_auth_l0, &ht.ht_auth_l1, &ht.ht_auth_l2, &ht.ht_auth_l3];
    for l in 0..HT_LAYERS {
        let w_off = WIRE_HT_WOTS_OFF[l];
        out[w_off..w_off + WOTS_LEN * N].copy_from_slice(ht.wots[l].as_flattened());
        let a_off = WIRE_HT_AUTH_OFF[l];
        out[a_off..a_off + H_LAYERS[l] * N].copy_from_slice(auths[l].as_flattened());
    }
}
