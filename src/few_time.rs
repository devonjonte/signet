use crate::coding::extract_fors_indices;
use crate::engine::HashEngine;
#[cfg(feature = "std")]
use crate::engine::{BULK_BATCH_MIN, Dispatch};
#[cfg(feature = "std")]
use crate::one_time::{ForsViews, WotsTileScratch};
use crate::params::{BottomAddr, DomainTag, FORS_A, FORS_K, FORS_LAYER_BYTE, FORS_SECTION_LEN, FORS_STRIP_LEN, N, domain_prefix12};
#[cfg(feature = "std")]
use crate::params::{FORS_T, PublicKey, SecretKey};

#[cfg(feature = "std")]
const COMMIT_LEAVES: usize = FORS_K;
/// Process `FORS_BATCH_TREES = 4` FORS trees (`4,096` leaves) per contiguous SIMD wave inside
/// the existing `478.8 KiB` `WotsTileScratch` arena (`304 KiB` working set, 0 extra bytes!),
/// cutting `fors_sign` SME2/AVX-512 calls `4x` (`96 -> 24`) and handing off the `16 * 64 = 1,024`-node
/// frontier at height `4` to a single cross-tree lockstep sweep (`512 -> 256 -> 128 -> 64 -> 32 -> 16`).
#[cfg(feature = "std")]
pub(crate) const FORS_BATCH_TREES: usize = 4;
#[cfg(feature = "std")]
pub(crate) const FORS_BATCH_LEAVES: usize = FORS_BATCH_TREES * FORS_T;
#[cfg(feature = "std")]
pub(crate) const FORS_TREE_PAIRS: usize = FORS_BATCH_LEAVES / 2;
#[cfg(feature = "std")]
pub(crate) const FORS_SPLIT_HEIGHT: usize = 4;
#[cfg(feature = "std")]
pub(crate) const FORS_FRONTIER_WIDTH: usize = FORS_T >> FORS_SPLIT_HEIGHT;

#[cfg(feature = "std")]
const _: () = {
    assert!(COMMIT_LEAVES == 16 && FORS_K == 16 && FORS_K.is_multiple_of(FORS_BATCH_TREES));
    assert!(FORS_SPLIT_HEIGHT < FORS_A && FORS_SPLIT_HEIGHT.is_multiple_of(2));
    assert!((FORS_A - FORS_SPLIT_HEIGHT).is_multiple_of(2) && FORS_A.is_multiple_of(2));
    assert!(FORS_T == (1usize << FORS_A));
    assert!(FORS_T == 1_024 && FORS_BATCH_LEAVES == 4_096 && FORS_TREE_PAIRS == 2_048 && FORS_FRONTIER_WIDTH == 64);
    assert!(FORS_STRIP_LEN == 256 && FORS_SECTION_LEN == 2_816);
};

/// Fold the 16 FORS tree roots `(root_0, ..., root_15)` via 3-ary `64 B` single-block
/// `0A H_COMMIT_NODE` (`16 -> 6 -> 2 -> 1`, `8` compressions exact, keyed `64 B -> 32 B`, zero XOF).
pub(crate) fn h_commit(engine: &HashEngine, j: BottomAddr, roots: &[[u8; N]; FORS_K]) -> [u8; N] {
    #[cfg(feature = "m6-fors-soa")]
    {
        let prefix = domain_prefix12(DomainTag::HCommitNode, 0, 0, j.as_u64());
        engine.hash_hcommit16_3ary(roots, &prefix)
    }
    #[cfg(not(feature = "m6-fors-soa"))]
    {
        use crate::params::{domain_header, pack_64};
        let j_u64 = j.as_u64();
        let mut msgs64 = [[0u8; 64]; 5];
        let mut b6 = [[0u8; N]; 6];
        // h = 0: 5 triples (0..15) -> b6[0..5], promote roots[15] -> b6[5]
        for (u, dst) in msgs64.iter_mut().enumerate() {
            let hdr = domain_header(DomainTag::HCommitNode, 0, 0, j_u64, u32::try_from(u).unwrap());
            pack_64(dst, hdr, &roots[3 * u], &roots[3 * u + 1], &roots[3 * u + 2]);
        }
        engine.hash_many_64(&msgs64, &mut b6[..5]);
        b6[5] = roots[15];
        // h = 1: 2 triples -> b2[0..2]
        for (u, dst) in msgs64[..2].iter_mut().enumerate() {
            let hdr = domain_header(DomainTag::HCommitNode, 0, 1, j_u64, u32::try_from(u).unwrap());
            pack_64(dst, hdr, &b6[3 * u], &b6[3 * u + 1], &b6[3 * u + 2]);
        }
        let mut b2 = [[0u8; N]; 2];
        engine.hash_many_64(&msgs64[..2], &mut b2);
        // h = 2: 1 pair (48 B) -> root
        let prefix = domain_prefix12(DomainTag::HCommitNode, 0, 2, j_u64);
        engine.hash_merkle_path(&prefix, 2, 0, &b2[0], &b2[1..2])
    }
}

/// Build all `k = 16` FORS trees (`1,024` leaves each, 100% L1D-resident in `WotsTileScratch`
/// with zero quarter-splitting), write the level-major (`SoA`) FORS wire section
/// (`[16x16 B leaves][16x16 B sib_0]...[16x16 B sib_9]` = `2,816 B`) into `fors_out`, and return `val_0`.
#[cfg(feature = "std")]
pub(crate) fn fors_sign(
    secret: &SecretKey,
    public: &PublicKey,
    j: BottomAddr,
    x: &[u8; 32],
    sc: &mut WotsTileScratch,
    fors_out: &mut [u8; FORS_SECTION_LEN],
) -> [u8; N] {
    let bulk = public.engine(Dispatch::Bulk);
    let core = public.engine(Dispatch::OnCore);
    let indices = extract_fors_indices(x);
    let j_u64 = j.as_u64();

    let ForsViews { pairs, b32, cur, next, frontier } = sc.fors_views();
    let leaf_pfx = domain_prefix12(DomainTag::ForsLeaf, 0, 0, j_u64);
    let mut node_pfx = domain_prefix12(DomainTag::Node, FORS_LAYER_BYTE, 0, j_u64);
    for batch in 0..(FORS_K / FORS_BATCH_TREES) {
        let r0 = batch * FORS_BATCH_TREES;
        let base_g = r0 * FORS_T;
        let start_pair = u32::try_from(base_g / 2).unwrap();

        // 1. Derive all 2,048 secret pairs (4,096 leaf secrets across 4 consecutive trees) in ONE call!
        secret.derive_fors_secret_pairs_range(j, start_pair, Dispatch::Bulk, pairs);
        for t in 0..FORS_BATCH_TREES {
            let r = r0 + t;
            let x_local = usize::from(indices[r]);
            let pair_idx = t * (FORS_T / 2) + (x_local >> 1);
            let sel_half = (x_local & 1) * N;
            let leaf_dst = r * N;
            fors_out[leaf_dst..leaf_dst + N].copy_from_slice(&pairs[pair_idx][sel_half..sel_half + N]);
        }

        // 2. Hash all 4,096 FORS_LEAF inputs in ONE contiguous `Packed<32>` SIMD wave!
        for (p, pair_bytes) in pairs.iter().enumerate() {
            let local0 = 2 * p;
            let g0 = u32::try_from(base_g + local0).unwrap();
            let dst0 = &mut b32[local0];
            dst0[..12].copy_from_slice(&leaf_pfx);
            dst0[12..16].copy_from_slice(&g0.to_le_bytes());
            dst0[16..32].copy_from_slice(&pair_bytes[..N]);
            let dst1 = &mut b32[local0 + 1];
            dst1[..12].copy_from_slice(&leaf_pfx);
            dst1[12..16].copy_from_slice(&(g0 + 1).to_le_bytes());
            dst1[16..32].copy_from_slice(&pair_bytes[N..]);
        }
        bulk.hash_many_32(b32, cur);

        // 3. Climb lower heights `0..4` (`4096 -> 2048 -> 1024 -> 512 -> 256`) across all 4 trees
        //    in ONE `hash_pairs_16` call per height, emitting SoA siblings directly!
        let mut tree_width = FORS_T;
        let mut in_cur = true;
        for h in 0..FORS_SPLIT_HEIGHT {
            node_pfx[3] = u8::try_from(h).unwrap();
            let total_width = FORS_BATCH_TREES * tree_width;
            let total_parents = total_width / 2;
            let base_u = u32::try_from(base_g >> (h + 1)).unwrap();
            let strip_off = (h + 1) * FORS_STRIP_LEN;
            if in_cur {
                for t in 0..FORS_BATCH_TREES {
                    let r = r0 + t;
                    let sib_off = strip_off + r * N;
                    let sib_idx = t * tree_width + ((usize::from(indices[r]) >> h) ^ 1);
                    fors_out[sib_off..sib_off + N].copy_from_slice(&cur[sib_idx]);
                }
                bulk.hash_pairs_16(&node_pfx, base_u, &cur[..total_width], &mut next[..total_parents]);
            } else {
                for t in 0..FORS_BATCH_TREES {
                    let r = r0 + t;
                    let sib_off = strip_off + r * N;
                    let sib_idx = t * tree_width + ((usize::from(indices[r]) >> h) ^ 1);
                    fors_out[sib_off..sib_off + N].copy_from_slice(&next[sib_idx]);
                }
                bulk.hash_pairs_16(&node_pfx, base_u, &next[..total_width], &mut cur[..total_parents]);
            }
            in_cur = !in_cur;
            tree_width /= 2;
        }
        assert!(in_cur && tree_width == FORS_FRONTIER_WIDTH);
        let batch_frontier = FORS_BATCH_TREES * FORS_FRONTIER_WIDTH;
        frontier[r0 * FORS_FRONTIER_WIDTH..r0 * FORS_FRONTIER_WIDTH + batch_frontier].copy_from_slice(&cur[..batch_frontier]);
    }

    // 4. Climb upper heights `4..10` across all 16 FORS trees in ONE zero-copy `hash_pairs_16` call
    //    per height (`512 -> 256 -> 128 -> 64 -> 32 -> 16`), writing level-major SoA strips directly!
    let mut width = FORS_FRONTIER_WIDTH;
    let mut in_frontier = true;
    for h in FORS_SPLIT_HEIGHT..FORS_A {
        node_pfx[3] = u8::try_from(h).unwrap();
        let parents = width / 2;
        let total_parents = FORS_K * parents;
        let strip_off = (h + 1) * FORS_STRIP_LEN;
        let eng = if total_parents >= BULK_BATCH_MIN { &bulk } else { &core };
        if in_frontier {
            for (r, &x_r) in indices.iter().enumerate() {
                let sib_off = strip_off + r * N;
                fors_out[sib_off..sib_off + N].copy_from_slice(&frontier[r * width + ((usize::from(x_r) >> h) ^ 1)]);
            }
            eng.hash_pairs_16(&node_pfx, 0, &frontier[..total_parents * 2], &mut next[..total_parents]);
        } else {
            for (r, &x_r) in indices.iter().enumerate() {
                let sib_off = strip_off + r * N;
                fors_out[sib_off..sib_off + N].copy_from_slice(&next[r * width + ((usize::from(x_r) >> h) ^ 1)]);
            }
            eng.hash_pairs_16(&node_pfx, 0, &next[..total_parents * 2], &mut frontier[..total_parents]);
        }
        in_frontier = !in_frontier;
        width = parents;
    }
    assert!(in_frontier && width == 1);

    let roots: [[u8; N]; FORS_K] = frontier[..FORS_K].try_into().unwrap();
    h_commit(&core, j, &roots)
}

/// Zero-allocation stack-batched FORS verifier reading level-major (`SoA`) `[11 x 256 B]` wire
/// layout strictly sequentially (using fused 1-`smstart` SME2 on Apple Silicon when `m6-fors-soa`
/// is enabled, or 16-lane AVX-512 / NEON / MVE / scalar elsewhere), then folding the 16 roots into `val_0`.
pub(crate) fn fors_verify(engine: &HashEngine, j: BottomAddr, x: &[u8; 32], fors_sig: &[u8; FORS_SECTION_LEN]) -> [u8; N] {
    let indices = extract_fors_indices(x);
    let j_u64 = j.as_u64();
    let leaf_pfx = domain_prefix12(DomainTag::ForsLeaf, 0, 0, j_u64);
    #[cfg_attr(feature = "m6-fors-soa", allow(unused_mut))]
    let mut node_pfx = domain_prefix12(DomainTag::Node, FORS_LAYER_BYTE, 0, j_u64);

    #[cfg(feature = "m6-fors-soa")]
    {
        let mut roots = [[0u8; N]; FORS_K];
        engine.hash_fors_soa_16x10(fors_sig, &leaf_pfx, &node_pfx, &indices, &mut roots);
        h_commit(engine, j, &roots)
    }

    #[cfg(not(feature = "m6-fors-soa"))]
    {
        // 1. Sequential read of strip 0 (`[0..256)`): batch all 16 FORS_LEAF hashes via `Packed<32>`.
        let mut b32 = [[0u8; 32]; FORS_K];
        for (r, &x_r) in indices.iter().enumerate() {
            let g = u32::try_from((r << FORS_A) | usize::from(x_r)).unwrap();
            let dst = &mut b32[r];
            dst[..12].copy_from_slice(&leaf_pfx);
            dst[12..16].copy_from_slice(&g.to_le_bytes());
            dst[16..32].copy_from_slice(&fors_sig[r * N..(r + 1) * N]);
        }
        let mut cur = [[0u8; N]; FORS_K];
        engine.hash_many_32(&b32, &mut cur);

        // 2. Sequential forward scan of strips `1..=10` (`256 B` each): 10 batched `Packed<48>` climbs.
        let mut b48 = [[0u8; 48]; FORS_K];
        for h in 0..FORS_A {
            node_pfx[3] = u8::try_from(h).unwrap();
            let strip_off = (h + 1) * FORS_STRIP_LEN;
            for (r, &x_r) in indices.iter().enumerate() {
                let x_local = usize::from(x_r);
                let u = u32::try_from(((r << FORS_A) | x_local) >> (h + 1)).unwrap();
                let sib = &fors_sig[strip_off + r * N..strip_off + (r + 1) * N];
                let dst = &mut b48[r];
                dst[..12].copy_from_slice(&node_pfx);
                dst[12..16].copy_from_slice(&u.to_le_bytes());
                if ((x_local >> h) & 1) == 0 {
                    dst[16..32].copy_from_slice(&cur[r]);
                    dst[32..48].copy_from_slice(sib);
                } else {
                    dst[16..32].copy_from_slice(sib);
                    dst[32..48].copy_from_slice(&cur[r]);
                }
            }
            engine.hash_many_48(&b48, &mut cur);
        }
        h_commit(engine, j, &cur)
    }
}
