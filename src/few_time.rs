use crate::coding::extract_fors_indices;
use crate::engine::HashEngine;
#[cfg(feature = "std")]
use crate::engine::{BULK_BATCH_MIN, Dispatch};
#[cfg(feature = "std")]
use crate::one_time::{ForsViews, WotsTileScratch};
use crate::params::{BottomAddr, DomainTag, FORS_A, FORS_K, FORS_LAYER_BYTE, FORS_SECTION_LEN, FORS_STRIP_LEN, N, domain_prefix12};
#[cfg(feature = "std")]
use crate::params::{FORS_T, PublicKey, SecretKey};

const COMMIT_LEAVES: usize = FORS_K;
/// Each `1,024`-leaf FORS tree fits 100% inside L1D (`72 KiB` total working set, zero subtree splitting!)
/// and hands off its `64`-node frontier at height `4` (`16 * 64 * 16 B = 16 KiB`) to a single cross-tree
/// SIMD lockstep sweep (`512 -> 256 -> 128 -> 64 -> 32 -> 16`).
#[cfg(feature = "std")]
pub(crate) const FORS_TREE_PAIRS: usize = FORS_T / 2;
#[cfg(feature = "std")]
pub(crate) const FORS_SPLIT_HEIGHT: usize = 4;
#[cfg(feature = "std")]
pub(crate) const FORS_FRONTIER_WIDTH: usize = FORS_T >> FORS_SPLIT_HEIGHT;

#[cfg(feature = "std")]
const _: () = {
    assert!(COMMIT_LEAVES == 16 && FORS_K == 16);
    assert!(FORS_SPLIT_HEIGHT < FORS_A && FORS_SPLIT_HEIGHT.is_multiple_of(2));
    assert!((FORS_A - FORS_SPLIT_HEIGHT).is_multiple_of(2) && FORS_A.is_multiple_of(2));
    assert!(FORS_T == (1usize << FORS_A));
    assert!(FORS_T == 1_024 && FORS_TREE_PAIRS == 512 && FORS_FRONTIER_WIDTH == 64);
    assert!(FORS_STRIP_LEN == 256 && FORS_SECTION_LEN == 2_816);
};

/// Fold the 16 FORS tree roots `(root_0, ..., root_15)` via a clean power-of-two binary tree
/// (`16 -> 8 -> 4 -> 2 -> 1`, ZERO odd promotions, `15` `0A H_COMMIT_NODE` compressions exact).
pub(crate) fn h_commit(engine: &HashEngine, j: BottomAddr, roots: &[[u8; N]; FORS_K]) -> [u8; N] {
    let mut buf_b = [[0u8; N]; COMMIT_LEAVES / 2];
    let mut buf_a = [[0u8; N]; COMMIT_LEAVES / 4];

    let mut prefix = domain_prefix12(DomainTag::HCommitNode, 0, 0, j.as_u64());
    // h = 0: 16 -> 8
    engine.hash_pairs_16(&prefix, 0, roots, &mut buf_b);
    // h = 1: 8 -> 4
    prefix[3] = 1;
    engine.hash_pairs_16(&prefix, 0, &buf_b, &mut buf_a);
    // h = 2: 4 -> 2
    prefix[3] = 2;
    engine.hash_pairs_16(&prefix, 0, &buf_a, &mut buf_b[..2]);
    // h = 3: 2 -> 1
    engine.hash_merkle_path(&prefix, 3, 0, &buf_b[0], &buf_b[1..2])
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
    for (r, &x_r) in indices.iter().enumerate() {
        let base_g = r * FORS_T;
        let x_local = usize::from(x_r);
        let start_pair = u32::try_from(base_g / 2).unwrap();

        // 1. Derive all 512 secret pairs (1,024 16-byte leaf secrets) for tree `r`.
        secret.derive_fors_secret_pairs_range(j, start_pair, Dispatch::Bulk, pairs);
        let sel_half = (x_local & 1) * N;
        let leaf_dst = r * N;
        fors_out[leaf_dst..leaf_dst + N].copy_from_slice(&pairs[x_local >> 1][sel_half..sel_half + N]);

        // 2. Hash all 1,024 FORS_LEAF inputs in one L1D-resident `Packed<32>` SIMD wave.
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

        // 3. Climb lower heights `0..4` (`1024 -> 512 -> 256 -> 128 -> 64`) inside L1D,
        //    emitting siblings directly into level-major SoA strips `(h + 1) * 256 + r * 16`.
        let mut width = FORS_T;
        let mut in_cur = true;
        for h in 0..FORS_SPLIT_HEIGHT {
            node_pfx[3] = u8::try_from(h).unwrap();
            let parents = width / 2;
            let base_u = u32::try_from(base_g >> (h + 1)).unwrap();
            let sib_off = (h + 1) * FORS_STRIP_LEN + r * N;
            let sib_idx = (x_local >> h) ^ 1;
            if in_cur {
                fors_out[sib_off..sib_off + N].copy_from_slice(&cur[sib_idx]);
                bulk.hash_pairs_16(&node_pfx, base_u, &cur[..width], &mut next[..parents]);
            } else {
                fors_out[sib_off..sib_off + N].copy_from_slice(&next[sib_idx]);
                bulk.hash_pairs_16(&node_pfx, base_u, &next[..width], &mut cur[..parents]);
            }
            in_cur = !in_cur;
            width = parents;
        }
        assert!(in_cur && width == FORS_FRONTIER_WIDTH);
        frontier[r * FORS_FRONTIER_WIDTH..(r + 1) * FORS_FRONTIER_WIDTH].copy_from_slice(&cur[..FORS_FRONTIER_WIDTH]);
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
pub(crate) fn fors_verify(
    #[cfg(feature = "m6-fors-soa")] bulk_engine: &HashEngine,
    engine: &HashEngine,
    j: BottomAddr,
    x: &[u8; 32],
    fors_sig: &[u8; FORS_SECTION_LEN],
) -> [u8; N] {
    let indices = extract_fors_indices(x);
    let j_u64 = j.as_u64();
    let leaf_pfx = domain_prefix12(DomainTag::ForsLeaf, 0, 0, j_u64);
    #[cfg_attr(feature = "m6-fors-soa", allow(unused_mut))]
    let mut node_pfx = domain_prefix12(DomainTag::Node, FORS_LAYER_BYTE, 0, j_u64);

    #[cfg(feature = "m6-fors-soa")]
    {
        let mut roots = [[0u8; N]; FORS_K];
        bulk_engine.hash_fors_soa_16x10(fors_sig, &leaf_pfx, &node_pfx, &indices, &mut roots);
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
