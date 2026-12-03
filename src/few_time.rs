use crate::coding::extract_fors_indices;
use crate::engine::{BULK_BATCH_MIN, Dispatch, HashEngine};
use crate::params::{
    BottomAddr, DomainTag, FORS_A, FORS_K, FORS_LAYER_BYTE, FORS_RECORD_LEN, FORS_SECTION_LEN, FORS_T, N, PublicKey, SecretKey, domain_header, pack_32, pack_48,
};

const COMMIT_LEAVES: usize = 16;
const FORS_TREE_PAIRS: usize = FORS_T / 2;
/// Height at which per-tree FORS construction hands off its `64`-node frontier (`15 * 64 * 16 B = 15 KiB`,
/// L1-resident) to a single cross-tree SIMD lockstep sweep (`480 -> 240 -> 120 -> 60 -> 30 -> 15`).
const FORS_SPLIT_HEIGHT: usize = 6;
const FORS_FRONTIER_WIDTH: usize = FORS_T >> FORS_SPLIT_HEIGHT;

const _: () = {
    assert!(COMMIT_LEAVES == 1 + FORS_K);
    assert!(FORS_SPLIT_HEIGHT < FORS_A);
    assert!(FORS_T == (1usize << FORS_A));
    assert!(FORS_T == 4_096 && FORS_TREE_PAIRS == 2_048 && FORS_FRONTIER_WIDTH == 64);
    assert!(FORS_K * FORS_FRONTIER_WIDTH / 2 <= FORS_TREE_PAIRS);
};

/// Fold the 16-element commitment leaf array `(K_J, root_0, ..., root_14)` via a 4-level complete
/// binary tree of 15 calls to `0A H_COMMIT_NODE` (`BLINCS_SPEC.pdf` §3.1).
pub(crate) fn h_commit(engine: &HashEngine, j: BottomAddr, k_j: &[u8; N], roots: &[[u8; N]; FORS_K]) -> [u8; N] {
    let j_u64 = j.as_u64();
    let mut nodes = [[0u8; N]; COMMIT_LEAVES];
    nodes[0] = *k_j;
    nodes[1..].copy_from_slice(roots);

    let mut b48 = [[0u8; 48]; COMMIT_LEAVES / 2];
    let mut scratch = [[0u8; 32]; COMMIT_LEAVES / 2];
    let mut next = [[0u8; N]; COMMIT_LEAVES / 2];

    let mut width = COMMIT_LEAVES;
    for h in 0..4u8 {
        let parents = width / 2;
        for u in 0..parents {
            pack_48(&mut b48[u], domain_header(DomainTag::HCommitNode, 0, h, j_u64, u32::try_from(u).unwrap()), &nodes[2 * u], &nodes[2 * u + 1]);
        }
        engine.hash_many_48_n(&b48[..parents], &mut scratch[..parents], &mut next[..parents]);
        nodes[..parents].copy_from_slice(&next[..parents]);
        width = parents;
    }
    nodes[0]
}

/// Build all `k = 15` FORS trees (`4,096` leaves each, reusing a single `~480 KiB` L2-resident
/// workspace across trees for heights `0..6`, then batching heights `6..12` across all 15 trees in
/// lockstep), write the 15 × 208-byte FORS records (`leaf_secret || 12 siblings bottom-to-top`) into
/// `fors_out`, and return the commitment root `val_0` (`BLINCS_SPEC.pdf` §3.1 & §4.1).
pub(crate) fn fors_sign(secret: &SecretKey, public: &PublicKey, j: BottomAddr, k_j: &[u8; N], x: &[u8; 32], fors_out: &mut [u8; FORS_SECTION_LEN]) -> [u8; N] {
    let bulk = public.engine(Dispatch::Bulk);
    let core = public.engine(Dispatch::OnCore);
    let indices = extract_fors_indices(x);
    let j_u64 = j.as_u64();

    let mut pairs = vec![[0u8; 32]; FORS_TREE_PAIRS];
    let mut b32 = vec![[0u8; 32]; FORS_T];
    let mut scratch = vec![[0u8; 32]; FORS_T];
    let mut cur = vec![[0u8; N]; FORS_T];
    let mut next = vec![[0u8; N]; FORS_T];
    let mut b48 = vec![[0u8; 48]; FORS_TREE_PAIRS];
    let mut frontier = [[0u8; N]; FORS_K * FORS_FRONTIER_WIDTH];

    for (r, &x_r) in indices.iter().enumerate() {
        let base_g = r * FORS_T;
        let rec_off = r * FORS_RECORD_LEN;
        let x_local = usize::from(x_r);

        // 1. Derive 2,048 secret pairs (4,096 16-byte leaf secrets) for tree `r`.
        secret.derive_fors_tree_secret_pairs(j, r, Dispatch::Bulk, &mut pairs);
        let sel_half = (x_local & 1) * N;
        fors_out[rec_off..rec_off + N].copy_from_slice(&pairs[x_local >> 1][sel_half..sel_half + N]);

        // 2. Hash all 4,096 FORS_LEAF inputs for tree `r` in one `Packed<32>` SIMD wave.
        for (p, pair_bytes) in pairs.iter().enumerate() {
            let local0 = 2 * p;
            let g0 = base_g + local0;
            let s0: &[u8; N] = pair_bytes[..N].try_into().unwrap();
            let s1: &[u8; N] = pair_bytes[N..].try_into().unwrap();
            pack_32(&mut b32[local0], domain_header(DomainTag::ForsLeaf, 0, 0, j_u64, u32::try_from(g0).unwrap()), s0);
            pack_32(&mut b32[local0 + 1], domain_header(DomainTag::ForsLeaf, 0, 0, j_u64, u32::try_from(g0 + 1).unwrap()), s1);
        }
        bulk.hash_many_32_n(&b32, &mut scratch, &mut cur);

        // 3. Climb lower heights `0..6` (`2048 -> 1024 -> 512 -> 256 -> 128 -> 64`) in L2,
        //    swapping buffers instead of copying, and save the 64-node frontier for lockstep finish.
        let mut width = FORS_T;
        for h in 0..FORS_SPLIT_HEIGHT {
            let h_u8 = u8::try_from(h).unwrap();
            let sib_off = rec_off + N + h * N;
            fors_out[sib_off..sib_off + N].copy_from_slice(&cur[(x_local >> h) ^ 1]);

            let parents = width / 2;
            let base_u = base_g >> (h + 1);
            for u in 0..parents {
                pack_48(
                    &mut b48[u],
                    domain_header(DomainTag::Node, FORS_LAYER_BYTE, h_u8, j_u64, u32::try_from(base_u + u).unwrap()),
                    &cur[2 * u],
                    &cur[2 * u + 1],
                );
            }
            bulk.hash_many_48_n(&b48[..parents], &mut scratch[..parents], &mut next[..parents]);
            core::mem::swap(&mut cur, &mut next);
            width = parents;
        }
        assert_eq!(width, FORS_FRONTIER_WIDTH);
        frontier[r * FORS_FRONTIER_WIDTH..(r + 1) * FORS_FRONTIER_WIDTH].copy_from_slice(&cur[..FORS_FRONTIER_WIDTH]);
    }

    // 4. Climb upper heights `6..12` across all 15 FORS trees in lockstep (`480 -> 240 -> 120 -> 60 -> 30 -> 15`).
    let mut width = FORS_FRONTIER_WIDTH;
    for h in FORS_SPLIT_HEIGHT..FORS_A {
        let h_u8 = u8::try_from(h).unwrap();
        let parents = width / 2;
        let mut out_slot = 0usize;
        for (r, &x_r) in indices.iter().enumerate() {
            let base = r * width;
            let rec_off = r * FORS_RECORD_LEN;
            let sib_off = rec_off + N + h * N;
            fors_out[sib_off..sib_off + N].copy_from_slice(&frontier[base + ((usize::from(x_r) >> h) ^ 1)]);

            let base_u = (r * FORS_T) >> (h + 1);
            for u in 0..parents {
                pack_48(
                    &mut b48[out_slot],
                    domain_header(DomainTag::Node, FORS_LAYER_BYTE, h_u8, j_u64, u32::try_from(base_u + u).unwrap()),
                    &frontier[base + 2 * u],
                    &frontier[base + 2 * u + 1],
                );
                out_slot += 1;
            }
        }
        let eng = if out_slot >= BULK_BATCH_MIN { &bulk } else { &core };
        eng.hash_many_48_n(&b48[..out_slot], &mut scratch[..out_slot], &mut next[..out_slot]);
        frontier[..out_slot].copy_from_slice(&next[..out_slot]);
        width = parents;
    }
    assert_eq!(width, 1);

    let roots: [[u8; N]; FORS_K] = frontier[..FORS_K].try_into().unwrap();
    h_commit(&core, j, k_j, &roots)
}

/// Zero-allocation stack-batched FORS verifier: recovers `root_0..root_14` from the 15 × 208-byte
/// FORS wire records and folds `(K_J, root_0, ..., root_14)` into `val_0`.
pub(crate) fn fors_verify(engine: &HashEngine, j: BottomAddr, k_j: &[u8; N], x: &[u8; 32], fors_sig: &[u8; FORS_SECTION_LEN]) -> [u8; N] {
    let indices = extract_fors_indices(x);
    let j_u64 = j.as_u64();

    // 1. Batch all 15 FORS_LEAF hashes on stack.
    let mut b32 = [[0u8; 32]; FORS_K];
    for (r, &x_r) in indices.iter().enumerate() {
        let g = r * FORS_T + usize::from(x_r);
        let rec_off = r * FORS_RECORD_LEN;
        let secret: &[u8; N] = fors_sig[rec_off..rec_off + N].try_into().unwrap();
        pack_32(&mut b32[r], domain_header(DomainTag::ForsLeaf, 0, 0, j_u64, u32::try_from(g).unwrap()), secret);
    }
    let mut scratch = [[0u8; 32]; FORS_K];
    let mut cur = [[0u8; N]; FORS_K];
    engine.hash_many_32_n(&b32, &mut scratch, &mut cur);

    // 2. Climb all 12 levels across all 15 trees in 12 stack-batched SIMD calls.
    let mut b48 = [[0u8; 48]; FORS_K];
    let mut next = [[0u8; N]; FORS_K];
    for h in 0..FORS_A {
        let h_u8 = u8::try_from(h).unwrap();
        for (r, &x_r) in indices.iter().enumerate() {
            let g = r * FORS_T + usize::from(x_r);
            let u = u32::try_from(g >> (h + 1)).unwrap();
            let sib_off = r * FORS_RECORD_LEN + N + h * N;
            let sib: &[u8; N] = fors_sig[sib_off..sib_off + N].try_into().unwrap();
            let (left, right) = if ((g >> h) & 1) == 0 { (&cur[r], sib) } else { (sib, &cur[r]) };
            pack_48(&mut b48[r], domain_header(DomainTag::Node, FORS_LAYER_BYTE, h_u8, j_u64, u), left, right);
        }
        engine.hash_many_48_n(&b48, &mut scratch, &mut next);
        cur = next;
    }

    h_commit(engine, j, k_j, &cur)
}
