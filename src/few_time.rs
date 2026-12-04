use crate::coding::extract_fors_indices;
use crate::engine::{BULK_BATCH_MIN, Dispatch, HashEngine};
use crate::params::{
    BottomAddr, DomainTag, FORS_A, FORS_K, FORS_LAYER_BYTE, FORS_RECORD_LEN, FORS_SECTION_LEN, FORS_T, N, PRF_PAIR_LEN, PublicKey, SecretKey, domain_header,
    write_36, write_56,
};
use blake3_servil_core::throughput::Block;

const COMMIT_LEAVES: usize = 1 + FORS_K;
const FORS_TREE_PAIRS: usize = FORS_T / 2;
/// Height at which per-tree FORS construction hands off its `64`-node frontier (`17 * 64 * 20 B = 21.8 KiB`,
/// L1-resident) to a single cross-tree SIMD lockstep sweep (`544 -> 272 -> 136 -> 68 -> 34 -> 17`).
const FORS_SPLIT_HEIGHT: usize = 6;
const FORS_FRONTIER_WIDTH: usize = FORS_T >> FORS_SPLIT_HEIGHT;

const _: () = {
    assert!(COMMIT_LEAVES == 18);
    assert!(FORS_SPLIT_HEIGHT < FORS_A);
    assert!(FORS_T == (1usize << FORS_A));
    assert!(FORS_T == 4_096 && FORS_TREE_PAIRS == 2_048 && FORS_FRONTIER_WIDTH == 64);
    assert!(FORS_K * FORS_FRONTIER_WIDTH / 2 <= FORS_T);
};

/// Fold the 18-element commitment leaf array `(K_J, root_0, ..., root_16)` via 17 calls to
/// `0A H_COMMIT_NODE` with odd-singleton promotion at child heights `h = 1, 2, 3`
/// (`18 -> 9 -> 5 -> 3 -> 2 -> 1`, `BLINCS144_SPEC.pdf` §3.1).
pub(crate) fn h_commit(engine: &HashEngine, j: BottomAddr, k_j: &[u8; N], roots: &[[u8; N]; FORS_K]) -> [u8; N] {
    let j_u64 = j.as_u64();
    let mut nodes = [[0u8; N]; COMMIT_LEAVES];
    nodes[0] = *k_j;
    nodes[1..].copy_from_slice(roots);

    let mut blocks = [Block::ZERO; COMMIT_LEAVES / 2];
    let mut scratch = [[0u8; 32]; COMMIT_LEAVES / 2];
    let mut next = [[0u8; N]; COMMIT_LEAVES / 2];

    let mut width = COMMIT_LEAVES;
    let mut h = 0u8;
    while width > 1 {
        let parents = width / 2;
        engine.hash_many_with_n(&mut blocks[..parents], 56, &mut scratch[..parents], &mut next[..parents], |u, dst| {
            write_56(dst, domain_header(DomainTag::HCommitNode, 0, h, j_u64, u32::try_from(u).unwrap()), &nodes[2 * u], &nodes[2 * u + 1]);
        });
        nodes[..parents].copy_from_slice(&next[..parents]);
        if (width & 1) == 1 {
            nodes[parents] = nodes[width - 1];
            width = parents + 1;
        } else {
            width = parents;
        }
        h += 1;
    }
    assert_eq!(h, 5);
    nodes[0]
}

/// Build all `k = 17` FORS trees (`4,096` leaves each, reusing a single L2-resident workspace
/// across trees for heights `0..6`, then batching heights `6..12` across all 17 trees in lockstep),
/// write the 17 × 260-byte FORS records (`leaf_secret || 12 siblings bottom-to-top`) into `fors_out`,
/// and return the commitment root `val_0` (`BLINCS144_SPEC.pdf` §3.1 & §4.1).
pub(crate) fn fors_sign(secret: &SecretKey, public: &PublicKey, j: BottomAddr, k_j: &[u8; N], x: &[u8; 32], fors_out: &mut [u8; FORS_SECTION_LEN]) -> [u8; N] {
    let bulk = public.engine(Dispatch::Bulk);
    let core = public.engine(Dispatch::OnCore);
    let indices = extract_fors_indices(x);
    let j_u64 = j.as_u64();

    let mut pairs = vec![[0u8; PRF_PAIR_LEN]; FORS_TREE_PAIRS];
    let mut blocks = vec![Block::ZERO; FORS_T];
    let mut scratch = vec![[0u8; 32]; FORS_T];
    let mut cur = vec![[0u8; N]; FORS_T];
    let mut next = vec![[0u8; N]; FORS_T];
    let mut frontier = vec![[0u8; N]; FORS_K * FORS_FRONTIER_WIDTH];

    for (r, &x_r) in indices.iter().enumerate() {
        let base_g = r * FORS_T;
        let rec_off = r * FORS_RECORD_LEN;
        let x_local = usize::from(x_r);

        // 1. Derive 2,048 secret pairs (4,096 20-byte leaf secrets) for tree `r`.
        secret.derive_fors_tree_secret_pairs(j, r, &mut pairs);
        let sel_half = (x_local & 1) * N;
        fors_out[rec_off..rec_off + N].copy_from_slice(&pairs[x_local >> 1][sel_half..sel_half + N]);

        // 2. Hash all 4,096 FORS_LEAF inputs (36 B each) for tree `r` in one SIMD wave.
        bulk.hash_many_with_n(&mut blocks[..FORS_T], 36, &mut scratch, &mut cur, |local, dst| {
            let g = base_g + local;
            let half = (local & 1) * N;
            let s: &[u8; N] = pairs[local >> 1][half..half + N].try_into().unwrap();
            write_36(dst, domain_header(DomainTag::ForsLeaf, 0, 0, j_u64, u32::try_from(g).unwrap()), s);
        });

        // 3. Climb lower heights `0..6` (`2048 -> 1024 -> 512 -> 256 -> 128 -> 64`) in L2,
        //    swapping buffers instead of copying, and save the 64-node frontier for lockstep finish.
        let mut width = FORS_T;
        for h in 0..FORS_SPLIT_HEIGHT {
            let h_u8 = u8::try_from(h).unwrap();
            let sib_off = rec_off + N + h * N;
            fors_out[sib_off..sib_off + N].copy_from_slice(&cur[(x_local >> h) ^ 1]);

            let parents = width / 2;
            let base_u = base_g >> (h + 1);
            bulk.hash_many_with_n(&mut blocks[..parents], 56, &mut scratch[..parents], &mut next[..parents], |u, dst| {
                write_56(dst, domain_header(DomainTag::Node, FORS_LAYER_BYTE, h_u8, j_u64, u32::try_from(base_u + u).unwrap()), &cur[2 * u], &cur[2 * u + 1]);
            });
            core::mem::swap(&mut cur, &mut next);
            width = parents;
        }
        assert_eq!(width, FORS_FRONTIER_WIDTH);
        frontier[r * FORS_FRONTIER_WIDTH..(r + 1) * FORS_FRONTIER_WIDTH].copy_from_slice(&cur[..FORS_FRONTIER_WIDTH]);
    }

    // 4. Climb upper heights `6..12` across all 17 FORS trees in lockstep (`544 -> 272 -> 136 -> 68 -> 34 -> 17`).
    let mut width = FORS_FRONTIER_WIDTH;
    for h in FORS_SPLIT_HEIGHT..FORS_A {
        let h_u8 = u8::try_from(h).unwrap();
        let parents = width / 2;
        for (r, &x_r) in indices.iter().enumerate() {
            let base = r * width;
            let rec_off = r * FORS_RECORD_LEN;
            let sib_off = rec_off + N + h * N;
            fors_out[sib_off..sib_off + N].copy_from_slice(&frontier[base + ((usize::from(x_r) >> h) ^ 1)]);
        }
        let total = FORS_K * parents;
        let eng = if total >= BULK_BATCH_MIN { &bulk } else { &core };
        eng.hash_many_with_n(&mut blocks[..total], 56, &mut scratch[..total], &mut next[..total], |slot, dst| {
            let r = slot / parents;
            let u = slot % parents;
            let base = r * width;
            let base_u = (r * FORS_T) >> (h + 1);
            write_56(
                dst,
                domain_header(DomainTag::Node, FORS_LAYER_BYTE, h_u8, j_u64, u32::try_from(base_u + u).unwrap()),
                &frontier[base + 2 * u],
                &frontier[base + 2 * u + 1],
            );
        });
        frontier[..total].copy_from_slice(&next[..total]);
        width = parents;
    }
    assert_eq!(width, 1);

    let roots: [[u8; N]; FORS_K] = frontier[..FORS_K].try_into().unwrap();
    h_commit(&core, j, k_j, &roots)
}

/// Zero-allocation stack-batched FORS verifier: recovers `root_0..root_16` from the 17 × 260-byte
/// FORS wire records and folds `(K_J, root_0, ..., root_16)` into `val_0`.
pub(crate) fn fors_verify(engine: &HashEngine, j: BottomAddr, k_j: &[u8; N], x: &[u8; 32], fors_sig: &[u8; FORS_SECTION_LEN]) -> [u8; N] {
    let indices = extract_fors_indices(x);
    let j_u64 = j.as_u64();

    // 1. Batch all 17 FORS_LEAF hashes (36 B each) on stack.
    let mut blocks = [Block::ZERO; FORS_K];
    let mut scratch = [[0u8; 32]; FORS_K];
    let mut cur = [[0u8; N]; FORS_K];
    engine.hash_many_with_n(&mut blocks, 36, &mut scratch, &mut cur, |r, dst| {
        let g = r * FORS_T + usize::from(indices[r]);
        let rec_off = r * FORS_RECORD_LEN;
        let secret: &[u8; N] = fors_sig[rec_off..rec_off + N].try_into().unwrap();
        write_36(dst, domain_header(DomainTag::ForsLeaf, 0, 0, j_u64, u32::try_from(g).unwrap()), secret);
    });

    // 2. Climb all 12 levels across all 17 trees in 12 stack-batched SIMD calls (56 B each).
    let mut next = [[0u8; N]; FORS_K];
    for h in 0..FORS_A {
        let h_u8 = u8::try_from(h).unwrap();
        engine.hash_many_with_n(&mut blocks, 56, &mut scratch, &mut next, |r, dst| {
            let g = r * FORS_T + usize::from(indices[r]);
            let u = u32::try_from(g >> (h + 1)).unwrap();
            let sib_off = r * FORS_RECORD_LEN + N + h * N;
            let sib: &[u8; N] = fors_sig[sib_off..sib_off + N].try_into().unwrap();
            let (left, right) = if ((g >> h) & 1) == 0 { (&cur[r], sib) } else { (sib, &cur[r]) };
            write_56(dst, domain_header(DomainTag::Node, FORS_LAYER_BYTE, h_u8, j_u64, u), left, right);
        });
        cur = next;
    }

    h_commit(engine, j, k_j, &cur)
}
