use crate::coding::extract_fors_indices;
use crate::engine::{Dispatch, HashEngine};
use crate::params::{
    BottomAddr, DomainTag, FORS_A, FORS_K, FORS_LAYER_BYTE, FORS_RECORD_LEN, FORS_SECTION_LEN, FORS_T, FORS_TOTAL_LEAVES, FORS_TOTAL_PAIRS, N, PublicKey,
    SecretKey, domain_header, pack_32, pack_48,
};

const COMMIT_LEAVES: usize = 16;

const _: () = {
    assert!(COMMIT_LEAVES == 1 + FORS_K);
    assert!(FORS_TOTAL_LEAVES == 61_440 && FORS_TOTAL_PAIRS == 30_720);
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

/// Build all `k = 15` FORS trees (`61,440` leaves) at `j` in lockstep SIMD, write the 15 × 208-byte
/// FORS records (`leaf_secret || 12 siblings bottom-to-top`) into `fors_out`, and return the
/// commitment root `val_0` (`BLINCS_SPEC.pdf` §3.1 & §4.1).
pub(crate) fn fors_sign(secret: &SecretKey, public: &PublicKey, j: BottomAddr, k_j: &[u8; N], x: &[u8; 32], fors_out: &mut [u8; FORS_SECTION_LEN]) -> [u8; N] {
    let bulk = public.engine(Dispatch::Bulk);
    let core = public.engine(Dispatch::OnCore);
    let indices = extract_fors_indices(x);
    let j_u64 = j.as_u64();

    // 1. Derive all 30,720 secret pairs (61,440 16-byte leaf secrets) in one counter-range wave.
    let mut pairs = vec![[0u8; 32]; FORS_TOTAL_PAIRS];
    secret.derive_fors_secret_pairs(j, Dispatch::Bulk, &mut pairs);

    // Emit each selected leaf's 16-byte secret into its 208-byte wire record.
    for (r, &x_r) in indices.iter().enumerate() {
        let g = r * FORS_T + usize::from(x_r);
        let half = (g & 1) * N;
        let rec_off = r * FORS_RECORD_LEN;
        fors_out[rec_off..rec_off + N].copy_from_slice(&pairs[g >> 1][half..half + N]);
    }

    // 2. Hash all 61,440 FORS_LEAF inputs in one SIMD wave.
    let mut b32 = vec![[0u8; 32]; FORS_TOTAL_LEAVES];
    for (p, pair_bytes) in pairs.iter().enumerate() {
        let g0 = 2 * p;
        let g1 = g0 + 1;
        let s0: &[u8; N] = pair_bytes[..N].try_into().unwrap();
        let s1: &[u8; N] = pair_bytes[N..].try_into().unwrap();
        pack_32(&mut b32[g0], domain_header(DomainTag::ForsLeaf, 0, 0, j_u64, u32::try_from(g0).unwrap()), s0);
        pack_32(&mut b32[g1], domain_header(DomainTag::ForsLeaf, 0, 0, j_u64, u32::try_from(g1).unwrap()), s1);
    }
    drop(pairs);

    let mut scratch = vec![[0u8; 32]; FORS_TOTAL_LEAVES];
    let mut cur = vec![[0u8; N]; FORS_TOTAL_LEAVES];
    bulk.hash_many_32_n(&b32, &mut scratch, &mut cur);
    drop(b32);

    // 3. Climb all 15 height-12 binary trees in lockstep (`u = g >> (h + 1)` across all 15 trees).
    let mut b48 = vec![[0u8; 48]; FORS_TOTAL_LEAVES / 2];
    let mut next = vec![[0u8; N]; FORS_TOTAL_LEAVES / 2];
    let mut width = FORS_TOTAL_LEAVES;

    for h in 0..FORS_A {
        let h_u8 = u8::try_from(h).unwrap();
        for (r, &x_r) in indices.iter().enumerate() {
            let pos = (r * FORS_T + usize::from(x_r)) >> h;
            let sib_off = r * FORS_RECORD_LEN + N + h * N;
            fors_out[sib_off..sib_off + N].copy_from_slice(&cur[pos ^ 1]);
        }
        let parents = width / 2;
        for u in 0..parents {
            pack_48(&mut b48[u], domain_header(DomainTag::Node, FORS_LAYER_BYTE, h_u8, j_u64, u32::try_from(u).unwrap()), &cur[2 * u], &cur[2 * u + 1]);
        }
        bulk.hash_many_48_n(&b48[..parents], &mut scratch[..parents], &mut next[..parents]);
        cur[..parents].copy_from_slice(&next[..parents]);
        width = parents;
    }
    assert_eq!(width, FORS_K);

    let mut roots = [[0u8; N]; FORS_K];
    roots.copy_from_slice(&cur[..FORS_K]);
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
