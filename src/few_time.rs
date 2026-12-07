//! Pure `FORS` (`k = 16`, `a = 9`, `T = 512` leaves/tree, `8,192` leaves total) and
//! 4-ary single-block `h_commit` (`16 -> 4 -> 1`) for `BLINCS-128` (`PID = 0x60`).
//!
//! - Host `fors_sign` (`std`): processes 4 trees (`2,048` leaves = `32 KiB`, 100% L1D-hot) per tile
//!   under wide SIMD (`Dispatch::Bulk`), producing the 16 raw leaf preimages, 16x9 sibling matrix,
//!   and 16-byte `h_commit` (`val0`).
//! - Embedded `fors_sign_compact` (`#![no_std]`): builds one tree at a time using a 4-leaf
//!   mini-batch + 9-node streaming Merkle stack (`< 1 KiB` total stack RAM, zero heap, full
//!   4-lane Cortex-M55 Helium MVE utilization!).

use crate::engine::{Dispatch, HashEngine};
use crate::params::{FORS_A, FORS_K, FORS_T, IMPRINT_LEN, N, PublicKey, SecretKey, WAVE_OFFS, WIRE_FORS_LEAVES_OFF, t_fors_leaf, t_fors_node, t_h_commit};

/// Fold 16 FORS tree roots (`16 x 16 B`) into the 16-byte `h_commit` (`val0`) via
/// two 4-ary `64 B` single-block levels (`lvl=0`: 4 compressions `16 -> 4`; `lvl=1`: 1 compression `4 -> 1`).
#[inline]
pub(crate) fn fold_h_commit(pub_eng: &HashEngine, j: u32, roots: &[[u8; N]; FORS_K]) -> [u8; N] {
    let mut blk0 = [[0u8; 64]; 4];
    let mut ctr0 = [0u64; 4];
    for q in 0..4 {
        let base = q * 4;
        blk0[q][0..16].copy_from_slice(&roots[base]);
        blk0[q][16..32].copy_from_slice(&roots[base + 1]);
        blk0[q][32..48].copy_from_slice(&roots[base + 2]);
        blk0[q][48..64].copy_from_slice(&roots[base + 3]);
        ctr0[q] = t_h_commit(j, 0, u8::try_from(q).expect("q < 4"));
    }
    let mut mid = [[0u8; N]; 4];
    pub_eng.compress_many_64(&blk0, &ctr0, &mut mid);
    let mut blk1 = [0u8; 64];
    blk1[0..16].copy_from_slice(&mid[0]);
    blk1[16..32].copy_from_slice(&mid[1]);
    blk1[32..48].copy_from_slice(&mid[2]);
    blk1[48..64].copy_from_slice(&mid[3]);
    pub_eng.compress_at_n(&blk1, t_h_commit(j, 1, 0))
}

#[cfg(feature = "std")]
pub(crate) struct ForsSignOutput {
    pub(crate) raw_leaves: [[u8; N]; FORS_K],
    pub(crate) sibs: [[[u8; N]; FORS_K]; FORS_A],
    pub(crate) val0: [u8; N],
}

#[cfg(feature = "std")]
struct HostForsScratch {
    prf_pairs: std::vec::Vec<[u8; 32]>,
    cur_buf: std::vec::Vec<[u8; N]>,
    next_buf: std::vec::Vec<[u8; N]>,
}

#[cfg(feature = "std")]
impl HostForsScratch {
    // All 16 trees = 8,192 leaves in one L2-hot wave: 1 kernel call per level with zero counter array (tweak_seq32).
    const TILE_TREES: usize = FORS_K;
    const TILE_LEAVES: usize = Self::TILE_TREES * FORS_T; // 8,192 leaves
    const TILE_PAIRS: usize = Self::TILE_LEAVES / 2;

    fn new() -> Self {
        Self {
            prf_pairs: std::vec![[0u8; 32]; Self::TILE_PAIRS],
            cur_buf: std::vec![[0u8; N]; Self::TILE_LEAVES],
            next_buf: std::vec![[0u8; N]; Self::TILE_LEAVES / 2],
        }
    }
}

#[cfg(feature = "std")]
std::thread_local! {
    static HOST_FORS_SCRATCH: core::cell::RefCell<Option<HostForsScratch>> = const { core::cell::RefCell::new(None) };
}

/// Host wide-SIMD FORS signing: processes all 16 trees (`8,192` leaves) in one L2-hot wave
/// with thread-local zero-copy ping-pong buffers and sequential `tweak_seq32` counters (zero counter array).
#[cfg(feature = "std")]
pub(crate) fn fors_sign_host(sk: &SecretKey, pk: &PublicKey, j: u32, fors_idx: &[u16; FORS_K]) -> ForsSignOutput {
    HOST_FORS_SCRATCH.with(|cell| {
        let mut guard = cell.borrow_mut();
        let sc = guard.get_or_insert_with(HostForsScratch::new);
        fors_sign_host_with(sc, sk, pk, j, fors_idx)
    })
}

#[cfg(feature = "std")]
fn fors_sign_host_with(sc: &mut HostForsScratch, sk: &SecretKey, pk: &PublicKey, j: u32, fors_idx: &[u16; FORS_K]) -> ForsSignOutput {
    const TILE_TREES: usize = HostForsScratch::TILE_TREES;
    const TILE_LEAVES: usize = HostForsScratch::TILE_LEAVES;
    const TILE_PAIRS: usize = HostForsScratch::TILE_PAIRS;

    let bulk = pk.engine(Dispatch::Bulk);
    let on_core = pk.engine(Dispatch::OnCore);

    let mut raw_leaves = [[0u8; N]; FORS_K];
    let mut sibs = [[[0u8; N]; FORS_K]; FORS_A];
    let mut roots = [[0u8; N]; FORS_K];

    for tile in 0..(FORS_K / TILE_TREES) {
        let t_start = tile * TILE_TREES;
        let pair_start = u16::try_from(tile * TILE_PAIRS).expect("pair_start < 4096");
        let leaf_base = tile * TILE_LEAVES;

        // 1. 0 B FORS_PRF -> 2,048 raw 16 B leaf secrets (zero-copy view!).
        sk.fors_prf_range(Dispatch::Bulk, j, pair_start, &mut sc.prf_pairs);
        let (prf_leaves, rem_p) = sc.prf_pairs.as_flattened().as_chunks::<N>();
        assert!(rem_p.is_empty());

        // Capture chosen raw leaf secrets before hashing straight into cur_buf.
        for lt in 0..TILE_TREES {
            let m = t_start + lt;
            let local = usize::from(fors_idx[m]);
            raw_leaves[m] = prf_leaves[lt * FORS_T + local];
        }

        // 2. Hash all 8,192 leaves directly from prf_leaves -> cur_buf with stride-1 fused
        // `tweak_chain16_strided` (ZERO counter array writes/loads, ZERO intermediate copy!).
        bulk.compress_chains_16_strided(prf_leaves, t_fors_leaf(j, u16::try_from(leaf_base).expect("leaf < 8192")), 1, 1, &mut sc.cur_buf[..TILE_LEAVES]);

        // 3. Fold 9 Merkle heights across all 4 trees in zero-copy ping-pong lockstep using
        // sequential-counter `tweak_seq32` (ZERO counter array writes/loads!).
        let mut cur_per_tree = FORS_T;
        let mut in_cur = true;
        for (h, sib_row) in sibs.iter_mut().enumerate() {
            let next_per_tree = cur_per_tree / 2;
            let count = TILE_TREES * next_per_tree;
            let u_base = t_start * next_per_tree;
            let h_u8 = u8::try_from(h + 1).expect("h + 1 <= 9");
            let start_ctr = t_fors_node(j, h_u8, u16::try_from(u_base).expect("u < 4096"));
            let eng = if count >= 32 { &bulk } else { &on_core };
            if in_cur {
                for lt in 0..TILE_TREES {
                    let m = t_start + lt;
                    let sib_idx = (usize::from(fors_idx[m]) >> h) ^ 1;
                    sib_row[m] = sc.cur_buf[lt * cur_per_tree + sib_idx];
                }
                let (pairs32, rem) = sc.cur_buf[..count * 2].as_flattened().as_chunks::<32>();
                assert!(rem.is_empty());
                eng.compress_many_32_seq(pairs32, start_ctr, &mut sc.next_buf[..count]);
            } else {
                for lt in 0..TILE_TREES {
                    let m = t_start + lt;
                    let sib_idx = (usize::from(fors_idx[m]) >> h) ^ 1;
                    sib_row[m] = sc.next_buf[lt * cur_per_tree + sib_idx];
                }
                let (pairs32, rem) = sc.next_buf[..count * 2].as_flattened().as_chunks::<32>();
                assert!(rem.is_empty());
                eng.compress_many_32_seq(pairs32, start_ctr, &mut sc.cur_buf[..count]);
            }
            cur_per_tree = next_per_tree;
            in_cur = !in_cur;
        }
        let final_src = if in_cur { &sc.cur_buf[..TILE_TREES] } else { &sc.next_buf[..TILE_TREES] };
        roots[t_start..t_start + TILE_TREES].copy_from_slice(final_src);
    }

    let val0 = fold_h_commit(&on_core, j, &roots);
    ForsSignOutput { raw_leaves, sibs, val0 }
}

/// Zero-allocation `#![no_std]` streaming FORS signing (`< 1 KiB` stack RAM).
/// Processes 8 leaves at a time (`4` PRF pairs -> `1` Helium MVE quad, `8` leaves -> `2` MVE quads,
/// `4` `h = 1` Merkle parents -> `1` MVE quad) and writes raw leaves and siblings directly into the
/// wave-major wire buffer `out` (zero duplicate `2.5 KiB` stack copy).
#[inline(never)]
pub(crate) fn fors_sign_compact(sk: &SecretKey, pk: &PublicKey, j: u32, fors_idx: &[u16; FORS_K], out: &mut [u8; IMPRINT_LEN]) -> [u8; N] {
    let eng = pk.engine(Dispatch::OnCore);
    let mut roots = [[0u8; N]; FORS_K];

    for m in 0..FORS_K {
        let target = usize::from(fors_idx[m]);
        let tree_leaf_base = m * FORS_T;
        let tree_pair_base = tree_leaf_base / 2;
        let mut stack = [[0u8; N]; FORS_A];

        let mut prf4 = [[0u8; 32]; 4];
        let mut lf8 = [[0u8; N]; 8];
        let mut p4 = [[0u8; N]; 4];

        // 8 leaves per iteration -> 64 iterations/tree, 100% 4-lane Helium MVE on PRF, leaf & h=1!
        for grp in 0..(FORS_T / 8) {
            let local_base = grp * 8;
            let pair_idx = u16::try_from(tree_pair_base + grp * 4).expect("pair < 4096");
            sk.fors_prf_range(Dispatch::OnCore, j, pair_idx, &mut prf4);
            let (sk8, rem_s) = prf4.as_flattened().as_chunks::<N>();
            assert!(rem_s.is_empty());

            if target >= local_base && target < local_base + 8 {
                let loff = WIRE_FORS_LEAVES_OFF + m * N;
                out[loff..loff + N].copy_from_slice(&sk8[target - local_base]);
            }
            eng.compress_chains_16_strided(sk8, t_fors_leaf(j, u16::try_from(tree_leaf_base + local_base).expect("leaf < 8192")), 1, 1, &mut lf8);

            // Capture h = 0 sibling directly into wave 0 if it lies in this 8-leaf group.
            let sib0 = target ^ 1;
            if sib0 >= local_base && sib0 < local_base + 8 {
                let woff = WAVE_OFFS[0] + m * N;
                out[woff..woff + N].copy_from_slice(&lf8[sib0 - local_base]);
            }

            // Fold 8 leaves -> 4 h=1 nodes in ONE 4-lane Helium MVE sequential call!
            let (pairs4, rem_p) = lf8.as_flattened().as_chunks::<32>();
            assert!(rem_p.is_empty());
            let u_h1_base = (m << (FORS_A - 1)) + (local_base >> 1);
            eng.compress_many_32_seq(pairs4, t_fors_node(j, 1, u16::try_from(u_h1_base).expect("u < 4096")), &mut p4);

            for (lane, &h1_node) in p4.iter().enumerate() {
                let mut node = h1_node;
                let mut idx = (local_base >> 1) + lane;
                for h in 1..FORS_A {
                    if idx == ((target >> h) ^ 1) {
                        let woff = WAVE_OFFS[h] + m * N;
                        out[woff..woff + N].copy_from_slice(&node);
                    }
                    if (idx & 1) == 0 {
                        stack[h] = node;
                        break;
                    }
                    let mut pair_blk = [0u8; 32];
                    pair_blk[..N].copy_from_slice(&stack[h]);
                    pair_blk[N..].copy_from_slice(&node);
                    let parent_local = idx >> 1;
                    let u_global = (m << (FORS_A - 1 - h)) + parent_local;
                    node = eng.compress_at_n(&pair_blk, t_fors_node(j, u8::try_from(h + 1).expect("h + 1 <= 9"), u16::try_from(u_global).expect("u < 4096")));
                    idx = parent_local;
                    if h + 1 == FORS_A {
                        roots[m] = node;
                    }
                }
            }
        }
    }

    fold_h_commit(&eng, j, &roots)
}
