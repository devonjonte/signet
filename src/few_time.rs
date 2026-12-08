//! Pure `FORS` (`k = 16` trees of height `a = 10`, `T = 1,024` leaves/tree, `16,384` leaves total)
//! and 4-ary `h_commit` (`16 -> 4 -> 1`) for `BLINCS-128` (`PID = 0x63`).
//!
//! Host signing selects the silicon-optimal tile width:
//! - On Apple Silicon (`target_os = "macos"`, 16–32 MiB L2 + SME2): single-wave `16`-tree
//!   execution (`1` XOF call + `1` strided leaf call + `10` Merkle calls across all `16,384` leaves).
//! - Everywhere else (512 KiB–2 MiB L2 on Zen 5 / Ice Lake / Zen 3 / AmpereOne): `8`-tree
//!   L2-hot tiling (`8,192` leaves = `128 KiB`/buffer) reduced to `h = 8` (`64` nodes) followed
//!   by unified full-SIMD cross-tile `h = 9` (`64 -> 32`) and `h = 10` (`32 -> 16`) folds.
//!
//! Embedded `#![no_std]` signing (`fors_sign_compact`) streams 4 leaves (= 1 exact `64 B` XOF
//! block, native 4-lane Cortex-M55 MVE alignment) at a time through a `10`-node Merkle stack.

use crate::engine::{Dispatch, HashEngine};
use crate::params::{FORS_A, FORS_K, FORS_T, IMPRINT_LEN, N, PublicKey, SecretKey, WAVE_OFFS, WIRE_FORS_LEAVES_OFF, t_fors_leaf, t_fors_node, t_h_commit};
#[cfg(feature = "std")]
use std::cell::RefCell;

#[cfg(feature = "std")]
pub(crate) struct ForsSigned {
    pub(crate) val0: [u8; N],
    pub(crate) raw_leaves: [[u8; N]; FORS_K],
    pub(crate) sibs: [[[u8; N]; FORS_A]; FORS_K],
}

/// 4-ary `h_commit`: fold the 16 FORS tree roots (`16 -> 4 -> 1`) into `val_0` (5 single-block compressions).
#[inline]
pub(crate) fn fold_h_commit(pub_eng: &HashEngine, j: u32, roots: &[[u8; N]; FORS_K]) -> [u8; N] {
    let (blk0, rem0) = roots.as_flattened().as_chunks::<64>();
    assert!(rem0.is_empty());
    let ctr0 = [t_h_commit(j, 0, 0), t_h_commit(j, 0, 1), t_h_commit(j, 0, 2), t_h_commit(j, 0, 3)];
    let mut mid4 = [[0u8; N]; 4];
    pub_eng.compress_many_64(blk0, &ctr0, &mut mid4);
    pub_eng.compress_at_n(mid4.as_flattened(), t_h_commit(j, 1, 0))
}

#[cfg(all(feature = "std", target_os = "macos"))]
const HOST_FORS_TILE_TREES: usize = 16;
#[cfg(all(feature = "std", not(target_os = "macos")))]
const HOST_FORS_TILE_TREES: usize = 8;

#[cfg(feature = "std")]
const HOST_FORS_TILE_LEAVES: usize = HOST_FORS_TILE_TREES * FORS_T;

#[cfg(feature = "std")]
struct ForsScratch {
    raw: Vec<[u8; N]>,
    cur: Vec<[u8; N]>,
    next: Vec<[u8; N]>,
}

#[cfg(feature = "std")]
thread_local! {
    static FORS_SCRATCH: RefCell<Option<ForsScratch>> = const { RefCell::new(None) };
}

#[cfg(feature = "std")]
impl ForsScratch {
    fn new() -> Self {
        Self { raw: vec![[0u8; N]; HOST_FORS_TILE_LEAVES], cur: vec![[0u8; N]; HOST_FORS_TILE_LEAVES], next: vec![[0u8; N]; HOST_FORS_TILE_LEAVES / 2] }
    }

    #[inline]
    fn with<R>(f: impl FnOnce(&mut Self) -> R) -> R {
        FORS_SCRATCH.with(|cell| {
            let mut slot = cell.borrow_mut();
            let s = slot.get_or_insert_with(Self::new);
            f(s)
        })
    }
}

/// Host FORS signing over all `16,384` leaves using thread-local reusable scratch, `64 B` XOF PRF,
/// zero-counter strided leaf hashing, and ping-pong sequential-counter Merkle reductions.
#[cfg(feature = "std")]
pub(crate) fn fors_sign_host(sk: &SecretKey, pk: &PublicKey, j: u32, fors_idx: &[u16; FORS_K]) -> ForsSigned {
    let pub_bulk = pk.engine(Dispatch::Bulk);
    let pub_oc = pk.engine(Dispatch::OnCore);

    let mut raw_leaves = [[0u8; N]; FORS_K];
    let mut sibs = [[[0u8; N]; FORS_A]; FORS_K];
    let mut roots = [[0u8; N]; FORS_K];

    ForsScratch::with(|sc| {
        if HOST_FORS_TILE_TREES == FORS_K {
            // Single-wave execution across all 16,384 leaves (Apple Silicon M4/M6 SME2).
            sk.fors_prf_range(j, 0, &mut sc.raw);
            for m in 0..FORS_K {
                raw_leaves[m] = sc.raw[m * FORS_T + usize::from(fors_idx[m])];
            }
            pub_bulk.compress_chains_16_strided(&sc.raw, t_fors_leaf(j, 0), 1, 1, &mut sc.cur);

            let mut stride = FORS_T;
            let mut in_cur = true;
            for h in 0..FORS_A {
                let np_tree = stride / 2;
                let tot = FORS_K * np_tree;
                let h_u8 = u8::try_from(h + 1).expect("h + 1 <= 10");
                let eng = if tot >= 32 { &pub_bulk } else { &pub_oc };
                if in_cur {
                    for (m, sib_row) in sibs.iter_mut().enumerate() {
                        sib_row[h] = sc.cur[m * stride + ((usize::from(fors_idx[m]) >> h) ^ 1)];
                    }
                    let (pairs, rem) = sc.cur[..FORS_K * stride].as_flattened().as_chunks::<32>();
                    assert!(rem.is_empty());
                    eng.compress_many_32_seq(pairs, t_fors_node(j, h_u8, 0), &mut sc.next[..tot]);
                } else {
                    for (m, sib_row) in sibs.iter_mut().enumerate() {
                        sib_row[h] = sc.next[m * stride + ((usize::from(fors_idx[m]) >> h) ^ 1)];
                    }
                    let (pairs, rem) = sc.next[..FORS_K * stride].as_flattened().as_chunks::<32>();
                    assert!(rem.is_empty());
                    eng.compress_many_32_seq(pairs, t_fors_node(j, h_u8, 0), &mut sc.cur[..tot]);
                }
                in_cur = !in_cur;
                stride = np_tree;
            }
            if in_cur {
                roots.copy_from_slice(&sc.cur[..FORS_K]);
            } else {
                roots.copy_from_slice(&sc.next[..FORS_K]);
            }
        } else {
            // L2-hot 8-tree tiling (128 KiB/buffer) down to h = 8 (64 nodes), then unified cross-tile h = 9 & 10.
            let mut top64 = [[0u8; N]; FORS_K * 4];
            for tile in 0..(FORS_K / HOST_FORS_TILE_TREES) {
                let m0 = tile * HOST_FORS_TILE_TREES;
                let leaf_base = m0 * FORS_T;
                let start_quad = u16::try_from(leaf_base / 4).expect("quad < 4096");
                let leaf_base_u16 = u16::try_from(leaf_base).expect("leaf < 16384");

                sk.fors_prf_range(j, start_quad, &mut sc.raw);
                for tm in 0..HOST_FORS_TILE_TREES {
                    raw_leaves[m0 + tm] = sc.raw[tm * FORS_T + usize::from(fors_idx[m0 + tm])];
                }
                pub_bulk.compress_chains_16_strided(&sc.raw, t_fors_leaf(j, leaf_base_u16), 1, 1, &mut sc.cur);

                let mut stride = FORS_T;
                let mut in_cur = true;
                for h in 0..8 {
                    let np_tree = stride / 2;
                    let tot = HOST_FORS_TILE_TREES * np_tree;
                    let h_u8 = u8::try_from(h + 1).expect("h + 1 <= 8");
                    let u_start = u16::try_from(m0 * np_tree).expect("u < 8192");
                    let eng = if tot >= 32 { &pub_bulk } else { &pub_oc };
                    if in_cur {
                        for (tm, sib_row) in sibs[m0..m0 + HOST_FORS_TILE_TREES].iter_mut().enumerate() {
                            sib_row[h] = sc.cur[tm * stride + ((usize::from(fors_idx[m0 + tm]) >> h) ^ 1)];
                        }
                        let (pairs, rem) = sc.cur[..HOST_FORS_TILE_TREES * stride].as_flattened().as_chunks::<32>();
                        assert!(rem.is_empty());
                        eng.compress_many_32_seq(pairs, t_fors_node(j, h_u8, u_start), &mut sc.next[..tot]);
                    } else {
                        for (tm, sib_row) in sibs[m0..m0 + HOST_FORS_TILE_TREES].iter_mut().enumerate() {
                            sib_row[h] = sc.next[tm * stride + ((usize::from(fors_idx[m0 + tm]) >> h) ^ 1)];
                        }
                        let (pairs, rem) = sc.next[..HOST_FORS_TILE_TREES * stride].as_flattened().as_chunks::<32>();
                        assert!(rem.is_empty());
                        eng.compress_many_32_seq(pairs, t_fors_node(j, h_u8, u_start), &mut sc.cur[..tot]);
                    }
                    in_cur = !in_cur;
                    stride = np_tree;
                }
                // After 8 iterations (even), result is in `sc.cur`!
                assert!(in_cur && stride == 4);
                top64[m0 * 4..(m0 + HOST_FORS_TILE_TREES) * 4].copy_from_slice(&sc.cur[..HOST_FORS_TILE_TREES * 4]);
            }

            // Cross-tile unified top two levels: h = 8 (64 -> 32) and h = 9 (32 -> 16).
            for m in 0..FORS_K {
                sibs[m][8] = top64[m * 4 + ((usize::from(fors_idx[m]) >> 8) ^ 1)];
            }
            let (pairs64, rem64) = top64.as_flattened().as_chunks::<32>();
            assert!(rem64.is_empty());
            let mut top32 = [[0u8; N]; FORS_K * 2];
            pub_bulk.compress_many_32_seq(pairs64, t_fors_node(j, 9, 0), &mut top32);

            for m in 0..FORS_K {
                sibs[m][9] = top32[m * 2 + ((usize::from(fors_idx[m]) >> 9) ^ 1)];
            }
            let (pairs32, rem32) = top32.as_flattened().as_chunks::<32>();
            assert!(rem32.is_empty());
            pub_oc.compress_many_32_seq(pairs32, t_fors_node(j, 10, 0), &mut roots);
        }
    });

    let val0 = fold_h_commit(&pub_oc, j, &roots);
    ForsSigned { val0, raw_leaves, sibs }
}

/// Zero-allocation `#![no_std]` FORS signing for [`crate::CompactSignet`]: streams each of the 16
/// `1,024`-leaf trees in 4-leaf mini-batches (= 1 exact `64 B` XOF block, native 4-lane Cortex-M55
/// MVE alignment) through a `10`-slot (`160 B`) Merkle stack and writes the 16 raw leaves and
/// 160 FORS siblings directly into `out`.
pub(crate) fn fors_sign_compact(sk: &SecretKey, pk: &PublicKey, j: u32, fors_idx: &[u16; FORS_K], out: &mut [u8; IMPRINT_LEN]) -> [u8; N] {
    let pub_eng = pk.engine(Dispatch::OnCore);
    let mut roots = [[0u8; N]; FORS_K];

    for (m, &target_u16) in fors_idx.iter().enumerate() {
        let target = usize::from(target_u16);
        let mut stack = [[0u8; N]; FORS_A];
        let mut root = [0u8; N];
        let mut raw4 = [[0u8; N]; 4];
        let mut leaf4 = [[0u8; N]; 4];

        for quad_local in 0..(FORS_T / 4) {
            let local_base = quad_local * 4;
            let global_leaf_base = m * FORS_T + local_base;
            let start_quad = u16::try_from(global_leaf_base / 4).expect("quad < 4096");
            sk.fors_prf_range(j, start_quad, &mut raw4);
            for (k, raw_leaf) in raw4.iter().enumerate() {
                if local_base + k == target {
                    let off = WIRE_FORS_LEAVES_OFF + m * N;
                    out[off..off + N].copy_from_slice(raw_leaf);
                }
            }
            let base_leaf_u16 = u16::try_from(global_leaf_base).expect("leaf < 16384");
            pub_eng.compress_chains_16_strided(&raw4, t_fors_leaf(j, base_leaf_u16), 1, 1, &mut leaf4);

            for (k, &leaf_node) in leaf4.iter().enumerate() {
                let mut node = leaf_node;
                let mut idx = local_base + k;
                for (h, slot) in stack.iter_mut().enumerate() {
                    if idx == ((target >> h) ^ 1) {
                        let off = WAVE_OFFS[h] + m * N;
                        out[off..off + N].copy_from_slice(&node);
                    }
                    if (idx & 1) == 0 {
                        *slot = node;
                        break;
                    }
                    let mut pair = [0u8; 32];
                    pair[..N].copy_from_slice(slot);
                    pair[N..].copy_from_slice(&node);
                    let parent_local = idx >> 1;
                    let parent_h = h + 1;
                    let u_global = (m << (FORS_A - parent_h)) + parent_local;
                    node = pub_eng.compress_at_n(&pair, t_fors_node(j, u8::try_from(parent_h).expect("h <= 10"), u16::try_from(u_global).expect("u < 8192")));
                    idx = parent_local;
                    if parent_h == FORS_A {
                        root = node;
                    }
                }
            }
        }
        roots[m] = root;
    }

    fold_h_commit(&pub_eng, j, &roots)
}
