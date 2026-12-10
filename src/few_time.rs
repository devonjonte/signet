#[cfg(feature = "std")]
use crate::params::{DOM_FORS_LEAF, DOM_FORS_NODE, FORS_A, FORS_K, FORS_T, N, PublicKey, SecretKey, addr_fors, bin_fold_fors, heap_id, pack_c2};
#[cfg(not(feature = "std"))]
use crate::params::{DOM_FORS_LEAF, DOM_FORS_NODE, FORS_A, FORS_K, FORS_T, N, SecretKey, addr_fors, bin_fold_fors, hash_c1_single, hash_c2_single_n, heap_id};
#[cfg(feature = "std")]
use crate::params::{hash_c1_single, hash_c2_single_n};
use blake3_servil_core::throughput::TreeHasher;

#[cfg(feature = "std")]
pub(crate) struct ForsSig {
    pub(crate) fors_sk: [[u8; N]; FORS_K],
    pub(crate) fors_auth: [[[u8; N]; FORS_K]; FORS_A], // wave-major [h=0..9][r=0..14]
    pub(crate) fors_root: [u8; N],
}

#[cfg(feature = "std")]
struct ForsScratch {
    pairs: std::vec::Vec<[u8; 32]>,
    c1_addrs: std::vec::Vec<u64>,
    nodes_a: std::vec::Vec<[u8; N]>,
    nodes_b: std::vec::Vec<[u8; N]>,
    c2_in: std::vec::Vec<[u8; 40]>,
}

#[cfg(feature = "std")]
impl ForsScratch {
    fn new() -> Self {
        Self {
            pairs: std::vec![[0u8; 32]; FORS_T / 2],
            c1_addrs: std::vec![0u64; FORS_T],
            nodes_a: std::vec![[0u8; N]; FORS_T],
            nodes_b: std::vec![[0u8; N]; FORS_T / 2],
            c2_in: std::vec![[0u8; 40]; FORS_T / 2],
        }
    }
}

#[cfg(feature = "std")]
std::thread_local! {
    static FORS_SCRATCH: core::cell::RefCell<Option<std::boxed::Box<ForsScratch>>> = const { core::cell::RefCell::new(None) };
}

#[cfg(feature = "std")]
fn with_fors_scratch<R>(f: impl FnOnce(&mut ForsScratch) -> R) -> R {
    FORS_SCRATCH.with(|cell| {
        if let Ok(mut guard) = cell.try_borrow_mut() {
            let sc = guard.get_or_insert_with(|| std::boxed::Box::new(ForsScratch::new()));
            f(sc)
        } else {
            let mut fallback = ForsScratch::new();
            f(&mut fallback)
        }
    })
}

/// Host wide-SIMD FORS signing (`15 × 2^{10}` leaves):
/// - Generates each tree's `512` 32-byte `0x4` secret pairs via `Packed<8>` (`hash_many`)
/// - Hashes all `1,024` `0x5` leaves via `chain24_addr8(steps = 1)`
/// - Folds levels `h = 1..=5` (`512 -> 256 -> 128 -> 64 -> 32`, exact multiples of 32/16/8) per
///   tree in `Packed<40>` inside L1D, and batches the upper levels `h = 6..=10` across all 15
///   trees simultaneously (`240 -> 120 -> 60 -> 30 -> 15` lanes) for full SIMD utilization.
#[cfg(feature = "std")]
pub(crate) fn fors_sign_host(sk: &SecretKey, pk: &PublicKey, leaf: u64, fidx: &[u16; FORS_K]) -> ForsSig {
    with_fors_scratch(|sc| fors_sign_host_with(sk, pk, leaf, fidx, sc))
}

#[cfg(feature = "std")]
fn fors_sign_host_with(sk: &SecretKey, pk: &PublicKey, leaf: u64, fidx: &[u16; FORS_K], sc: &mut ForsScratch) -> ForsSig {
    let sk_th = sk.sk_bulk();
    let pub_th = pk.pub_bulk();

    let mut fors_sk = [[0u8; N]; FORS_K];
    let mut fors_auth = [[[0u8; N]; FORS_K]; FORS_A];

    // Hold level h = 5 (32 nodes per tree × 15 trees = 480 nodes = 7,680 B, L1D-resident) so
    // h = 1..=5 stay exact multiples of 32/16/8 and h = 6..=10 batch across all 15 trees at once!
    const SPLIT_H: usize = 5;
    const SPLIT_NODES: usize = 1 << (FORS_A - SPLIT_H); // 32
    let mut top_nodes = [[[0u8; N]; SPLIT_NODES]; FORS_K];

    for r in 0..FORS_K {
        let r_u8 = u8::try_from(r).expect("r < 15");
        let target = usize::from(fidx[r]);

        // 1. 512 Packed<8> secret-pair calls (`0x4`) -> 1,024 contiguous 16 B FORS secrets.
        sk.fors_prf_pairs_bulk(&sk_th, leaf, r_u8, 0, &mut sc.pairs);
        let (sk_leaves, rem) = sc.pairs.as_flattened().as_chunks::<N>();
        assert!(rem.is_empty());
        fors_sk[r] = sk_leaves[target];

        // 2. Zero-copy 1,024 FORS leaf hashes (`0x5`) via chain24_addr8(steps = 1) directly from `pairs`!
        for (idx, dst) in sc.c1_addrs.iter_mut().enumerate() {
            *dst = addr_fors(DOM_FORS_LEAF, leaf, r_u8, u16::try_from(idx).expect("idx < 1024"));
        }
        pub_th.compress_chains_24_addr8_trunc16(sk_leaves, &sc.c1_addrs, 1, &mut sc.nodes_a);

        // 3. Fold levels h = 1..=SPLIT_H (`512 -> 256 -> 128 -> 64 -> 32`) via Packed<40>.
        let mut cur_len = FORS_T;
        let mut pos = target;
        let mut src_is_a = true;
        for h in 1..=SPLIT_H {
            let sib_idx = pos ^ 1;
            let parent_cnt = cur_len >> 1;
            if src_is_a {
                fors_auth[h - 1][r] = sc.nodes_a[sib_idx];
                for u in 0..parent_cnt {
                    let hid = heap_id(FORS_A, h, u);
                    pack_c2(&mut sc.c2_in[u], &sc.nodes_a[2 * u], &sc.nodes_a[2 * u + 1], addr_fors(DOM_FORS_NODE, leaf, r_u8, hid));
                }
                pub_th.hash_many_trunc16(&sc.c2_in[..parent_cnt], &mut sc.nodes_b[..parent_cnt]);
            } else {
                fors_auth[h - 1][r] = sc.nodes_b[sib_idx];
                for u in 0..parent_cnt {
                    let hid = heap_id(FORS_A, h, u);
                    pack_c2(&mut sc.c2_in[u], &sc.nodes_b[2 * u], &sc.nodes_b[2 * u + 1], addr_fors(DOM_FORS_NODE, leaf, r_u8, hid));
                }
                pub_th.hash_many_trunc16(&sc.c2_in[..parent_cnt], &mut sc.nodes_a[..parent_cnt]);
            }
            src_is_a = !src_is_a;
            cur_len = parent_cnt;
            pos >>= 1;
        }
        if src_is_a {
            top_nodes[r].copy_from_slice(&sc.nodes_a[..SPLIT_NODES]);
        } else {
            top_nodes[r].copy_from_slice(&sc.nodes_b[..SPLIT_NODES]);
        }
    }

    // 4. Batch upper levels h = 6..=10 across ALL 15 trees simultaneously (`240 -> 120 -> 60 -> 30 -> 15` lanes!).
    let mut per_tree = SPLIT_NODES;
    for h in (SPLIT_H + 1)..=FORS_A {
        let parent_cnt = per_tree >> 1;
        let mut wi = 0usize;
        for r in 0..FORS_K {
            let r_u8 = u8::try_from(r).expect("r < 15");
            let pos = usize::from(fidx[r]) >> (h - 1);
            fors_auth[h - 1][r] = top_nodes[r][pos ^ 1];
            for u in 0..parent_cnt {
                let hid = heap_id(FORS_A, h, u);
                pack_c2(&mut sc.c2_in[wi], &top_nodes[r][2 * u], &top_nodes[r][2 * u + 1], addr_fors(DOM_FORS_NODE, leaf, r_u8, hid));
                wi += 1;
            }
        }
        pub_th.hash_many_trunc16(&sc.c2_in[..wi], &mut sc.nodes_b[..wi]);
        let mut wo = 0usize;
        for row in &mut top_nodes {
            row[..parent_cnt].copy_from_slice(&sc.nodes_b[wo..wo + parent_cnt]);
            wo += parent_cnt;
        }
        per_tree = parent_cnt;
    }

    // Scrub raw FORS secret pairs before returning scratch to thread-local storage.
    sc.pairs.fill([0u8; 32]);
    core::hint::black_box(&sc.pairs);

    let mut fors_roots = [[0u8; N]; FORS_K];
    for r in 0..FORS_K {
        fors_roots[r] = top_nodes[r][0];
    }
    let fors_root = bin_fold_fors(&pub_th, leaf, &mut fors_roots);
    ForsSig { fors_sk, fors_auth, fors_root }
}

/// Zero-allocation low-RAM (`~400 B` stack!) streaming FORS signer for `CompactSignet`.
/// Writes `fors_sk` directly to `out_sk` and wave-major `fors_auth` directly into `out_auth_waves`.
pub(crate) fn fors_sign_compact(
    sk: &SecretKey,
    sk_th: &TreeHasher,
    pub_th: &TreeHasher,
    leaf: u64,
    fidx: &[u16; FORS_K],
    out_sk: &mut [u8],
    out_auth_waves: &mut [u8],
) -> [u8; N] {
    let mut fors_roots = [[0u8; N]; FORS_K];
    let mut stack = [[0u8; N]; FORS_A];

    for (r, root_slot) in fors_roots.iter_mut().enumerate() {
        let r_u8 = u8::try_from(r).expect("r < 15");
        let target = usize::from(fidx[r]);
        let mut root = [0u8; N];

        for p in 0..(FORS_T / 2) {
            let pair = sk.fors_prf_pair_single(sk_th, leaf, r_u8, u16::try_from(p).expect("p < 512"));
            for half in 0..2usize {
                let idx = 2 * p + half;
                let sk_leaf: &[u8; N] = pair[half * N..(half + 1) * N].try_into().expect("16 B");
                if idx == target {
                    out_sk[r * N..(r + 1) * N].copy_from_slice(sk_leaf);
                }
                let mut node = hash_c1_single(pub_th, sk_leaf, addr_fors(DOM_FORS_LEAF, leaf, r_u8, u16::try_from(idx).expect("idx < 1024")));
                if idx == (target ^ 1) {
                    let off = r * N;
                    out_auth_waves[off..off + N].copy_from_slice(&node);
                }
                let mut cur_u = idx;
                for (h, slot) in stack.iter_mut().enumerate() {
                    if (cur_u & 1) == 0 {
                        *slot = node;
                        break;
                    }
                    let parent_u = cur_u >> 1;
                    let parent_h = h + 1;
                    let hid = heap_id(FORS_A, parent_h, parent_u);
                    node = hash_c2_single_n(pub_th, slot, &node, addr_fors(DOM_FORS_NODE, leaf, r_u8, hid));
                    if parent_h < FORS_A && parent_u == ((target >> parent_h) ^ 1) {
                        let off = (parent_h * FORS_K + r) * N;
                        out_auth_waves[off..off + N].copy_from_slice(&node);
                    }
                    cur_u = parent_u;
                    if parent_h == FORS_A {
                        root = node;
                    }
                }
            }
        }
        *root_slot = root;
    }

    bin_fold_fors(pub_th, leaf, &mut fors_roots)
}
