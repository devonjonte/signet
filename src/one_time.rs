#[cfg(feature = "std")]
use std::cell::Cell;

#[cfg(feature = "std")]
use blake3_servil_core::throughput::Block;

use crate::coding::encode_wots;
use crate::engine::HashEngine;
#[cfg(feature = "std")]
use crate::engine::{BULK_BATCH_MIN, Dispatch};
#[cfg(feature = "std")]
use crate::few_time::fors_sign;
use crate::params::{BottomAddr, DomainTag, Layer, N, WOTS_LAYER_LEN, WOTS_LEN, WOTS_STEPS, domain_header, domain_prefix12};
#[cfg(feature = "std")]
use crate::params::{
    FORS_SECTION_LEN, HT_LAYERS, HT_LOW_HEIGHT, HT_LOW_LAYERS, HT_LOW_LEAVES, HT_TOP_HEIGHT, HT_TOP_LEAVES, IMPRINT_LEN, PublicKey, SALT_LEN, SecretKey,
    TOP_CACHE_SUB_HEIGHT, TOP_CACHE_SUB_SLOTS, TOP_CACHE_SUBTREES, TOP_CACHE_TOP_SLOTS, TOP_CACHE_TOTAL_SLOTS, WIRE_FORS_OFF, WIRE_SALT_OFF, WOTS_PAIRS,
    pack_32, pack_48,
};

#[cfg(feature = "std")]
const WOTS_TILE_LEAVES: usize = 128;
#[cfg(feature = "std")]
const WOTS_TILES_PER_LOW_LAYER: usize = HT_LOW_LEAVES / WOTS_TILE_LEAVES;
#[cfg(feature = "std")]
pub(crate) const WOTS_SCRATCH_MAX_LEAVES: usize = WOTS_TILE_LEAVES + 1;
#[cfg(feature = "std")]
pub(crate) const WOTS_SCRATCH_PAIRS: usize = WOTS_SCRATCH_MAX_LEAVES * WOTS_PAIRS;
#[cfg(feature = "std")]
pub(crate) const WOTS_SCRATCH_CHAINS: usize = WOTS_SCRATCH_MAX_LEAVES * WOTS_LEN;
#[cfg(feature = "std")]
const SIGN_BULK_LEAVES: usize = HT_LOW_LAYERS * HT_LOW_LEAVES + 1;
#[cfg(feature = "std")]
const SIGN_ACTIVE_CHAINS: usize = HT_LAYERS * WOTS_LEN;

// Single contiguous cache-line-aligned arena in 16-byte blocks (`476.94 KiB`, 0 B stack):
//   [leaf_pks: 392 | pairs: 6192 | states: 6192 | work32_48: 12384 | hdr_or_a: 3096 | buf_b: 1552]
// Every sub-slice starts on a 128-byte boundary (exact cache-line alignment on both x86-64 64 B and Apple 128 B).
// FORS 4-tree batched signing reuses the same arena (`304 KiB <= 476.94 KiB`) with zero extra allocations.
#[cfg(feature = "std")]
const ALIGN_BLOCKS: usize = 8;
#[cfg(feature = "std")]
const ARENA_LEAF_PKS: usize = SIGN_BULK_LEAVES.next_multiple_of(ALIGN_BLOCKS);
#[cfg(feature = "std")]
const ARENA_PAIRS_BLOCKS: usize = WOTS_SCRATCH_PAIRS * 2;
#[cfg(feature = "std")]
const ARENA_STATES_BLOCKS: usize = WOTS_SCRATCH_CHAINS;
#[cfg(feature = "std")]
const ARENA_WORK32_48_BLOCKS: usize = WOTS_SCRATCH_CHAINS * 2;
#[cfg(feature = "std")]
const ARENA_HDR_A_BLOCKS: usize = WOTS_SCRATCH_PAIRS;
#[cfg(feature = "std")]
const ARENA_BUF_B_BLOCKS: usize = (WOTS_SCRATCH_MAX_LEAVES * (WOTS_PAIRS / 2)).next_multiple_of(ALIGN_BLOCKS);
#[cfg(feature = "std")]
const ARENA_TOTAL_BLOCKS: usize = ARENA_LEAF_PKS + ARENA_PAIRS_BLOCKS + ARENA_STATES_BLOCKS + ARENA_WORK32_48_BLOCKS + ARENA_HDR_A_BLOCKS + ARENA_BUF_B_BLOCKS;

#[cfg(feature = "std")]
const _: () = {
    use crate::few_time::{FORS_BATCH_LEAVES, FORS_FRONTIER_WIDTH, FORS_TREE_PAIRS};
    use crate::params::FORS_K;
    assert!(HT_TOP_LEAVES.is_multiple_of(WOTS_TILE_LEAVES));
    assert!(HT_LOW_LEAVES.is_multiple_of(WOTS_TILE_LEAVES) && WOTS_TILES_PER_LOW_LAYER == 1);
    assert!(SIGN_BULK_LEAVES == 385 && SIGN_ACTIVE_CHAINS == 192);
    assert!(WOTS_LEN == 2 * WOTS_PAIRS && WOTS_PAIRS == 24);
    assert!(WOTS_SCRATCH_MAX_LEAVES == 129 && WOTS_SCRATCH_PAIRS == 3_096 && WOTS_SCRATCH_CHAINS == 6_192);
    assert!(ARENA_WORK32_48_BLOCKS >= WOTS_SCRATCH_PAIRS * 3);
    assert!(ARENA_BUF_B_BLOCKS >= HT_LOW_LAYERS * (HT_LOW_LEAVES / 2));
    assert!(ARENA_TOTAL_BLOCKS == 29_808 && ARENA_TOTAL_BLOCKS.is_multiple_of(ALIGN_BLOCKS));
    assert!(ARENA_LEAF_PKS.is_multiple_of(ALIGN_BLOCKS) && ARENA_PAIRS_BLOCKS.is_multiple_of(ALIGN_BLOCKS));
    assert!(ARENA_STATES_BLOCKS.is_multiple_of(ALIGN_BLOCKS) && ARENA_WORK32_48_BLOCKS.is_multiple_of(ALIGN_BLOCKS));
    assert!(ARENA_HDR_A_BLOCKS.is_multiple_of(ALIGN_BLOCKS) && ARENA_BUF_B_BLOCKS.is_multiple_of(ALIGN_BLOCKS));
    let fors_blocks = FORS_TREE_PAIRS * 2 + FORS_BATCH_LEAVES * 2 + FORS_BATCH_LEAVES + FORS_TREE_PAIRS + FORS_K * FORS_FRONTIER_WIDTH;
    assert!(fors_blocks == 19_456 && fors_blocks <= ARENA_TOTAL_BLOCKS);
    assert!(TOP_CACHE_SUBTREES * TOP_CACHE_SUB_SLOTS == HT_TOP_LEAVES);
    assert!(TOP_CACHE_TOTAL_SLOTS == 16_512 && TOP_CACHE_TOTAL_SLOTS.is_multiple_of(ALIGN_BLOCKS));
    assert!(TOP_CACHE_SUB_SLOTS == 2 * WOTS_TILE_LEAVES);
};

/// 2-level van Emde Boas layer-3 internal Merkle cache (`258 KiB` 64-byte cache-line-aligned heap
/// slice via `blake3_servil_core::throughput::Block`, `0 B` stack).
///
/// Every signature touches at most `2` Apple `16 KiB` pages (`2` x86 `4 KiB` pages): the
/// permanently L1-hot `2 KiB` top block (`h = 8..=13`) plus one contiguous `4 KiB` subtree block
/// (`h = 1..=7`) for `sub = top_local >> 8`.
#[cfg(feature = "std")]
pub(crate) struct TopCache(Box<[Block]>);

#[cfg(feature = "std")]
#[inline]
fn blocks_as_16(blocks: &[Block]) -> &[[u8; N]] {
    let (chunks, rem) = Block::bytes(blocks).as_chunks::<N>();
    assert!(rem.is_empty());
    chunks
}

#[cfg(feature = "std")]
#[inline]
fn blocks_as_16_mut(blocks: &mut [Block]) -> &mut [[u8; N]] {
    let (chunks, rem) = Block::bytes_mut(blocks).as_chunks_mut::<N>();
    assert!(rem.is_empty());
    chunks
}

#[cfg(feature = "std")]
impl TopCache {
    #[inline]
    pub(crate) fn root(&self) -> &[u8; N] {
        &blocks_as_16(&self.0)[1]
    }

    fn write_auth_siblings(&self, top_local: usize, dst: &mut [u8]) {
        assert!(top_local < HT_TOP_LEAVES && dst.len() == (HT_TOP_HEIGHT - 1) * N);
        let slots = blocks_as_16(&self.0);
        let sub = top_local >> 8;
        let sub_base = TOP_CACHE_TOP_SLOTS + sub * TOP_CACHE_SUB_SLOTS;
        let mut idx = (TOP_CACHE_SUB_SLOTS / 2) + ((top_local & 0xFF) >> 1);
        for h in 0..TOP_CACHE_SUB_HEIGHT {
            dst[h * N..(h + 1) * N].copy_from_slice(&slots[sub_base + (idx ^ 1)]);
            idx >>= 1;
        }
        let mut top_idx = TOP_CACHE_SUBTREES + sub;
        for h in TOP_CACHE_SUB_HEIGHT..(HT_TOP_HEIGHT - 1) {
            dst[h * N..(h + 1) * N].copy_from_slice(&slots[top_idx ^ 1]);
            top_idx >>= 1;
        }
    }
}

/// Single contiguous 64-byte cache-line-aligned thread-local signing scratch arena (`0 B` stack)
/// shared across 4-tree FORS batch signing, 128-leaf WOTS tiling, lower-HT folding, and active chains.
#[cfg(feature = "std")]
pub(crate) struct WotsTileScratch {
    arena: Box<[Block]>,
}

#[cfg(feature = "std")]
#[inline]
fn as_chunks_32_mut(blocks: &mut [[u8; N]]) -> &mut [[u8; 32]] {
    let (chunks, rem) = blocks.as_flattened_mut().as_chunks_mut::<32>();
    assert!(rem.is_empty());
    chunks
}

#[cfg(feature = "std")]
#[inline]
fn as_chunks_48_mut(blocks: &mut [[u8; N]]) -> &mut [[u8; 48]] {
    let (chunks, rem) = blocks.as_flattened_mut().as_chunks_mut::<48>();
    assert!(rem.is_empty());
    chunks
}

#[cfg(feature = "std")]
#[inline]
fn as_chunks_64_mut(blocks: &mut [[u8; N]]) -> &mut [[u8; 64]] {
    let (chunks, rem) = blocks.as_flattened_mut().as_chunks_mut::<64>();
    assert!(rem.is_empty());
    chunks
}

#[cfg(feature = "std")]
pub(crate) struct ForsViews<'a> {
    pub(crate) pairs: &'a mut [[u8; 32]],
    pub(crate) b32: &'a mut [[u8; 32]],
    pub(crate) cur: &'a mut [[u8; N]],
    pub(crate) next: &'a mut [[u8; N]],
    pub(crate) frontier: &'a mut [[u8; N]],
}

#[cfg(feature = "std")]
struct WotsChainViews<'a> {
    pairs: &'a mut [[u8; 32]],
    states: &'a mut [[u8; N]],
    chain_in: &'a mut [[u8; 32]],
    prf_hdrs: &'a mut [[u8; 16]],
}

#[cfg(feature = "std")]
struct WotsTernaryFoldViews<'a> {
    states: &'a [[u8; N]],
    work_blk: &'a mut [[u8; N]],
    buf_a: &'a mut [[u8; N]],
    buf_b: &'a mut [[u8; N]],
}

#[cfg(feature = "std")]
struct LowerFoldViews<'a> {
    leaf_pks: &'a mut [[u8; N]],
    msgs48: &'a mut [[u8; 48]],
    buf_b: &'a mut [[u8; N]],
}

#[cfg(feature = "std")]
impl WotsTileScratch {
    fn new() -> Self {
        Self { arena: vec![Block::ZERO; ARENA_TOTAL_BLOCKS / 4].into_boxed_slice() }
    }

    /// Borrow disjoint L2-resident slices `(pairs[2048], b32[4096], cur[4096], next[2048], frontier[1024])`
    /// (`304 KiB <= 476.94 KiB` arena) for 4-tree batched `fors_sign`.
    pub(crate) fn fors_views(&mut self) -> ForsViews<'_> {
        use crate::few_time::{FORS_BATCH_LEAVES, FORS_FRONTIER_WIDTH, FORS_TREE_PAIRS};
        use crate::params::FORS_K;
        let arena = blocks_as_16_mut(&mut self.arena);
        let (pairs_blk, rest) = arena.split_at_mut(FORS_TREE_PAIRS * 2);
        let (b32_blk, rest) = rest.split_at_mut(FORS_BATCH_LEAVES * 2);
        let (cur, rest) = rest.split_at_mut(FORS_BATCH_LEAVES);
        let (next, rest) = rest.split_at_mut(FORS_TREE_PAIRS);
        let frontier = &mut rest[..FORS_K * FORS_FRONTIER_WIDTH];
        ForsViews { pairs: as_chunks_32_mut(pairs_blk), b32: as_chunks_32_mut(b32_blk), cur, next, frontier }
    }

    fn leaf_pks_mut(&mut self) -> &mut [[u8; N]] {
        &mut blocks_as_16_mut(&mut self.arena)[..SIGN_BULK_LEAVES]
    }

    fn pairs(&self) -> &[[u8; 32]] {
        let blk = &blocks_as_16(&self.arena)[ARENA_LEAF_PKS..ARENA_LEAF_PKS + ARENA_PAIRS_BLOCKS];
        let (chunks, rem) = blk.as_flattened().as_chunks::<32>();
        assert!(rem.is_empty());
        chunks
    }

    fn wots_chain_views(&mut self) -> WotsChainViews<'_> {
        let rest = &mut blocks_as_16_mut(&mut self.arena)[ARENA_LEAF_PKS..];
        let (pairs_blk, rest) = rest.split_at_mut(ARENA_PAIRS_BLOCKS);
        let (states, rest) = rest.split_at_mut(ARENA_STATES_BLOCKS);
        let (chain_blk, rest) = rest.split_at_mut(ARENA_WORK32_48_BLOCKS);
        let prf_hdrs = &mut rest[..ARENA_HDR_A_BLOCKS];
        WotsChainViews { pairs: as_chunks_32_mut(pairs_blk), states, chain_in: as_chunks_32_mut(chain_blk), prf_hdrs }
    }

    fn wots_fold_ternary_views(&mut self) -> WotsTernaryFoldViews<'_> {
        let rest = &mut blocks_as_16_mut(&mut self.arena)[ARENA_LEAF_PKS + ARENA_PAIRS_BLOCKS..];
        let (states, rest) = rest.split_at_mut(ARENA_STATES_BLOCKS);
        let (work_blk, rest) = rest.split_at_mut(ARENA_WORK32_48_BLOCKS);
        let (buf_a, rest) = rest.split_at_mut(ARENA_HDR_A_BLOCKS);
        let buf_b = &mut rest[..ARENA_BUF_B_BLOCKS];
        WotsTernaryFoldViews { states, work_blk, buf_a, buf_b }
    }

    fn lower_fold_views(&mut self) -> LowerFoldViews<'_> {
        let (leaf_pks, rest) = blocks_as_16_mut(&mut self.arena).split_at_mut(ARENA_LEAF_PKS);
        let rest = &mut rest[ARENA_PAIRS_BLOCKS + ARENA_STATES_BLOCKS..];
        let (work_blk, rest) = rest.split_at_mut(ARENA_WORK32_48_BLOCKS);
        let rest = &mut rest[ARENA_HDR_A_BLOCKS..];
        let buf_b = &mut rest[..ARENA_BUF_B_BLOCKS];
        LowerFoldViews { leaf_pks, msgs48: as_chunks_48_mut(&mut work_blk[..WOTS_SCRATCH_PAIRS * 3]), buf_b }
    }

    fn active_chain_views(&mut self) -> (&mut [[u8; 32]], &mut [[u8; N]]) {
        let rest = &mut blocks_as_16_mut(&mut self.arena)[ARENA_LEAF_PKS + ARENA_PAIRS_BLOCKS..];
        let (states, rest) = rest.split_at_mut(ARENA_STATES_BLOCKS);
        let chain_blk = &mut rest[..ARENA_WORK32_48_BLOCKS];
        (as_chunks_32_mut(chain_blk), states)
    }
}

#[cfg(feature = "std")]
thread_local! {
    /// Per-thread reusable scratch (`try_with` + `Cell::take()`/`set()` -> re-entrant safe,
    /// teardown-safe during TLS destruction, zero `Drop`, zero warm heap allocations).
    /// Retained until thread exit under Signet's crash-only no-zeroization policy (see `SECURITY.md`).
    static TILE_SCRATCH: Cell<Option<Box<WotsTileScratch>>> = const { Cell::new(None) };
}

#[cfg(feature = "std")]
fn with_tile_scratch<R>(f: impl FnOnce(&mut WotsTileScratch) -> R) -> R {
    let mut sc = TILE_SCRATCH.try_with(Cell::take).ok().flatten().unwrap_or_else(|| Box::new(WotsTileScratch::new()));
    let res = f(&mut sc);
    let _ = TILE_SCRATCH.try_with(|cell| cell.set(Some(sc)));
    res
}

/// Derive secret pairs, advance `15`-step Winternitz chains, and fold `WOTS_OTK_NODE` public keys
/// for one L1D-resident tile (`leaves.len() <= WOTS_SCRATCH_MAX_LEAVES`), leaving `sc.pairs()[..n*18]`
/// populated for the caller to extract any active leaf's secret pairs before the next tile.
#[cfg(feature = "std")]
fn compute_wots_tile(secret: &SecretKey, bulk: &HashEngine, leaves: &[(Layer, u64)], sc: &mut WotsTileScratch, out_pks: &mut [[u8; N]]) {
    let n_leaves = leaves.len();
    let n_pairs = n_leaves * WOTS_PAIRS;
    let n_chains = n_leaves * WOTS_LEN;
    assert_eq!(out_pks.len(), n_leaves);
    assert!(n_leaves <= WOTS_SCRATCH_MAX_LEAVES);

    {
        let WotsChainViews { pairs, states, chain_in, prf_hdrs } = sc.wots_chain_views();
        secret.derive_wots_secret_pairs_many(leaves, Dispatch::Bulk, &mut prf_hdrs[..n_pairs], &mut pairs[..n_pairs]);

        let mut slot = 0usize;
        for (idx, &(layer, global_idx)) in leaves.iter().enumerate() {
            let l_u8 = layer.as_u8();
            let pbase = idx * WOTS_PAIRS;
            for pair in 0..WOTS_PAIRS {
                let c0 = u8::try_from(2 * pair).unwrap();
                let c1 = c0 + 1;
                let s0: &[u8; N] = pairs[pbase + pair][..N].try_into().unwrap();
                let s1: &[u8; N] = pairs[pbase + pair][N..].try_into().unwrap();
                pack_32(&mut chain_in[slot], domain_header(DomainTag::ChainStep, l_u8, c0, global_idx, 0), s0);
                pack_32(&mut chain_in[slot + 1], domain_header(DomainTag::ChainStep, l_u8, c1, global_idx, 0), s1);
                slot += 2;
            }
        }
        assert_eq!(slot, n_chains);

        bulk.hash_chains_fixed(&chain_in[..n_chains], u32::from(WOTS_STEPS), &mut states[..n_chains]);
    }
    fold_wots_otk_bulk(bulk, leaves, sc, out_pks);
}

/// Fold `leaves.len()` groups of `48` Winternitz endpoints (in `sc.states[..n*48]`) into
/// `leaves.len()` 16-byte public keys via 4 levels of 3-ary `64 B` `08 WOTS_OTK_NODE`
/// (`48 -> 16 -> 6 -> 2 -> 1`, 24 comps/leaf, strictly keyed `64 B -> 32 B`, zero XOF).
#[cfg(feature = "std")]
fn fold_wots_otk_bulk(engine: &HashEngine, leaves: &[(Layer, u64)], sc: &mut WotsTileScratch, out: &mut [[u8; N]]) {
    use crate::params::pack_64;
    let n_leaves = leaves.len();
    assert_eq!(out.len(), n_leaves);
    let WotsTernaryFoldViews { states, work_blk, buf_a, buf_b } = sc.wots_fold_ternary_views();

    // h = 0: 48 -> 16 (states -> buf_a[..n*16], 16 x 64 B triples/leaf)
    let count0 = n_leaves * 16;
    {
        let msgs64 = as_chunks_64_mut(&mut work_blk[..count0 * 4]);
        for (idx, &(layer, global_idx)) in leaves.iter().enumerate() {
            let l_u8 = layer.as_u8();
            let src = idx * WOTS_LEN;
            let dst = idx * 16;
            for u in 0..16usize {
                pack_64(
                    &mut msgs64[dst + u],
                    domain_header(DomainTag::WotsOtkNode, l_u8, 0, global_idx, u32::try_from(u).unwrap()),
                    &states[src + 3 * u],
                    &states[src + 3 * u + 1],
                    &states[src + 3 * u + 2],
                );
            }
        }
        engine.hash_many_64(msgs64, &mut buf_a[..count0]);
    }

    // h = 1: 16 -> 5 triples in buf_b[..n*5] (buf_a[idx*16 + 15] stays promoted in place!)
    let count1 = n_leaves * 5;
    {
        let msgs64 = as_chunks_64_mut(&mut work_blk[..count1 * 4]);
        for (idx, &(layer, global_idx)) in leaves.iter().enumerate() {
            let l_u8 = layer.as_u8();
            let src = idx * 16;
            let dst = idx * 5;
            for u in 0..5usize {
                pack_64(
                    &mut msgs64[dst + u],
                    domain_header(DomainTag::WotsOtkNode, l_u8, 1, global_idx, u32::try_from(u).unwrap()),
                    &buf_a[src + 3 * u],
                    &buf_a[src + 3 * u + 1],
                    &buf_a[src + 3 * u + 2],
                );
            }
        }
        engine.hash_many_64(msgs64, &mut buf_b[..count1]);
    }

    // h = 2: 6 (5 from buf_b + promoted buf_a[idx*16+15]) -> 2 triples in buf_a[..n*2]
    let count2 = n_leaves * 2;
    {
        let msgs64 = as_chunks_64_mut(&mut work_blk[..count2 * 4]);
        for (idx, &(layer, global_idx)) in leaves.iter().enumerate() {
            let l_u8 = layer.as_u8();
            let src = idx * 5;
            let promoted = &buf_a[idx * 16 + 15];
            pack_64(&mut msgs64[idx * 2], domain_header(DomainTag::WotsOtkNode, l_u8, 2, global_idx, 0), &buf_b[src], &buf_b[src + 1], &buf_b[src + 2]);
            pack_64(&mut msgs64[idx * 2 + 1], domain_header(DomainTag::WotsOtkNode, l_u8, 2, global_idx, 1), &buf_b[src + 3], &buf_b[src + 4], promoted);
        }
        engine.hash_many_64(msgs64, &mut buf_a[..count2]);
    }

    // h = 3: 2 -> 1 pair (48 B) -> WOTS public key!
    {
        let msgs48 = as_chunks_48_mut(&mut work_blk[..n_leaves * 3]);
        for (idx, &(layer, global_idx)) in leaves.iter().enumerate() {
            pack_48(&mut msgs48[idx], domain_header(DomainTag::WotsOtkNode, layer.as_u8(), 3, global_idx, 0), &buf_a[idx * 2], &buf_a[idx * 2 + 1]);
        }
        engine.hash_many_48(msgs48, out);
    }
}

/// Zero-allocation stack-batched single-leaf 3-ary `64 B` `WOTS_OTK_NODE` fold
/// (`48 -> 16 -> 6 -> 2 -> 1`, 24 compressions exact, strictly keyed `64 B -> 32 B`, zero XOF).
pub(crate) fn fold_wots_otk_single(engine: &HashEngine, layer: Layer, global_idx: u64, endpoints: &[[u8; N]; WOTS_LEN]) -> [u8; N] {
    use crate::params::pack_64;
    let l_u8 = layer.as_u8();
    let mut msgs64 = [[0u8; 64]; 16];
    let mut b16 = [[0u8; N]; 16];
    // h = 0: 48 -> 16 (16 x 64 B triples = 1 exact 16-lane AVX-512 wave!)
    for (u, dst) in msgs64.iter_mut().enumerate() {
        pack_64(
            dst,
            domain_header(DomainTag::WotsOtkNode, l_u8, 0, global_idx, u32::try_from(u).unwrap()),
            &endpoints[3 * u],
            &endpoints[3 * u + 1],
            &endpoints[3 * u + 2],
        );
    }
    engine.hash_many_64(&msgs64, &mut b16);

    // h = 1: 16 -> 6 (5 triples + promote b16[15])
    let mut b6 = [[0u8; N]; 6];
    for (u, dst) in msgs64[..5].iter_mut().enumerate() {
        pack_64(dst, domain_header(DomainTag::WotsOtkNode, l_u8, 1, global_idx, u32::try_from(u).unwrap()), &b16[3 * u], &b16[3 * u + 1], &b16[3 * u + 2]);
    }
    engine.hash_many_64(&msgs64[..5], &mut b6[..5]);
    b6[5] = b16[15];

    // h = 2: 6 -> 2 (2 triples)
    let mut b2 = [[0u8; N]; 2];
    for (u, dst) in msgs64[..2].iter_mut().enumerate() {
        pack_64(dst, domain_header(DomainTag::WotsOtkNode, l_u8, 2, global_idx, u32::try_from(u).unwrap()), &b6[3 * u], &b6[3 * u + 1], &b6[3 * u + 2]);
    }
    engine.hash_many_64(&msgs64[..2], &mut b2);

    // h = 3: 2 -> 1 pair (48 B)
    let prefix = domain_prefix12(DomainTag::WotsOtkNode, l_u8, 3, global_idx);
    engine.hash_merkle_path(&prefix, 3, 0, &b2[0], &b2[1..2])
}

/// Build the `258 KiB` 2-level van Emde Boas top-layer (`l = 3`, height 14) internal Merkle cache
/// (`h = 1..=14`) using `128`-leaf SIMD tiling and wide cross-tree `hash_pairs_16_trunc16` waves
/// (minimizing SME2 `smstart`/`smstop` transitions on Apple Silicon; `6,307,839` compressions exact,
/// 64-byte cache-line-aligned `Block` storage, zero `Drop`).
#[cfg(feature = "std")]
pub(crate) fn build_top_cache(secret: &SecretKey, public: &PublicKey) -> TopCache {
    let bulk = public.engine(Dispatch::Bulk);
    let core = public.engine(Dispatch::OnCore);
    let top_u8 = Layer::TOP.as_u8();

    let mut leaves_box = vec![Block::ZERO; HT_TOP_LEAVES / 4].into_boxed_slice();
    let leaves = blocks_as_16_mut(&mut leaves_box);
    with_tile_scratch(|sc| {
        let mut tile_ids = [(Layer::TOP, 0u64); WOTS_TILE_LEAVES];
        let mut leaf_base = 0usize;
        while leaf_base < HT_TOP_LEAVES {
            let leaf_end = leaf_base + WOTS_TILE_LEAVES;
            for (slot, l) in tile_ids.iter_mut().zip(leaf_base..leaf_end) {
                *slot = (Layer::TOP, u64::try_from(l).unwrap());
            }
            compute_wots_tile(secret, &bulk, &tile_ids, sc, &mut leaves[leaf_base..leaf_end]);
            leaf_base = leaf_end;
        }
    });

    // Fold height-14 Merkle tree in wide zero-copy `hash_pairs_16_trunc16` waves:
    // heights `1..=7` scatter into the 64 contiguous 4 KiB subtree blocks (`slots[128..]`);
    // heights `8..=14` fold directly in `slots[1..128]` (`slots[1] == root`).
    let mut slots_box = vec![Block::ZERO; TOP_CACHE_TOTAL_SLOTS / 4].into_boxed_slice();
    let slots = blocks_as_16_mut(&mut slots_box);
    let half = HT_TOP_LEAVES / 2;
    let mut level_a_box = vec![Block::ZERO; half / 4].into_boxed_slice();
    let mut level_b_box = vec![Block::ZERO; (half / 2) / 4].into_boxed_slice();
    let level_a = blocks_as_16_mut(&mut level_a_box);
    let level_b = blocks_as_16_mut(&mut level_b_box);

    let pfx0 = domain_prefix12(DomainTag::Node, top_u8, 0, 0);
    bulk.hash_pairs_16(&pfx0, 0, leaves, level_a);
    let mut width = half;
    let mut in_a = true;
    for h in 1..=TOP_CACHE_SUB_HEIGHT {
        let src: &[[u8; N]] = if in_a { &level_a[..width] } else { &level_b[..width] };
        let per_sub = TOP_CACHE_SUB_SLOTS >> h;
        for sub in 0..TOP_CACHE_SUBTREES {
            let dst = TOP_CACHE_TOP_SLOTS + sub * TOP_CACHE_SUB_SLOTS + per_sub;
            slots[dst..dst + per_sub].copy_from_slice(&src[sub * per_sub..(sub + 1) * per_sub]);
        }
        let h_u8 = u8::try_from(h).unwrap();
        let parents = width / 2;
        let prefix = domain_prefix12(DomainTag::Node, top_u8, h_u8, 0);
        let eng = if parents >= BULK_BATCH_MIN { &bulk } else { &core };
        if h == TOP_CACHE_SUB_HEIGHT {
            eng.hash_pairs_16(&prefix, 0, src, &mut slots[TOP_CACHE_SUBTREES..TOP_CACHE_TOP_SLOTS]);
        } else if in_a {
            eng.hash_pairs_16(&prefix, 0, &level_a[..width], &mut level_b[..parents]);
        } else {
            eng.hash_pairs_16(&prefix, 0, &level_b[..width], &mut level_a[..parents]);
        }
        in_a = !in_a;
        width = parents;
    }
    assert_eq!(width, TOP_CACHE_SUBTREES);

    let mut child_start = TOP_CACHE_SUBTREES;
    let mut child_count = TOP_CACHE_SUBTREES;
    for h in (TOP_CACHE_SUB_HEIGHT + 1)..HT_TOP_HEIGHT {
        let h_u8 = u8::try_from(h).unwrap();
        let parents = child_count / 2;
        let parent_start = child_start / 2;
        let (parent_area, child_area) = slots.split_at_mut(child_start);
        let prefix = domain_prefix12(DomainTag::Node, top_u8, h_u8, 0);
        if parents == 1 {
            parent_area[parent_start] = core.hash_merkle_path(&prefix, h_u8, 0, &child_area[0], &child_area[1..2]);
        } else {
            let eng = if parents >= BULK_BATCH_MIN { &bulk } else { &core };
            eng.hash_pairs_16(&prefix, 0, &child_area[..child_count], &mut parent_area[parent_start..parent_start + parents]);
        }
        child_start = parent_start;
        child_count = parents;
    }
    assert_eq!(child_start, 1);
    TopCache(slots_box)
}

/// Produce a complete 6,480-byte `BLINCS-BLAKE3-q1e10-128-hc8-f16a10-soa-t3-7-7-7-14` (`PID = 0x5F`) signature
/// in salt-first, section-grouped wire order `[R 32 B | FORS SoA 2,816 B | WOTS x 4 3,072 B | HT_SIBS 560 B]`.
#[cfg(feature = "std")]
pub(crate) fn sign_superwave(
    secret: &SecretKey,
    public: &PublicKey,
    r: &[u8; SALT_LEN],
    j: BottomAddr,
    x: &[u8; 32],
    top_cache: &TopCache,
) -> [u8; IMPRINT_LEN] {
    let bulk = public.engine(Dispatch::Bulk);
    let core = public.engine(Dispatch::OnCore);

    let mut sig = [0u8; IMPRINT_LEN];
    sig[WIRE_SALT_OFF..WIRE_SALT_OFF + SALT_LEN].copy_from_slice(r);

    with_tile_scratch(|sc| {
        // 1. Build the 16 FORS trees at J -> write `[32..2848)` and obtain `val_0`.
        let fors_slice: &mut [u8; FORS_SECTION_LEN] = (&mut sig[WIRE_FORS_OFF..WIRE_FORS_OFF + FORS_SECTION_LEN]).try_into().unwrap();
        let val0 = fors_sign(secret, public, j, x, sc, fors_slice);

        // 2. Compute coordinates across all 4 hypertree layers.
        let mut coords = [(0u64, 0u64, 0usize); HT_LAYERS];
        for layer in Layer::ALL {
            coords[layer.index()] = j.layer_coords(layer);
        }
        let (_, _, top_local) = coords[Layer::TOP.index()];
        let top_sib_leaf = top_local ^ 1;

        // 3. Process the 3 lower height-7 subtrees + layer-3 height-0 sibling leaf (`385` leaves = 3 tiles).
        let mut active_pairs = [[[0u8; 32]; WOTS_PAIRS]; HT_LAYERS];
        let mut ids_buf = [(Layer::TOP, 0u64); WOTS_SCRATCH_MAX_LEAVES];
        let mut tile_pks = [[0u8; N]; WOTS_SCRATCH_MAX_LEAVES];
        for layer in Layer::LOWER {
            let li = layer.index();
            let (_, tree, local) = coords[li];
            let base_idx = tree << HT_LOW_HEIGHT;
            let active_tile = local / WOTS_TILE_LEAVES;
            let active_in_tile = local % WOTS_TILE_LEAVES;
            for tile in 0..WOTS_TILES_PER_LOW_LAYER {
                let leaf_start = tile * WOTS_TILE_LEAVES;
                for (slot, leaf) in ids_buf[..WOTS_TILE_LEAVES].iter_mut().zip(leaf_start..leaf_start + WOTS_TILE_LEAVES) {
                    *slot = (layer, base_idx + u64::try_from(leaf).unwrap());
                }
                let is_last = li == HT_LOW_LAYERS - 1 && tile == WOTS_TILES_PER_LOW_LAYER - 1;
                let tile_len = if is_last {
                    ids_buf[WOTS_TILE_LEAVES] = (Layer::TOP, u64::try_from(top_sib_leaf).unwrap());
                    WOTS_SCRATCH_MAX_LEAVES
                } else {
                    WOTS_TILE_LEAVES
                };
                compute_wots_tile(secret, &bulk, &ids_buf[..tile_len], sc, &mut tile_pks[..tile_len]);
                let dst_base = li * HT_LOW_LEAVES + leaf_start;
                sc.leaf_pks_mut()[dst_base..dst_base + WOTS_TILE_LEAVES].copy_from_slice(&tile_pks[..WOTS_TILE_LEAVES]);
                if is_last {
                    sc.leaf_pks_mut()[SIGN_BULK_LEAVES - 1] = tile_pks[WOTS_TILE_LEAVES];
                }
                if tile == active_tile {
                    active_pairs[li].copy_from_slice(&sc.pairs()[active_in_tile * WOTS_PAIRS..(active_in_tile + 1) * WOTS_PAIRS]);
                }
            }
        }
        let top_sib0 = sc.leaf_pks_mut()[SIGN_BULK_LEAVES - 1];

        // 4. Fold the 3 lower height-7 subtrees in lockstep (`192 -> 96 -> 48 -> 24 -> 12 -> 6 -> 3`),
        //    ping-ponging `leaf_pks` <-> `buf_b` with zero intermediate copies while keeping each
        //    height in a single wide wave (minimizing SME2 `smstart`/`smstop` transitions on Apple Silicon).
        let mut width = HT_LOW_LEAVES;
        let targets: [[u8; N]; HT_LAYERS] = {
            let LowerFoldViews { leaf_pks, msgs48, buf_b } = sc.lower_fold_views();
            let mut in_leaf = true;
            for h in 0..HT_LOW_HEIGHT {
                let h_u8 = u8::try_from(h).unwrap();
                let parents = width / 2;
                let (src, dst): (&[[u8; N]], &mut [[u8; N]]) = if in_leaf { (&leaf_pks[..], &mut buf_b[..]) } else { (&buf_b[..], &mut leaf_pks[..]) };
                let mut out_slot = 0usize;
                for layer in Layer::LOWER {
                    let li = layer.index();
                    let (_, tree, local) = coords[li];
                    let base = li * width;
                    let sib_off = layer.sibs_offset() + h * N;
                    sig[sib_off..sib_off + N].copy_from_slice(&src[base + ((local >> h) ^ 1)]);
                    for u in 0..parents {
                        pack_48(
                            &mut msgs48[out_slot],
                            domain_header(DomainTag::Node, layer.as_u8(), h_u8, tree, u32::try_from(u).unwrap()),
                            &src[base + 2 * u],
                            &src[base + 2 * u + 1],
                        );
                        out_slot += 1;
                    }
                }
                let eng = if out_slot >= BULK_BATCH_MIN { &bulk } else { &core };
                eng.hash_many_48(&msgs48[..out_slot], &mut dst[..out_slot]);
                in_leaf = !in_leaf;
                width = parents;
            }
            assert_eq!(width, 1);
            let roots = if in_leaf { &leaf_pks[..HT_LOW_LAYERS] } else { &buf_b[..HT_LOW_LAYERS] };
            [val0, roots[0], roots[1], roots[2]]
        };

        // 5. Derive layer-3 active leaf's secret pairs, then advance ALL 192 active chains in one wave.
        secret.derive_wots_secret_pairs_one(Layer::TOP, coords[Layer::TOP.index()].0, Dispatch::OnCore, &mut active_pairs[Layer::TOP.index()]);

        let mut active_steps = [0u32; SIGN_ACTIVE_CHAINS];
        let (chain_in, states) = sc.active_chain_views();
        for layer in Layer::ALL {
            let li = layer.index();
            let (global_idx, _, _) = coords[li];
            let digits = encode_wots(&targets[li]);
            let pair_slice = &active_pairs[li];
            let l_u8 = layer.as_u8();
            for (c, &v_c) in digits.iter().enumerate() {
                let idx = li * WOTS_LEN + c;
                let half = (c & 1) * N;
                let start_val: &[u8; N] = pair_slice[c >> 1][half..half + N].try_into().unwrap();
                pack_32(&mut chain_in[idx], domain_header(DomainTag::ChainStep, l_u8, u8::try_from(c).unwrap(), global_idx, 0), start_val);
                active_steps[idx] = u32::from(WOTS_STEPS - v_c);
            }
        }
        bulk.hash_chains_varlen(&chain_in[..SIGN_ACTIVE_CHAINS], &active_steps, &mut states[..SIGN_ACTIVE_CHAINS]);

        for layer in Layer::ALL {
            let li = layer.index();
            let wots_off = layer.wots_offset();
            for c in 0..WOTS_LEN {
                let dst = wots_off + c * N;
                sig[dst..dst + N].copy_from_slice(&states[li * WOTS_LEN + c]);
            }
        }

        // 6. Emit layer-3's 14 authentication siblings (height-0 computed sibling + 13 cached internal nodes).
        let top_sibs_off = Layer::TOP.sibs_offset();
        sig[top_sibs_off..top_sibs_off + N].copy_from_slice(&top_sib0);
        top_cache.write_auth_siblings(top_local, &mut sig[top_sibs_off + N..top_sibs_off + HT_TOP_HEIGHT * N]);
    });

    sig
}

/// Zero-allocation stack verification of one hypertree layer:
/// unranks `val` into `HC8` constant-sum digits (`sum v_c == 108`), advances `48` variable-length
/// chains from `7 - v_c` to `7`, folds the `48` endpoints via `WOTS_OTK_NODE`, and climbs `h_l`
/// `NODE` levels to return `val_{l+1}`.
pub(crate) fn verify_layer(engine: &HashEngine, layer: Layer, j: BottomAddr, val: &[u8; N], wots_bytes: &[u8; WOTS_LAYER_LEN], sibs_bytes: &[u8]) -> [u8; N] {
    assert_eq!(sibs_bytes.len(), layer.sibs_len());
    let (global_idx, tree, local) = j.layer_coords(layer);
    let l_u8 = layer.as_u8();
    let digits = encode_wots(val);

    // 1. Advance all 48 variable-length Winternitz chains via native `hash_chains_varlen_32_trunc16`.
    let chain_pfx = domain_prefix12(DomainTag::ChainStep, l_u8, 0, global_idx);
    let mut init32 = [[0u8; 32]; WOTS_LEN];
    let mut steps = [0u32; WOTS_LEN];
    let mut endpoints = [[0u8; N]; WOTS_LEN];
    let (chain_chunks, rem_c) = wots_bytes.as_chunks::<N>();
    assert!(rem_c.is_empty() && chain_chunks.len() == WOTS_LEN);
    for (c, ((&v_c, dst), sig_chunk)) in digits.iter().zip(init32.iter_mut()).zip(chain_chunks.iter()).enumerate() {
        let start_pos = u32::from(WOTS_STEPS - v_c);
        dst[..12].copy_from_slice(&chain_pfx);
        dst[3] = u8::try_from(c).unwrap();
        dst[12..16].copy_from_slice(&start_pos.to_le_bytes());
        dst[16..32].copy_from_slice(sig_chunk);
        steps[c] = u32::from(v_c);
    }
    engine.hash_chains_varlen(&init32, &steps, &mut endpoints);

    // 2. Fold 48 endpoints -> Winternitz public key.
    let node = fold_wots_otk_single(engine, layer, global_idx, &endpoints);

    // 3. Climb `h_l` Merkle levels via `09 NODE` (`hash_merkle_path_16`, zero per-level staging).
    let (sibs, rest) = sibs_bytes.as_chunks::<N>();
    assert!(rest.is_empty() && sibs.len() == layer.height());
    let pfx = domain_prefix12(DomainTag::Node, l_u8, 0, tree);
    engine.hash_merkle_path(&pfx, 0, u64::try_from(local).unwrap(), &node, sibs)
}
