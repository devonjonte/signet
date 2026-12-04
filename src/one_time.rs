use crate::coding::encode_wots;
use crate::engine::{BULK_BATCH_MIN, Dispatch, HashEngine};
use crate::few_time::fors_sign;
use crate::params::{
    BottomAddr, DomainTag, FORS_SECTION_LEN, HT_LAYERS, HT_LOW_HEIGHT, HT_LOW_LAYERS, HT_LOW_LEAVES, HT_TOP_HEIGHT, HT_TOP_LEAVES, IMPRINT_LEN, Layer, N,
    PRF_PAIR_LEN, PublicKey, SecretKey, WIRE_FORS_OFF, WIRE_HT_TOP_OFF, WIRE_KJ_OFF, WOTS_LEN, WOTS_PAIRS, WOTS_STEPS, domain_header, write_56,
};
use blake3_servil_core::throughput::Block;

const TOP_TILE_LEAVES: usize = 256;
const SIGN_BULK_LEAVES: usize = HT_LOW_LAYERS * HT_LOW_LEAVES + 1;
const SIGN_BULK_CHAINS: usize = SIGN_BULK_LEAVES * WOTS_LEN;
const SIGN_ACTIVE_CHAINS: usize = HT_LAYERS * WOTS_LEN;

const _: () = {
    assert!(HT_TOP_LEAVES.is_multiple_of(TOP_TILE_LEAVES));
    assert!(SIGN_BULK_LEAVES == 513 && SIGN_BULK_CHAINS == 17_442 && SIGN_ACTIVE_CHAINS == 170);
};

struct FoldScratch<'a> {
    blocks: &'a mut [Block],
    raw: &'a mut [[u8; 32]],
    hashed: &'a mut [[u8; N]],
    buf_a: &'a mut [[u8; N]],
    buf_b: &'a mut [[u8; N]],
}

/// Fold `leaves.len()` groups of 34 Winternitz endpoints into `leaves.len()` 20-byte public keys
/// using 6 SIMD-batched `08 WOTS_OTK_NODE` levels with odd-singleton promotion at `h = 1, 2, 3, 4`
/// (`34 -> 17 -> 9 -> 5 -> 3 -> 2 -> 1`, `BLINCS144_SPEC.pdf` §3.2).
fn fold_wots_otk_bulk(engine: &HashEngine, leaves: &[(Layer, u64)], endpoints: &[[u8; N]], sc: &mut FoldScratch<'_>, out: &mut [[u8; N]]) {
    let n_leaves = leaves.len();
    assert_eq!(endpoints.len(), n_leaves * WOTS_LEN);
    assert_eq!(out.len(), n_leaves);

    // h = 0: 34 -> 17 (17 calls/leaf, even) -> lands in `sc.buf_a[..n_leaves * 17]`.
    let count0 = n_leaves * WOTS_PAIRS;
    engine.hash_many_with_n(&mut sc.blocks[..count0], 56, &mut sc.raw[..count0], &mut sc.buf_a[..count0], |slot, dst| {
        let idx = slot / WOTS_PAIRS;
        let u = slot % WOTS_PAIRS;
        let (layer, global_idx) = leaves[idx];
        let src = idx * WOTS_LEN;
        write_56(
            dst,
            domain_header(DomainTag::WotsOtkNode, layer.as_u8(), 0, global_idx, u32::try_from(u).unwrap()),
            &endpoints[src + 2 * u],
            &endpoints[src + 2 * u + 1],
        );
    });

    // h = 1..=5: 17 -> 9 -> 5 -> 3 -> 2 -> 1 (promoting trailing odd node unchanged at h = 1..=4).
    let mut width = WOTS_PAIRS;
    let mut h = 1u8;
    let mut cur_is_a = true;
    while width > 1 {
        let parents = width / 2;
        let has_odd = (width & 1) == 1;
        let next_width = parents + usize::from(has_odd);
        let total_hashes = n_leaves * parents;

        let (cur_buf, next_buf): (&[[u8; N]], &mut [[u8; N]]) = if cur_is_a { (sc.buf_a, sc.buf_b) } else { (sc.buf_b, sc.buf_a) };

        if next_width == 1 {
            assert!(!has_odd && parents == 1);
            engine.hash_many_with_n(&mut sc.blocks[..total_hashes], 56, &mut sc.raw[..total_hashes], out, |idx, dst| {
                let (layer, global_idx) = leaves[idx];
                let src = idx * width;
                write_56(dst, domain_header(DomainTag::WotsOtkNode, layer.as_u8(), h, global_idx, 0), &cur_buf[src], &cur_buf[src + 1]);
            });
        } else {
            engine.hash_many_with_n(&mut sc.blocks[..total_hashes], 56, &mut sc.raw[..total_hashes], &mut sc.hashed[..total_hashes], |slot, dst| {
                let idx = slot / parents;
                let u = slot % parents;
                let (layer, global_idx) = leaves[idx];
                let src = idx * width;
                write_56(
                    dst,
                    domain_header(DomainTag::WotsOtkNode, layer.as_u8(), h, global_idx, u32::try_from(u).unwrap()),
                    &cur_buf[src + 2 * u],
                    &cur_buf[src + 2 * u + 1],
                );
            });
            for idx in 0..n_leaves {
                let h_src = idx * parents;
                let n_dst = idx * next_width;
                next_buf[n_dst..n_dst + parents].copy_from_slice(&sc.hashed[h_src..h_src + parents]);
                if has_odd {
                    next_buf[n_dst + parents] = cur_buf[idx * width + width - 1];
                }
            }
        }

        cur_is_a = !cur_is_a;
        width = next_width;
        h += 1;
    }
    assert_eq!(h, 6);
}

/// Zero-allocation stack-batched single-leaf `WOTS_OTK_NODE` fold (`34 -> 17 -> 9 -> 5 -> 3 -> 2 -> 1`).
fn fold_wots_otk_single(engine: &HashEngine, layer: Layer, global_idx: u64, endpoints: &[[u8; N]; WOTS_LEN]) -> [u8; N] {
    let l_u8 = layer.as_u8();
    let mut nodes = *endpoints;
    let mut blocks = [Block::ZERO; WOTS_PAIRS];
    let mut scratch = [[0u8; 32]; WOTS_PAIRS];
    let mut next = [[0u8; N]; WOTS_PAIRS];

    let mut width = WOTS_LEN;
    let mut h = 0u8;
    while width > 1 {
        let parents = width / 2;
        engine.hash_many_with_n(&mut blocks[..parents], 56, &mut scratch[..parents], &mut next[..parents], |u, dst| {
            write_56(dst, domain_header(DomainTag::WotsOtkNode, l_u8, h, global_idx, u32::try_from(u).unwrap()), &nodes[2 * u], &nodes[2 * u + 1]);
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
    assert_eq!(h, 6);
    nodes[0]
}

/// Build the `320 KiB` layer-4 internal-node Merkle cache (`16,383` internal 20-byte nodes stored
/// in 1-indexed heap slots `[1..16384]`, with `cache[1] == root`) using `256`-leaf SIMD tiling
/// (`BLINCS144_SPEC.pdf` §4.1 & §4.4: `18,104,319` compressions exact, zero `Drop`).
pub(crate) fn build_top_cache(secret: &SecretKey, public: &PublicKey) -> Box<[[u8; N]]> {
    let bulk = public.engine(Dispatch::Bulk);
    let core = public.engine(Dispatch::OnCore);
    let tile_pairs = TOP_TILE_LEAVES * WOTS_PAIRS;
    let tile_chains = TOP_TILE_LEAVES * WOTS_LEN;
    let block_cap = tile_chains.max(HT_TOP_LEAVES / 2);

    let mut pairs = vec![[0u8; PRF_PAIR_LEN]; tile_pairs];
    let mut prefixes = vec![[0u8; 12]; tile_chains];
    let mut states = vec![[0u8; N]; tile_chains];
    let mut blocks = vec![Block::ZERO; block_cap];
    let mut scratch = vec![[0u8; 32]; block_cap];
    let mut hashed = vec![[0u8; N]; TOP_TILE_LEAVES * 8];
    let mut buf_a = vec![[0u8; N]; tile_pairs.max(HT_TOP_LEAVES / 4)];
    let mut buf_b = vec![[0u8; N]; TOP_TILE_LEAVES * 9];
    let mut leaf_ids = Vec::with_capacity(TOP_TILE_LEAVES);
    let mut leaves = vec![[0u8; N]; HT_TOP_LEAVES];

    let top_u8 = Layer::TOP.as_u8();
    let mut leaf_base = 0usize;
    while leaf_base < HT_TOP_LEAVES {
        let leaf_end = leaf_base + TOP_TILE_LEAVES;
        leaf_ids.clear();
        for l in leaf_base..leaf_end {
            leaf_ids.push((Layer::TOP, u64::try_from(l).unwrap()));
        }
        secret.derive_wots_secret_pairs_many(&leaf_ids, &mut pairs);

        let mut slot = 0usize;
        for (rel, &(_, global_idx)) in leaf_ids.iter().enumerate() {
            let pbase = rel * WOTS_PAIRS;
            for pair in 0..WOTS_PAIRS {
                let c0 = u8::try_from(2 * pair).unwrap();
                let c1 = c0 + 1;
                prefixes[slot] = domain_header(DomainTag::ChainStep, top_u8, c0, global_idx, 0)[..12].try_into().unwrap();
                states[slot].copy_from_slice(&pairs[pbase + pair][..N]);
                prefixes[slot + 1] = domain_header(DomainTag::ChainStep, top_u8, c1, global_idx, 0)[..12].try_into().unwrap();
                states[slot + 1].copy_from_slice(&pairs[pbase + pair][N..]);
                slot += 2;
            }
        }
        assert_eq!(slot, tile_chains);
        bulk.advance_chains_fixed(&prefixes, &mut states, u32::from(WOTS_STEPS), &mut blocks, &mut scratch);
        let mut fold_sc = FoldScratch { blocks: &mut blocks, raw: &mut scratch, hashed: &mut hashed, buf_a: &mut buf_a, buf_b: &mut buf_b };
        fold_wots_otk_bulk(&bulk, &leaf_ids, &states, &mut fold_sc, &mut leaves[leaf_base..leaf_end]);
        leaf_base = leaf_end;
    }

    // Fold height-14 Merkle tree, retaining the 16,383 internal nodes in 1-indexed `cache[1..16384]`.
    let mut cache = vec![[0u8; N]; HT_TOP_LEAVES].into_boxed_slice();
    let half = HT_TOP_LEAVES / 2;
    bulk.hash_many_with_n(&mut blocks[..half], 56, &mut scratch[..half], &mut cache[half..HT_TOP_LEAVES], |u, dst| {
        write_56(dst, domain_header(DomainTag::Node, top_u8, 0, 0, u32::try_from(u).unwrap()), &leaves[2 * u], &leaves[2 * u + 1]);
    });

    let mut child_start = half;
    let mut child_count = half;
    for h in 1..HT_TOP_HEIGHT {
        let h_u8 = u8::try_from(h).unwrap();
        let parents = child_count / 2;
        let parent_start = child_start / 2;
        let eng = if parents >= BULK_BATCH_MIN { &bulk } else { &core };
        eng.hash_many_with_n(&mut blocks[..parents], 56, &mut scratch[..parents], &mut buf_a[..parents], |u, dst| {
            write_56(
                dst,
                domain_header(DomainTag::Node, top_u8, h_u8, 0, u32::try_from(u).unwrap()),
                &cache[child_start + 2 * u],
                &cache[child_start + 2 * u + 1],
            );
        });
        cache[parent_start..parent_start + parents].copy_from_slice(&buf_a[..parents]);
        child_start = parent_start;
        child_count = parents;
    }
    assert_eq!(child_start, 1);
    cache
}

/// Produce a complete 8,712-byte `BLINCS-BLAKE3-q40-160-w32-7-7-7-7-14` signature using SIMD bulk
/// waves (`69,632`-leaf FORS forest + `513`-leaf lower-HT/sibling super-wave + `170`-chain active
/// wave + `320 KiB` cached layer-4 internal nodes).
pub(crate) fn sign_superwave(
    secret: &SecretKey,
    public: &PublicKey,
    k_j: &[u8; N],
    j: BottomAddr,
    x: &[u8; 32],
    top_cache: &[[u8; N]],
    sig: &mut [u8; IMPRINT_LEN],
) {
    assert_eq!(top_cache.len(), HT_TOP_LEAVES);
    let bulk = public.engine(Dispatch::Bulk);
    let core = public.engine(Dispatch::OnCore);

    sig[WIRE_KJ_OFF..WIRE_KJ_OFF + N].copy_from_slice(k_j);

    // 1. Build the 17 FORS trees at J -> write `[52..4472)` and obtain `val_0`.
    let fors_slice: &mut [u8; FORS_SECTION_LEN] = (&mut sig[WIRE_FORS_OFF..WIRE_FORS_OFF + FORS_SECTION_LEN]).try_into().unwrap();
    let val0 = fors_sign(secret, public, j, k_j, x, fors_slice);

    // 2. Compute coordinates across all 5 hypertree layers.
    let mut coords = [(0u64, 0u64, 0usize); HT_LAYERS];
    for layer in Layer::ALL {
        coords[layer.index()] = j.layer_coords(layer);
    }
    let (_, _, top_local) = coords[Layer::TOP.index()];
    let top_sib_leaf = top_local ^ 1;

    // 3. Derive secret pairs for all 4 * 128 = 512 lower-HT leaves + layer-4 height-0 sibling leaf.
    let mut leaf_ids = Vec::with_capacity(SIGN_BULK_LEAVES);
    for layer in Layer::LOWER {
        let (_, tree, _) = coords[layer.index()];
        let base_idx = tree << HT_LOW_HEIGHT;
        for local in 0..HT_LOW_LEAVES {
            leaf_ids.push((layer, base_idx + u64::try_from(local).unwrap()));
        }
    }
    leaf_ids.push((Layer::TOP, u64::try_from(top_sib_leaf).unwrap()));
    assert_eq!(leaf_ids.len(), SIGN_BULK_LEAVES);

    let bulk_pairs = SIGN_BULK_LEAVES * WOTS_PAIRS;
    let mut pairs = vec![[0u8; PRF_PAIR_LEN]; bulk_pairs];
    secret.derive_wots_secret_pairs_many(&leaf_ids, &mut pairs);

    // 4. Advance all 513 * 34 = 17,442 Winternitz chains to z_31 in ONE SIMD lockstep super-wave.
    let mut prefixes = vec![[0u8; 12]; SIGN_BULK_CHAINS];
    let mut states = vec![[0u8; N]; SIGN_BULK_CHAINS];
    let mut slot = 0usize;
    for (idx, &(layer, global_idx)) in leaf_ids.iter().enumerate() {
        let l_u8 = layer.as_u8();
        let pbase = idx * WOTS_PAIRS;
        for pair in 0..WOTS_PAIRS {
            let c0 = u8::try_from(2 * pair).unwrap();
            let c1 = c0 + 1;
            prefixes[slot] = domain_header(DomainTag::ChainStep, l_u8, c0, global_idx, 0)[..12].try_into().unwrap();
            states[slot].copy_from_slice(&pairs[pbase + pair][..N]);
            prefixes[slot + 1] = domain_header(DomainTag::ChainStep, l_u8, c1, global_idx, 0)[..12].try_into().unwrap();
            states[slot + 1].copy_from_slice(&pairs[pbase + pair][N..]);
            slot += 2;
        }
    }
    assert_eq!(slot, SIGN_BULK_CHAINS);

    let mut blocks = vec![Block::ZERO; SIGN_BULK_CHAINS];
    let mut scratch = vec![[0u8; 32]; SIGN_BULK_CHAINS];
    bulk.advance_chains_fixed(&prefixes, &mut states, u32::from(WOTS_STEPS), &mut blocks, &mut scratch);

    // 5. Fold all 513 WOTS public keys in 6 SIMD batches.
    let mut hashed = vec![[0u8; N]; SIGN_BULK_LEAVES * 8];
    let mut buf_a = vec![[0u8; N]; bulk_pairs];
    let mut buf_b = vec![[0u8; N]; SIGN_BULK_LEAVES * 9];
    let mut leaf_pks = vec![[0u8; N]; SIGN_BULK_LEAVES];
    let mut fold_sc = FoldScratch { blocks: &mut blocks, raw: &mut scratch, hashed: &mut hashed, buf_a: &mut buf_a, buf_b: &mut buf_b };
    fold_wots_otk_bulk(&bulk, &leaf_ids, &states, &mut fold_sc, &mut leaf_pks);

    let top_sib0 = leaf_pks[SIGN_BULK_LEAVES - 1];

    // 6. Fold the 4 lower height-7 subtrees in lockstep, writing their 7 siblings and collecting val_1..val_4.
    let mut low_cur = vec![[0u8; N]; HT_LOW_LAYERS * HT_LOW_LEAVES];
    low_cur.copy_from_slice(&leaf_pks[..HT_LOW_LAYERS * HT_LOW_LEAVES]);
    let mut low_next = vec![[0u8; N]; HT_LOW_LAYERS * (HT_LOW_LEAVES / 2)];
    let mut width = HT_LOW_LEAVES;

    for h in 0..HT_LOW_HEIGHT {
        let h_u8 = u8::try_from(h).unwrap();
        let parents = width / 2;
        for layer in Layer::LOWER {
            let li = layer.index();
            let (_, _, local) = coords[li];
            let base = li * width;
            let sib = &low_cur[base + ((local >> h) ^ 1)];
            let sib_off = layer.wire_offset() + WOTS_LEN * N + h * N;
            sig[sib_off..sib_off + N].copy_from_slice(sib);
        }
        let total = HT_LOW_LAYERS * parents;
        let eng = if total >= BULK_BATCH_MIN { &bulk } else { &core };
        eng.hash_many_with_n(&mut blocks[..total], 56, &mut scratch[..total], &mut low_next[..total], |slot, dst| {
            let li = slot / parents;
            let u = slot % parents;
            let layer = Layer::LOWER[li];
            let (_, tree, _) = coords[li];
            let base = li * width;
            write_56(
                dst,
                domain_header(DomainTag::Node, layer.as_u8(), h_u8, tree, u32::try_from(u).unwrap()),
                &low_cur[base + 2 * u],
                &low_cur[base + 2 * u + 1],
            );
        });
        low_cur[..total].copy_from_slice(&low_next[..total]);
        width = parents;
    }
    assert_eq!(width, 1);

    let targets: [[u8; N]; HT_LAYERS] = [val0, low_cur[0], low_cur[1], low_cur[2], low_cur[3]];

    // 7. Derive layer-4 active leaf's 17 secret pairs, then advance ALL 5 * 34 = 170 active chains in one wave.
    let mut top_active_pairs = [[0u8; PRF_PAIR_LEN]; WOTS_PAIRS];
    secret.derive_wots_secret_pairs_one(Layer::TOP, coords[Layer::TOP.index()].0, &mut top_active_pairs);

    let mut active_hdrs = vec![[0u8; 16]; SIGN_ACTIVE_CHAINS];
    let mut active_states = vec![[0u8; N]; SIGN_ACTIVE_CHAINS];
    let mut active_steps = vec![0u32; SIGN_ACTIVE_CHAINS];
    let mut active_out = vec![[0u8; N]; SIGN_ACTIVE_CHAINS];

    for layer in Layer::ALL {
        let li = layer.index();
        let (global_idx, _, local) = coords[li];
        let digits = encode_wots(&targets[li]);
        let pair_slice: &[[u8; PRF_PAIR_LEN]] = if layer.is_top() {
            &top_active_pairs
        } else {
            let leaf_slot = li * HT_LOW_LEAVES + local;
            &pairs[leaf_slot * WOTS_PAIRS..(leaf_slot + 1) * WOTS_PAIRS]
        };
        let l_u8 = layer.as_u8();
        for c in 0..WOTS_LEN {
            let idx = li * WOTS_LEN + c;
            let half = (c & 1) * N;
            active_hdrs[idx] = domain_header(DomainTag::ChainStep, l_u8, u8::try_from(c).unwrap(), global_idx, 0);
            active_states[idx].copy_from_slice(&pair_slice[c >> 1][half..half + N]);
            active_steps[idx] = u32::from(WOTS_STEPS - digits[c]);
        }
    }
    bulk.advance_chains_varlen_with_scratch::<SIGN_ACTIVE_CHAINS>(&active_hdrs, &active_states, &active_steps, &mut blocks, &mut scratch, &mut active_out);

    for layer in Layer::ALL {
        let li = layer.index();
        let wots_off = layer.wire_offset();
        for c in 0..WOTS_LEN {
            let dst = wots_off + c * N;
            sig[dst..dst + N].copy_from_slice(&active_out[li * WOTS_LEN + c]);
        }
    }

    // 8. Emit layer-4's 14 authentication siblings (height-0 computed sibling + 13 cached internal nodes).
    let top_sibs_off = WIRE_HT_TOP_OFF + WOTS_LEN * N;
    sig[top_sibs_off..top_sibs_off + N].copy_from_slice(&top_sib0);
    let mut cache_idx = (HT_TOP_LEAVES / 2) + (top_local >> 1);
    for h in 1..HT_TOP_HEIGHT {
        let dst = top_sibs_off + h * N;
        sig[dst..dst + N].copy_from_slice(&top_cache[cache_idx ^ 1]);
        cache_idx >>= 1;
    }
}

/// Zero-allocation stack verification of one hypertree layer (`BLINCS144_SPEC.pdf` §3.2, §3.3 & §4.1):
/// encodes `val`, advances 34 variable-length chains from `31 - v_c` to `31`, folds the 34 endpoints
/// via `WOTS_OTK_NODE`, and climbs `h_l` `NODE` levels to return `val_{l+1}`.
pub(crate) fn verify_layer(engine: &HashEngine, layer: Layer, j: BottomAddr, val: &[u8; N], layer_sig: &[u8]) -> [u8; N] {
    assert_eq!(layer_sig.len(), layer.wire_len());
    let (global_idx, tree, local) = j.layer_coords(layer);
    let l_u8 = layer.as_u8();
    let digits = encode_wots(val);

    // 1. Advance all 34 variable-length Winternitz chains via compacted lockstep SIMD.
    let mut init_hdrs = [[0u8; 16]; WOTS_LEN];
    let mut init_states = [[0u8; N]; WOTS_LEN];
    let mut steps = [0u32; WOTS_LEN];
    let mut endpoints = [[0u8; N]; WOTS_LEN];
    for c in 0..WOTS_LEN {
        let v_c = digits[c];
        let start_pos = u32::from(WOTS_STEPS - v_c);
        init_hdrs[c] = domain_header(DomainTag::ChainStep, l_u8, u8::try_from(c).unwrap(), global_idx, start_pos);
        init_states[c].copy_from_slice(&layer_sig[c * N..(c + 1) * N]);
        steps[c] = u32::from(v_c);
    }
    engine.advance_chains_varlen::<WOTS_LEN>(&init_hdrs, &init_states, &steps, &mut endpoints);

    // 2. Fold 34 endpoints -> Winternitz public key.
    let mut node = fold_wots_otk_single(engine, layer, global_idx, &endpoints);

    // 3. Climb `h_l` Merkle levels via `09 NODE`.
    let sibs = &layer_sig[WOTS_LEN * N..];
    let mut buf56 = [0u8; 56];
    for h in 0..layer.height() {
        let h_u8 = u8::try_from(h).unwrap();
        let u = u32::try_from(local >> (h + 1)).unwrap();
        let sib: &[u8; N] = sibs[h * N..(h + 1) * N].try_into().unwrap();
        let (left, right) = if ((local >> h) & 1) == 0 { (&node, sib) } else { (sib, &node) };
        write_56(&mut buf56, domain_header(DomainTag::Node, l_u8, h_u8, tree, u), left, right);
        node = engine.hash_short_n(&buf56);
    }
    node
}
