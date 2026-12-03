use crate::coding::encode_wots;
use crate::engine::{BULK_BATCH_MIN, Dispatch, HashEngine};
use crate::few_time::fors_sign;
use crate::params::{
    BottomAddr, DomainTag, FORS_SECTION_LEN, HT_LAYERS, HT_LOW_HEIGHT, HT_LOW_LAYERS, HT_LOW_LEAVES, HT_TOP_HEIGHT, HT_TOP_LEAVES, IMPRINT_LEN, Layer, N,
    PublicKey, SALT_LEN, SecretKey, WIRE_FORS_OFF, WIRE_HT_TOP_OFF, WIRE_KJ_OFF, WOTS_LEN, WOTS_PAIRS, WOTS_STEPS, domain_header, pack_32, pack_48,
};

const TOP_TILE_LEAVES: usize = 256;
const SIGN_BULK_LEAVES: usize = HT_LOW_LAYERS * HT_LOW_LEAVES + 1;
const SIGN_BULK_CHAINS: usize = SIGN_BULK_LEAVES * WOTS_LEN;
const SIGN_ACTIVE_CHAINS: usize = HT_LAYERS * WOTS_LEN;

const _: () = {
    assert!(HT_TOP_LEAVES.is_multiple_of(TOP_TILE_LEAVES));
    assert!(SIGN_BULK_LEAVES == 513 && SIGN_BULK_CHAINS == 12_312 && SIGN_ACTIVE_CHAINS == 120);
};

struct FoldScratch<'a> {
    b48: &'a mut [[u8; 48]],
    raw: &'a mut [[u8; 32]],
    buf_a: &'a mut [[u8; N]],
    buf_b: &'a mut [[u8; N]],
}

/// Fold `leaves.len()` groups of 24 Winternitz endpoints into `leaves.len()` 16-byte public keys
/// using 5 SIMD-batched `08 WOTS_OTK_NODE` levels (`24 -> 12 -> 6 -> 3 -> 1+promote -> 1`,
/// `BLINCS_SPEC.pdf` §3.2).
fn fold_wots_otk_bulk(engine: &HashEngine, leaves: &[(Layer, u64)], endpoints: &[[u8; N]], sc: &mut FoldScratch<'_>, out: &mut [[u8; N]]) {
    let n_leaves = leaves.len();
    assert_eq!(endpoints.len(), n_leaves * WOTS_LEN);
    assert_eq!(out.len(), n_leaves);

    // h = 0: 24 -> 12 (12 calls/leaf)
    let count0 = n_leaves * 12;
    for (idx, &(layer, global_idx)) in leaves.iter().enumerate() {
        let l_u8 = layer.as_u8();
        let src = idx * WOTS_LEN;
        let dst = idx * 12;
        for u in 0..12usize {
            pack_48(
                &mut sc.b48[dst + u],
                domain_header(DomainTag::WotsOtkNode, l_u8, 0, global_idx, u32::try_from(u).unwrap()),
                &endpoints[src + 2 * u],
                &endpoints[src + 2 * u + 1],
            );
        }
    }
    engine.hash_many_48_n(&sc.b48[..count0], &mut sc.raw[..count0], &mut sc.buf_a[..count0]);

    // h = 1: 12 -> 6 (6 calls/leaf)
    let count1 = n_leaves * 6;
    for (idx, &(layer, global_idx)) in leaves.iter().enumerate() {
        let l_u8 = layer.as_u8();
        let src = idx * 12;
        let dst = idx * 6;
        for u in 0..6usize {
            pack_48(
                &mut sc.b48[dst + u],
                domain_header(DomainTag::WotsOtkNode, l_u8, 1, global_idx, u32::try_from(u).unwrap()),
                &sc.buf_a[src + 2 * u],
                &sc.buf_a[src + 2 * u + 1],
            );
        }
    }
    engine.hash_many_48_n(&sc.b48[..count1], &mut sc.raw[..count1], &mut sc.buf_b[..count1]);

    // h = 2: 6 -> 3 (3 calls/leaf)
    let count2 = n_leaves * 3;
    for (idx, &(layer, global_idx)) in leaves.iter().enumerate() {
        let l_u8 = layer.as_u8();
        let src = idx * 6;
        let dst = idx * 3;
        for u in 0..3usize {
            pack_48(
                &mut sc.b48[dst + u],
                domain_header(DomainTag::WotsOtkNode, l_u8, 2, global_idx, u32::try_from(u).unwrap()),
                &sc.buf_b[src + 2 * u],
                &sc.buf_b[src + 2 * u + 1],
            );
        }
    }
    engine.hash_many_48_n(&sc.b48[..count2], &mut sc.raw[..count2], &mut sc.buf_a[..count2]);

    // h = 3: pair nodes (0, 1) -> d0 (1 call/leaf); node 2 promoted unchanged.
    for (idx, &(layer, global_idx)) in leaves.iter().enumerate() {
        let src = idx * 3;
        pack_48(&mut sc.b48[idx], domain_header(DomainTag::WotsOtkNode, layer.as_u8(), 3, global_idx, 0), &sc.buf_a[src], &sc.buf_a[src + 1]);
    }
    engine.hash_many_48_n(&sc.b48[..n_leaves], &mut sc.raw[..n_leaves], &mut sc.buf_b[..n_leaves]);

    // h = 4: pair (d0, promoted node 2) -> WOTS public key (1 call/leaf).
    for (idx, &(layer, global_idx)) in leaves.iter().enumerate() {
        let promoted = &sc.buf_a[idx * 3 + 2];
        pack_48(&mut sc.b48[idx], domain_header(DomainTag::WotsOtkNode, layer.as_u8(), 4, global_idx, 0), &sc.buf_b[idx], promoted);
    }
    engine.hash_many_48_n(&sc.b48[..n_leaves], &mut sc.raw[..n_leaves], out);
}

/// Zero-allocation stack-batched single-leaf `WOTS_OTK_NODE` fold (`24 -> 12 -> 6 -> 3 -> 1+promote -> 1`).
fn fold_wots_otk_single(engine: &HashEngine, layer: Layer, global_idx: u64, endpoints: &[[u8; N]; WOTS_LEN]) -> [u8; N] {
    let l_u8 = layer.as_u8();
    let mut b48 = [[0u8; 48]; 12];
    let mut scratch = [[0u8; 32]; 12];
    let mut lvl0 = [[0u8; N]; 12];
    let mut lvl1 = [[0u8; N]; 6];
    let mut lvl2 = [[0u8; N]; 3];

    for u in 0..12usize {
        pack_48(&mut b48[u], domain_header(DomainTag::WotsOtkNode, l_u8, 0, global_idx, u32::try_from(u).unwrap()), &endpoints[2 * u], &endpoints[2 * u + 1]);
    }
    engine.hash_many_48_n(&b48[..12], &mut scratch[..12], &mut lvl0);

    for u in 0..6usize {
        pack_48(&mut b48[u], domain_header(DomainTag::WotsOtkNode, l_u8, 1, global_idx, u32::try_from(u).unwrap()), &lvl0[2 * u], &lvl0[2 * u + 1]);
    }
    engine.hash_many_48_n(&b48[..6], &mut scratch[..6], &mut lvl1);

    for u in 0..3usize {
        pack_48(&mut b48[u], domain_header(DomainTag::WotsOtkNode, l_u8, 2, global_idx, u32::try_from(u).unwrap()), &lvl1[2 * u], &lvl1[2 * u + 1]);
    }
    engine.hash_many_48_n(&b48[..3], &mut scratch[..3], &mut lvl2);

    let mut h3_in = [0u8; 48];
    pack_48(&mut h3_in, domain_header(DomainTag::WotsOtkNode, l_u8, 3, global_idx, 0), &lvl2[0], &lvl2[1]);
    let d0 = engine.hash_short_n(&h3_in);

    let mut h4_in = [0u8; 48];
    pack_48(&mut h4_in, domain_header(DomainTag::WotsOtkNode, l_u8, 4, global_idx, 0), &d0, &lvl2[2]);
    engine.hash_short_n(&h4_in)
}

/// Build the `256 KiB` layer-4 internal-node Merkle cache (`16,383` internal nodes stored in
/// 1-indexed heap slots `[1..16384]`, with `cache[1] == root`) using `2,048`-leaf SIMD tiling
/// (`BLINCS_SPEC.pdf` §4.1: `25,362,431` compressions exact, zero `Drop`).
pub(crate) fn build_top_cache(secret: &SecretKey, public: &PublicKey) -> Box<[[u8; N]]> {
    let bulk = public.engine(Dispatch::Bulk);
    let core = public.engine(Dispatch::OnCore);
    let tile_pairs = TOP_TILE_LEAVES * WOTS_PAIRS;
    let tile_chains = TOP_TILE_LEAVES * WOTS_LEN;

    let mut in16 = vec![[0u8; 16]; tile_pairs];
    let mut pairs = vec![[0u8; 32]; tile_pairs];
    let mut b32 = vec![[0u8; 32]; tile_chains];
    let mut endpoints = vec![[0u8; N]; tile_chains];
    let fold_cap = tile_pairs.max(HT_TOP_LEAVES / 2);
    let mut b48 = vec![[0u8; 48]; fold_cap];
    let mut scratch = vec![[0u8; 32]; fold_cap];
    let mut buf_a = vec![[0u8; N]; tile_pairs.max(HT_TOP_LEAVES / 4)];
    let mut buf_b = vec![[0u8; N]; TOP_TILE_LEAVES * 6];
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
        secret.derive_wots_secret_pairs_many(&leaf_ids, Dispatch::Bulk, &mut in16, &mut pairs);

        let mut slot = 0usize;
        for (rel, &(_, global_idx)) in leaf_ids.iter().enumerate() {
            let pbase = rel * WOTS_PAIRS;
            for pair in 0..WOTS_PAIRS {
                let c0 = u8::try_from(2 * pair).unwrap();
                let c1 = c0 + 1;
                let s0: &[u8; N] = pairs[pbase + pair][..N].try_into().unwrap();
                let s1: &[u8; N] = pairs[pbase + pair][N..].try_into().unwrap();
                pack_32(&mut b32[slot], domain_header(DomainTag::ChainStep, top_u8, c0, global_idx, 0), s0);
                pack_32(&mut b32[slot + 1], domain_header(DomainTag::ChainStep, top_u8, c1, global_idx, 0), s1);
                slot += 2;
            }
        }
        assert_eq!(slot, tile_chains);
        bulk.advance_chains_fixed(&b32, u32::from(WOTS_STEPS), &mut endpoints);
        let mut fold_sc = FoldScratch { b48: &mut b48, raw: &mut scratch, buf_a: &mut buf_a, buf_b: &mut buf_b };
        fold_wots_otk_bulk(&bulk, &leaf_ids, &endpoints, &mut fold_sc, &mut leaves[leaf_base..leaf_end]);
        leaf_base = leaf_end;
    }

    // Fold height-14 Merkle tree, retaining the 16,383 internal nodes in 1-indexed `cache[1..16384]`.
    let mut cache = vec![[0u8; N]; HT_TOP_LEAVES].into_boxed_slice();
    let half = HT_TOP_LEAVES / 2;
    for u in 0..half {
        pack_48(&mut b48[u], domain_header(DomainTag::Node, top_u8, 0, 0, u32::try_from(u).unwrap()), &leaves[2 * u], &leaves[2 * u + 1]);
    }
    bulk.hash_many_48_n(&b48[..half], &mut scratch[..half], &mut cache[half..HT_TOP_LEAVES]);

    let mut child_start = half;
    let mut child_count = half;
    for h in 1..HT_TOP_HEIGHT {
        let h_u8 = u8::try_from(h).unwrap();
        let parents = child_count / 2;
        let parent_start = child_start / 2;
        for u in 0..parents {
            pack_48(
                &mut b48[u],
                domain_header(DomainTag::Node, top_u8, h_u8, 0, u32::try_from(u).unwrap()),
                &cache[child_start + 2 * u],
                &cache[child_start + 2 * u + 1],
            );
        }
        let eng = if parents >= BULK_BATCH_MIN { &bulk } else { &core };
        eng.hash_many_48_n(&b48[..parents], &mut scratch[..parents], &mut buf_a[..parents]);
        cache[parent_start..parent_start + parents].copy_from_slice(&buf_a[..parents]);
        child_start = parent_start;
        child_count = parents;
    }
    assert_eq!(child_start, 1);
    cache
}

/// Produce a complete 5,760-byte `BLINCS-BLAKE3-q40-7-7-7-7-14` signature using SIMD bulk waves
/// (`61,440`-leaf FORS forest + `513`-leaf lower-HT/sibling super-wave + `120`-chain active wave +
/// `256 KiB` cached layer-4 internal nodes).
pub(crate) fn sign_superwave(
    secret: &SecretKey,
    public: &PublicKey,
    r: &[u8; SALT_LEN],
    k_j: &[u8; N],
    j: BottomAddr,
    x: &[u8; 32],
    top_cache: &[[u8; N]],
) -> [u8; IMPRINT_LEN] {
    assert_eq!(top_cache.len(), HT_TOP_LEAVES);
    let bulk = public.engine(Dispatch::Bulk);
    let core = public.engine(Dispatch::OnCore);

    let mut sig = [0u8; IMPRINT_LEN];
    sig[..SALT_LEN].copy_from_slice(r);
    sig[WIRE_KJ_OFF..WIRE_KJ_OFF + N].copy_from_slice(k_j);

    // 1. Build the 15 FORS trees at J -> write `[48..3168)` and obtain `val_0`.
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
    let mut in16 = vec![[0u8; 16]; bulk_pairs];
    let mut pairs = vec![[0u8; 32]; bulk_pairs];
    secret.derive_wots_secret_pairs_many(&leaf_ids, Dispatch::Bulk, &mut in16, &mut pairs);

    // 4. Advance all 513 * 24 = 12,312 Winternitz chains to z_63 in ONE SIMD super-wave.
    let mut b32 = vec![[0u8; 32]; SIGN_BULK_CHAINS];
    let mut slot = 0usize;
    for (idx, &(layer, global_idx)) in leaf_ids.iter().enumerate() {
        let l_u8 = layer.as_u8();
        let pbase = idx * WOTS_PAIRS;
        for pair in 0..WOTS_PAIRS {
            let c0 = u8::try_from(2 * pair).unwrap();
            let c1 = c0 + 1;
            let s0: &[u8; N] = pairs[pbase + pair][..N].try_into().unwrap();
            let s1: &[u8; N] = pairs[pbase + pair][N..].try_into().unwrap();
            pack_32(&mut b32[slot], domain_header(DomainTag::ChainStep, l_u8, c0, global_idx, 0), s0);
            pack_32(&mut b32[slot + 1], domain_header(DomainTag::ChainStep, l_u8, c1, global_idx, 0), s1);
            slot += 2;
        }
    }
    assert_eq!(slot, SIGN_BULK_CHAINS);

    let mut endpoints = vec![[0u8; N]; SIGN_BULK_CHAINS];
    bulk.advance_chains_fixed(&b32, u32::from(WOTS_STEPS), &mut endpoints);

    // 5. Fold all 513 WOTS public keys in 5 SIMD batches.
    let mut b48 = vec![[0u8; 48]; bulk_pairs];
    let mut scratch = vec![[0u8; 32]; bulk_pairs];
    let mut buf_a = vec![[0u8; N]; bulk_pairs];
    let mut buf_b = vec![[0u8; N]; SIGN_BULK_LEAVES * 6];
    let mut leaf_pks = vec![[0u8; N]; SIGN_BULK_LEAVES];
    let mut fold_sc = FoldScratch { b48: &mut b48, raw: &mut scratch, buf_a: &mut buf_a, buf_b: &mut buf_b };
    fold_wots_otk_bulk(&bulk, &leaf_ids, &endpoints, &mut fold_sc, &mut leaf_pks);

    let top_sib0 = leaf_pks[SIGN_BULK_LEAVES - 1];

    // 6. Fold the 4 lower height-7 subtrees in lockstep, writing their 7 siblings and collecting val_1..val_4.
    let mut low_cur = [[0u8; N]; HT_LOW_LAYERS * HT_LOW_LEAVES];
    low_cur.copy_from_slice(&leaf_pks[..HT_LOW_LAYERS * HT_LOW_LEAVES]);
    let mut low_next = [[0u8; N]; HT_LOW_LAYERS * (HT_LOW_LEAVES / 2)];
    let mut width = HT_LOW_LEAVES;

    for h in 0..HT_LOW_HEIGHT {
        let h_u8 = u8::try_from(h).unwrap();
        let parents = width / 2;
        let mut out_slot = 0usize;
        for layer in Layer::LOWER {
            let li = layer.index();
            let (_, tree, local) = coords[li];
            let base = li * width;
            let sib = &low_cur[base + ((local >> h) ^ 1)];
            let sib_off = layer.wire_offset() + WOTS_LEN * N + h * N;
            sig[sib_off..sib_off + N].copy_from_slice(sib);

            for u in 0..parents {
                pack_48(
                    &mut b48[out_slot],
                    domain_header(DomainTag::Node, layer.as_u8(), h_u8, tree, u32::try_from(u).unwrap()),
                    &low_cur[base + 2 * u],
                    &low_cur[base + 2 * u + 1],
                );
                out_slot += 1;
            }
        }
        let eng = if out_slot >= BULK_BATCH_MIN { &bulk } else { &core };
        eng.hash_many_48_n(&b48[..out_slot], &mut scratch[..out_slot], &mut low_next[..out_slot]);
        low_cur[..out_slot].copy_from_slice(&low_next[..out_slot]);
        width = parents;
    }
    assert_eq!(width, 1);

    let targets: [[u8; N]; HT_LAYERS] = [val0, low_cur[0], low_cur[1], low_cur[2], low_cur[3]];

    // 7. Derive layer-4 active leaf's 12 secret pairs, then advance ALL 5 * 24 = 120 active chains in one wave.
    let mut top_active_pairs = [[0u8; 32]; WOTS_PAIRS];
    secret.derive_wots_secret_pairs_one(Layer::TOP, coords[Layer::TOP.index()].0, Dispatch::OnCore, &mut top_active_pairs);

    let mut active_init = [[0u8; 32]; SIGN_ACTIVE_CHAINS];
    let mut active_steps = [0u32; SIGN_ACTIVE_CHAINS];
    let mut active_out = [[0u8; N]; SIGN_ACTIVE_CHAINS];

    for layer in Layer::ALL {
        let li = layer.index();
        let (global_idx, _, local) = coords[li];
        let digits = encode_wots(&targets[li]);
        let pair_slice: &[[u8; 32]] = if layer.is_top() {
            &top_active_pairs
        } else {
            let leaf_slot = li * HT_LOW_LEAVES + local;
            &pairs[leaf_slot * WOTS_PAIRS..(leaf_slot + 1) * WOTS_PAIRS]
        };
        let l_u8 = layer.as_u8();
        for c in 0..WOTS_LEN {
            let idx = li * WOTS_LEN + c;
            let half = (c & 1) * N;
            let start_val: &[u8; N] = pair_slice[c >> 1][half..half + N].try_into().unwrap();
            pack_32(&mut active_init[idx], domain_header(DomainTag::ChainStep, l_u8, u8::try_from(c).unwrap(), global_idx, 0), start_val);
            active_steps[idx] = u32::from(WOTS_STEPS - digits[c]);
        }
    }
    bulk.advance_chains_varlen(&active_init, &active_steps, &mut active_out);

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

    sig
}

/// Zero-allocation stack verification of one hypertree layer (`BLINCS_SPEC.pdf` §3.2, §3.3 & §4.1):
/// encodes `val`, advances 24 variable-length chains from `63 - v_c` to `63`, folds the 24 endpoints
/// via `WOTS_OTK_NODE`, and climbs `h_l` `NODE` levels to return `val_{l+1}`.
pub(crate) fn verify_layer(engine: &HashEngine, layer: Layer, j: BottomAddr, val: &[u8; N], layer_sig: &[u8]) -> [u8; N] {
    assert_eq!(layer_sig.len(), layer.wire_len());
    let (global_idx, tree, local) = j.layer_coords(layer);
    let l_u8 = layer.as_u8();
    let digits = encode_wots(val);

    // 1. Advance all 24 variable-length Winternitz chains via `blake3-servil-core`.
    let mut init = [[0u8; 32]; WOTS_LEN];
    let mut steps = [0u32; WOTS_LEN];
    let mut endpoints = [[0u8; N]; WOTS_LEN];
    for c in 0..WOTS_LEN {
        let v_c = digits[c];
        let start_pos = u32::from(WOTS_STEPS - v_c);
        let state: &[u8; N] = layer_sig[c * N..(c + 1) * N].try_into().unwrap();
        pack_32(&mut init[c], domain_header(DomainTag::ChainStep, l_u8, u8::try_from(c).unwrap(), global_idx, start_pos), state);
        steps[c] = u32::from(v_c);
    }
    engine.advance_chains_varlen(&init, &steps, &mut endpoints);

    // 2. Fold 24 endpoints -> Winternitz public key.
    let mut node = fold_wots_otk_single(engine, layer, global_idx, &endpoints);

    // 3. Climb `h_l` Merkle levels via `09 NODE`.
    let sibs = &layer_sig[WOTS_LEN * N..];
    let mut buf48 = [0u8; 48];
    for h in 0..layer.height() {
        let h_u8 = u8::try_from(h).unwrap();
        let u = u32::try_from(local >> (h + 1)).unwrap();
        let sib: &[u8; N] = sibs[h * N..(h + 1) * N].try_into().unwrap();
        let (left, right) = if ((local >> h) & 1) == 0 { (&node, sib) } else { (sib, &node) };
        pack_48(&mut buf48, domain_header(DomainTag::Node, l_u8, h_u8, tree, u), left, right);
        node = engine.hash_short_n(&buf48);
    }
    node
}
