//! Zero-allocation `#![no_std]` signer (`CompactSignet`) for Cortex-M4/M33/M55 and
//! other RAM-constrained environments (`< 4 KiB` stack SRAM, `16 KiB` Flash top-tree cache).
//!
//! Produces **bit-for-bit identical** keys and `6,240 B` signatures to host `Signet` for the
//! same `(seed, opt_rand, message)`.

use crate::coding::find_subset_counter;
use crate::content::{hash_message_slice, hash_message_with, hash_message_with_recheck};
use crate::engine::{Dispatch, HashEngine};
use crate::few_time::fors_sign_compact;
use crate::one_time::{pack_wave_major_wire, verify_core, wots_pk_single, wots_sign_single};
use crate::params::{
    COMPACT_CACHE_MIN_H, COMPACT_CACHE_SLOTS, COMPACT_CACHE_SUB_LEAVES, CTX_PUBLIC_SEED, FORS_A,
    FORS_K, H_L0, H_L1, H_L2, HT_LAYERS, HtCoords, IMPRINT_LEN, L2_LEAVES, N, PublicKey, SALT_LEN,
    SEED_LEN, SecretKey, TOP_LOW_H, WOTS_LEN, derive_key, ensure_init, expand_pub_key, first_n,
    t_ht_node, top_heap_slot,
};
use crate::{ImprintError, Sink, SignetId};

/// Number of 16-byte cache slots in [`CompactSignet`]'s serialized top-layer (`h = 7..=16`)
/// Merkle cache (`1,024` slots = `16,384` bytes; slot `1` is the root; slot `0` is unused).
pub const TOP_CACHE_SLOTS: usize = COMPACT_CACHE_SLOTS;

/// Zero-allocation `#![no_std]` `BLINCS-128` (`PID = 0x60`) signing key (`96 B` in RAM).
///
/// Key generation streams all `65,536` top-layer leaves through a 16-node (`256 B`) Merkle stack,
/// optionally writing the `1,023` upper internal nodes (`h = 7..=16`, `16 KiB`) to external Flash
/// via [`CompactSignet::from_seed_with_cache_writer`]. Signing recomputes only the `128`-leaf L2
/// subtree below `h = 7` and reads `h = 7..16` siblings + `top_mid` from the Flash cache.
#[derive(Clone)]
pub struct CompactSignet {
    seed: [u8; SEED_LEN],
    sk: SecretKey,
    pk: PublicKey,
}

impl CompactSignet {
    /// Derive a `CompactSignet` from a 32-byte master seed without storing a Flash cache.
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        Self::from_seed_with_cache_writer(seed, |_, _| {})
    }

    /// Derive a `CompactSignet` from a 32-byte master seed, emitting every layer-2 internal
    /// cache node at heights `h = 7..=16` (`slot in 1..1024`, `16 KiB` total) to `emit_cache_node`.
    pub fn from_seed_with_cache_writer(seed: &[u8; SEED_LEN], mut emit_cache_node: impl FnMut(usize, &[u8; N])) -> Self {
        ensure_init();
        let sk = SecretKey::from_seed(seed);
        let pk_seed = first_n(&derive_key(CTX_PUBLIC_SEED, seed));
        let pub_key = expand_pub_key(&pk_seed);
        let pub_eng = HashEngine::new(pub_key, Dispatch::OnCore);

        // Stream all 65,536 L2 leaves through a 16-node (256 B) Merkle authentication stack.
        let mut stack = [[0u8; N]; H_L2];
        let mut root = [0u8; N];
        for leaf in 0..L2_LEAVES {
            let mut node = wots_pk_single(&sk, &pub_eng, 2, u32::try_from(leaf).expect("leaf < 65536"));
            let mut idx = leaf;
            for (h, slot) in stack.iter_mut().enumerate() {
                if (idx & 1) == 0 {
                    *slot = node;
                    break;
                }
                let mut pair = [0u8; 32];
                pair[..N].copy_from_slice(slot);
                pair[N..].copy_from_slice(&node);
                let parent_u = idx >> 1;
                let parent_h = h + 1;
                node = pub_eng.compress_at_n(
                    &pair,
                    t_ht_node(2, 0, u8::try_from(parent_h).expect("h <= 16"), u16::try_from(parent_u).expect("u < 32768")),
                );
                if parent_h >= COMPACT_CACHE_MIN_H {
                    emit_cache_node(top_heap_slot(parent_h, parent_u), &node);
                }
                idx = parent_u;
                if parent_h == H_L2 {
                    root = node;
                }
            }
        }

        let pk = PublicKey::new(pk_seed, root);
        Self { seed: *seed, sk, pk }
    }

    /// Reconstruct a `CompactSignet` instantaneously from a persisted `(seed, id)` pair without
    /// recomputing the top layer. Panics if `id`'s `pk_seed` does not match `seed`.
    pub fn from_seed_and_id(seed: &[u8; SEED_LEN], id: SignetId) -> Self {
        ensure_init();
        let sk = SecretKey::from_seed(seed);
        let expected_pk_seed = first_n(&derive_key(CTX_PUBLIC_SEED, seed));
        assert_eq!(expected_pk_seed, *id.pk().pk_seed(), "CompactSignet::from_seed_and_id: pk_seed mismatch");
        Self { seed: *seed, sk, pk: *id.pk() }
    }

    /// The 32-byte persisted master seed.
    #[inline]
    pub fn seed(&self) -> &[u8; SEED_LEN] {
        &self.seed
    }

    /// The 32-byte verifying key (`SignetId`).
    #[inline]
    pub fn id(&self) -> SignetId {
        SignetId::from_pk(self.pk)
    }

    /// Sign an in-memory `message` into `out` using caller-supplied `opt_rand` (32 B fresh CSPRNG
    /// entropy, or `[0u8; 32]` for deterministic hedged signing) and a reader for the `16 KiB`
    /// top-layer cache (`h = 7..=16`).
    ///
    /// Pass `None` for `read_cache_node` only in test environments; in production pass the Flash
    /// cache reader so layer-2 signing recomputes only 128 leaves instead of 65,536.
    pub fn imprint_into(
        &self,
        opt_rand: &[u8; 32],
        message: &[u8],
        read_cache_node: impl Fn(usize) -> [u8; N],
        out: &mut [u8; IMPRINT_LEN],
    ) {
        let vk = self.pk.vk_bytes();
        let k_salt = self.sk.derive_k_salt(&vk, opt_rand);
        let r = hash_message_slice(&k_salt, message);
        let k_1 = self.pk.derive_k1(&r);
        let mu = hash_message_slice(&k_1, message);
        self.sign_from_r_mu(&r, &mu, &read_cache_node, out);
    }

    /// Stream-sign a message provided by `feed` into `out` (`feed` is invoked twice: once for
    /// `H_SALT` and once for `H_MSG` + `H_SALT` recheck; returns `Err(ImprintError::StreamChanged)`
    /// if the two passes disagree).
    pub fn imprint_with_into<E>(
        &self,
        opt_rand: &[u8; 32],
        feed: impl for<'s> Fn(&mut Sink<'s>) -> Result<(), E>,
        read_cache_node: impl Fn(usize) -> [u8; N],
        out: &mut [u8; IMPRINT_LEN],
    ) -> Result<(), ImprintError<E>> {
        let vk = self.pk.vk_bytes();
        let k_salt = self.sk.derive_k_salt(&vk, opt_rand);
        let Some((r, len1)) = hash_message_with(&k_salt, &feed).map_err(ImprintError::Producer)? else {
            return Err(ImprintError::StreamTooLong);
        };
        let k_1 = self.pk.derive_k1(&r);
        let Some(recheck) = hash_message_with_recheck(&k_1, &k_salt, &feed).map_err(ImprintError::Producer)? else {
            return Err(ImprintError::StreamTooLong);
        };
        if len1 != recheck.total_bytes || r != recheck.recheck_salt {
            return Err(ImprintError::StreamChanged);
        }
        self.sign_from_r_mu(&r, &recheck.digest, &read_cache_node, out);
        Ok(())
    }

    fn sign_from_r_mu(
        &self,
        r: &[u8; SALT_LEN],
        mu: &[u8; 32],
        read_cache_node: &impl Fn(usize) -> [u8; N],
        out: &mut [u8; IMPRINT_LEN],
    ) {
        self.sign_once(r, mu, read_cache_node, out);
        #[cfg(feature = "glitch-hardening")]
        {
            let mut second = [0u8; IMPRINT_LEN];
            self.sign_once(r, mu, read_cache_node, &mut second);
            let mut diff = 0u8;
            for i in 0..IMPRINT_LEN {
                diff |= out[i] ^ second[i];
            }
            assert_eq!(diff, 0, "BLINCS glitch-hardening: two signing passes disagreed");
        }
        assert!(verify_core(&self.pk, mu, out), "BLINCS pre-release self-verify failed");
    }

    fn sign_once(
        &self,
        r: &[u8; SALT_LEN],
        mu: &[u8; 32],
        read_cache_node: &impl Fn(usize) -> [u8; N],
        out: &mut [u8; IMPRINT_LEN],
    ) {
        let kv_eng = self.pk.kv_engine(Dispatch::OnCore);
        let pub_eng = self.pk.engine(Dispatch::OnCore);

        let (ctr_f, subset) = find_subset_counter(&kv_eng, mu);
        let coords = HtCoords::from_j(subset.j);

        // 1. Streaming FORS signing (< 1 KiB stack).
        let mut fors_leaves = [[0u8; N]; FORS_K];
        let mut fors_sibs = [[[0u8; N]; FORS_K]; FORS_A];
        let val0 = fors_sign_compact(&self.sk, &self.pk, coords.j, &subset.fors_idx, &mut fors_leaves, &mut fors_sibs);

        // 2. Streaming L0 (128 leaves) & L1 (256 leaves) subtrees.
        let (root_l0, sibs_l0) = stream_subtree_compact::<H_L0>(&self.sk, &pub_eng, 0, coords.tree[0], 0, usize::from(coords.leaf[0]));
        let (root_l1, sibs_l1) = stream_subtree_compact::<H_L1>(&self.sk, &pub_eng, 1, coords.tree[1], 0, usize::from(coords.leaf[1]));

        // 3. L2: stream the 128-leaf subtree under `h = 7`, then read `h = 7..16` siblings + `top_mid` from Flash cache!
        let leaf2 = usize::from(coords.leaf[2]);
        let sub_base = leaf2 & !(COMPACT_CACHE_SUB_LEAVES - 1);
        let sub_local = leaf2 & (COMPACT_CACHE_SUB_LEAVES - 1);
        let (sub_root_h7, sibs_l2_lo) =
            stream_subtree_compact::<COMPACT_CACHE_MIN_H>(&self.sk, &pub_eng, 2, 0, sub_base, sub_local);
        let cached_h7 = read_cache_node(top_heap_slot(COMPACT_CACHE_MIN_H, leaf2 >> COMPACT_CACHE_MIN_H));
        assert_eq!(sub_root_h7, cached_h7, "CompactSignet top-layer cache mismatch at h=7");

        let mut sibs_l2 = [[0u8; N]; H_L2];
        sibs_l2[..COMPACT_CACHE_MIN_H].copy_from_slice(&sibs_l2_lo);
        for (h, slot) in sibs_l2.iter_mut().enumerate().skip(COMPACT_CACHE_MIN_H) {
            *slot = read_cache_node(top_heap_slot(h, (leaf2 >> h) ^ 1));
        }
        let top_mid = read_cache_node(top_heap_slot(TOP_LOW_H, leaf2 >> TOP_LOW_H));

        // 4. WOTS+C signatures for L0, L1, L2 (normative smallest ctr_w < 2^21).
        let mut wots = [[[0u8; N]; WOTS_LEN]; HT_LAYERS];
        let ctr_w0 = wots_sign_single(&self.sk, &pub_eng, 0, coords.gi[0], &val0, &mut wots[0]);
        let ctr_w1 = wots_sign_single(&self.sk, &pub_eng, 1, coords.gi[1], &root_l0, &mut wots[1]);
        let ctr_w2 = wots_sign_single(&self.sk, &pub_eng, 2, coords.gi[2], &root_l1, &mut wots[2]);

        let ckpts = [val0, root_l0, root_l1, top_mid];
        pack_wave_major_wire(
            r,
            ctr_f,
            &[ctr_w0, ctr_w1, ctr_w2],
            &ckpts,
            &fors_leaves,
            &wots,
            &fors_sibs,
            &sibs_l0,
            &sibs_l1,
            &sibs_l2,
            out,
        );
    }
}

/// Stream a `2^H`-leaf hypertree subtree starting at leaf index `leaf_offset` inside `(layer, tree)`,
/// capturing the `H` authentication siblings for `local_target` (`0..2^H`) with an `H`-slot stack (`<= 128 B`).
fn stream_subtree_compact<const H: usize>(
    sk: &SecretKey,
    pub_eng: &HashEngine,
    layer: u8,
    tree: u32,
    leaf_offset: usize,
    local_target: usize,
) -> ([u8; N], [[u8; N]; H]) {
    let leaves = 1usize << H;
    let gi_tree_base = match layer {
        0 => tree << H_L0,
        1 => tree << H_L1,
        2 => 0,
        _ => unreachable!("layer < 3"),
    };
    let mut stack = [[0u8; N]; H];
    let mut sibs = [[0u8; N]; H];
    let mut root = [0u8; N];

    for local in 0..leaves {
        let abs_leaf = leaf_offset + local;
        let gi = gi_tree_base + u32::try_from(abs_leaf).expect("abs_leaf < 65536");
        let mut node = wots_pk_single(sk, pub_eng, layer, gi);
        let mut idx = local;
        for h in 0..H {
            if idx == ((local_target >> h) ^ 1) {
                sibs[h] = node;
            }
            if (idx & 1) == 0 {
                stack[h] = node;
                break;
            }
            let mut pair = [0u8; 32];
            pair[..N].copy_from_slice(&stack[h]);
            pair[N..].copy_from_slice(&node);
            let parent_local = idx >> 1;
            let parent_abs_u = (leaf_offset >> (h + 1)) + parent_local;
            node = pub_eng.compress_at_n(
                &pair,
                t_ht_node(layer, tree, u8::try_from(h + 1).expect("h <= 8"), u16::try_from(parent_abs_u).expect("u < 32768")),
            );
            idx = parent_local;
            if h + 1 == H {
                root = node;
            }
        }
    }
    (root, sibs)
}
