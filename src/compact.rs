//! Zero-allocation `#![no_std]` signer (`CompactSignet`) for Cortex-M33/M55 and other
//! RAM-constrained environments (`2.1–3.5 KiB` KeyGen / `6.5–7.4 KiB` Sign total peak stack
//! including `blake3-servil-core` and pre-release self-verify, `16 KiB` Flash top-tree cache).
//!
//! Produces **bit-for-bit identical** keys and `6,240 B` signatures to host `Signet` for the
//! same `(seed, opt_rand, message)`.

use crate::coding::find_subset_counter;
use crate::content::{hash_message_slice, hash_message_with, hash_message_with_recheck};
use crate::engine::{Dispatch, HashEngine};
use crate::few_time::fors_sign_compact;
use crate::one_time::{verify_core, wots_pk_single, wots_sign_single};
use crate::params::{
    COMPACT_CACHE_MIN_H, COMPACT_CACHE_SLOTS, COMPACT_CACHE_SUB_LEAVES, CTX_PUBLIC_SEED, FORS_K, H_L0, H_L1, H_L2, HtCoords, IMPRINT_LEN, L2_LEAVES, N,
    PublicKey, SALT_LEN, SEED_LEN, SecretKey, TOP_LOW_H, WAVE_OFFS, WIRE_CKPTS_OFF, WIRE_CTR_F_OFF, WIRE_CTR_W_OFF, WIRE_SALT_OFF, WIRE_WOTS_OFF,
    WOTS_LAYER_LEN, ct_eq_32, derive_key, ensure_init, expand_pub_key, first_n, t_ht_node, top_heap_slot,
};
use crate::{ImprintError, SignetId, Sink};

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
                node = pub_eng.compress_at_n(&pair, t_ht_node(2, 0, u8::try_from(parent_h).expect("h <= 16"), u16::try_from(parent_u).expect("u < 32768")));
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

    /// Sign an in-memory `message` into `out` using caller-supplied `opt_rand` and a reader for the
    /// `16 KiB` top-layer cache (`h = 7..=16`).
    ///
    /// Per `BLINCS_SPEC.tex` §5.2 R2, production callers must draw 32 fresh bytes for `opt_rand`
    /// from a 256-bit-strength cryptographic RBG on every signing call and abort on any RNG error
    /// or incomplete fill (fixed `opt_rand` values are reserved for deterministic conformance test
    /// vectors). `read_cache_node` reads the persisted Flash cache so layer-2 signing recomputes
    /// only 128 leaves instead of 65,536.
    ///
    /// **Crash-Only contract:** `imprint_into` writes directly into `out` to minimize embedded
    /// stack RAM and panics if the `h = 7` cache check, `glitch-hardening` check, or pre-release
    /// `verify_core` fails. Build with `panic = "abort"` and never wrap signing in
    /// `std::panic::catch_unwind` (or `AssertUnwindSafe`) to inspect `out` after a panic:
    ///
    /// ```compile_fail
    /// use blincs::{CompactSignet, IMPRINT_LEN};
    ///
    /// fn cannot_catch_unwind(sk: &CompactSignet, out: &mut [u8; IMPRINT_LEN]) {
    ///     let _ = std::panic::catch_unwind(|| sk.imprint_into(&[0u8; 32], b"hi", |_| [0u8; 16], out));
    /// }
    /// ```
    pub fn imprint_into(&self, opt_rand: &[u8; 32], message: &[u8], read_cache_node: impl Fn(usize) -> [u8; N], out: &mut [u8; IMPRINT_LEN]) {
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
        if len1 != recheck.total_bytes || !ct_eq_32(&r, &recheck.recheck_salt) {
            return Err(ImprintError::StreamChanged);
        }
        self.sign_from_r_mu(&r, &recheck.digest, &read_cache_node, out);
        Ok(())
    }

    fn sign_from_r_mu(&self, r: &[u8; SALT_LEN], mu: &[u8; 32], read_cache_node: &impl Fn(usize) -> [u8; N], out: &mut [u8; IMPRINT_LEN]) {
        self.sign_once(r, mu, read_cache_node, out);
        #[cfg(feature = "glitch-hardening")]
        {
            let mut second = [0u8; IMPRINT_LEN];
            self.sign_once(r, mu, read_cache_node, &mut second);
            let second = core::hint::black_box(&second);
            let mut diff = 0u8;
            for i in 0..IMPRINT_LEN {
                diff |= out[i] ^ second[i];
            }
            assert_eq!(core::hint::black_box(diff), 0, "BLINCS glitch-hardening: two signing passes disagreed");
        }
        assert!(verify_core(&self.pk, mu, out), "BLINCS pre-release self-verify failed");
    }

    #[inline(never)]
    fn sign_once(&self, r: &[u8; SALT_LEN], mu: &[u8; 32], read_cache_node: &impl Fn(usize) -> [u8; N], out: &mut [u8; IMPRINT_LEN]) {
        let kv_eng = self.pk.kv_engine(Dispatch::OnCore);
        let pub_eng = self.pk.engine(Dispatch::OnCore);

        let (ctr_f, subset) = find_subset_counter(&kv_eng, mu);
        let coords = HtCoords::from_j(subset.j);

        // 1. Streaming FORS signing directly into `out` (zero duplicate 2.5 KiB stack copy).
        let val0 = fors_sign_compact(&self.sk, &self.pk, coords.j, &subset.fors_idx, out);

        // 2. Streaming L0 (128 leaves) & L1 (256 leaves) subtrees, writing HT siblings straight to wire.
        let (root_l0, sibs_l0) = stream_subtree_compact::<H_L0>(&self.sk, &pub_eng, 0, coords.tree[0], 0, usize::from(coords.leaf[0]));
        let (root_l1, sibs_l1) = stream_subtree_compact::<H_L1>(&self.sk, &pub_eng, 1, coords.tree[1], 0, usize::from(coords.leaf[1]));

        // 3. L2: stream the 128-leaf subtree under `h = 7`, then read `h = 7..16` siblings + `top_mid` from Flash cache.
        let leaf2 = usize::from(coords.leaf[2]);
        let sub_base = leaf2 & !(COMPACT_CACHE_SUB_LEAVES - 1);
        let sub_local = leaf2 & (COMPACT_CACHE_SUB_LEAVES - 1);
        let (sub_root_h7, sibs_l2_lo) = stream_subtree_compact::<COMPACT_CACHE_MIN_H>(&self.sk, &pub_eng, 2, 0, sub_base, sub_local);
        let cached_h7 = read_cache_node(top_heap_slot(COMPACT_CACHE_MIN_H, leaf2 >> COMPACT_CACHE_MIN_H));
        assert_eq!(sub_root_h7, cached_h7, "CompactSignet top-layer cache mismatch at h=7");

        // Write L0, L1, L2_lo, L2_hi siblings directly into wave-major wire slots (w = 0..8).
        for w in 0..H_L0 {
            let base = WAVE_OFFS[w] + FORS_K * N;
            out[base..base + N].copy_from_slice(&sibs_l0[w]);
            out[base + N..base + 2 * N].copy_from_slice(&sibs_l1[w]);
            out[base + 2 * N..base + 3 * N].copy_from_slice(&sibs_l2_lo[w]);
            let hi_h = TOP_LOW_H + w;
            let hi_sib = read_cache_node(top_heap_slot(hi_h, (leaf2 >> hi_h) ^ 1));
            out[base + 3 * N..base + 4 * N].copy_from_slice(&hi_sib);
        }
        // Wave 7 (19 lanes: FORS_0..15, L1[7], L2_lo[7], L2_hi[7]).
        {
            let base = WAVE_OFFS[7] + FORS_K * N;
            out[base..base + N].copy_from_slice(&sibs_l1[7]);
            let l2_lo7 = read_cache_node(top_heap_slot(7, (leaf2 >> 7) ^ 1));
            out[base + N..base + 2 * N].copy_from_slice(&l2_lo7);
            let l2_hi7 = read_cache_node(top_heap_slot(H_L2 - 1, (leaf2 >> (H_L2 - 1)) ^ 1));
            out[base + 2 * N..base + 3 * N].copy_from_slice(&l2_hi7);
        }
        let top_mid = read_cache_node(top_heap_slot(TOP_LOW_H, leaf2 >> TOP_LOW_H));

        // 4. WOTS+C signatures for L0, L1, L2 directly into `out` (zero 3 KiB stack copy).
        let ctr_w0 = wots_sign_single(&self.sk, &pub_eng, 0, coords.gi[0], &val0, &mut out[WIRE_WOTS_OFF..WIRE_WOTS_OFF + WOTS_LAYER_LEN]);
        let ctr_w1 =
            wots_sign_single(&self.sk, &pub_eng, 1, coords.gi[1], &root_l0, &mut out[WIRE_WOTS_OFF + WOTS_LAYER_LEN..WIRE_WOTS_OFF + 2 * WOTS_LAYER_LEN]);
        let ctr_w2 =
            wots_sign_single(&self.sk, &pub_eng, 2, coords.gi[2], &root_l1, &mut out[WIRE_WOTS_OFF + 2 * WOTS_LAYER_LEN..WIRE_WOTS_OFF + 3 * WOTS_LAYER_LEN]);

        // 5. Write 112-byte header [R(32) | ctr_f(4) | ctr_w(12) | ckpts(64)].
        out[WIRE_SALT_OFF..WIRE_SALT_OFF + SALT_LEN].copy_from_slice(r);
        out[WIRE_CTR_F_OFF..WIRE_CTR_F_OFF + 4].copy_from_slice(&ctr_f.to_le_bytes());
        for (l, &cw) in [ctr_w0, ctr_w1, ctr_w2].iter().enumerate() {
            let off = WIRE_CTR_W_OFF + l * 4;
            out[off..off + 4].copy_from_slice(&cw.to_le_bytes());
        }
        for (c, ck) in [val0, root_l0, root_l1, top_mid].iter().enumerate() {
            let off = WIRE_CKPTS_OFF + c * N;
            out[off..off + N].copy_from_slice(ck);
        }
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
            node = pub_eng.compress_at_n(&pair, t_ht_node(layer, tree, u8::try_from(h + 1).expect("h <= 8"), u16::try_from(parent_abs_u).expect("u < 32768")));
            idx = parent_local;
            if h + 1 == H {
                root = node;
            }
        }
    }
    (root, sibs)
}

#[cfg(test)]
mod nostd_tests {
    use super::*;
    use crate::{Imprint, InvalidImprint, VerifyError};

    #[test]
    fn compact_signet_nostd_roundtrip_streaming_and_boundary_sizes() {
        let seed = [0x3Cu8; SEED_LEN];
        let mut cache = [[0u8; N]; TOP_CACHE_SLOTS];
        let compact = CompactSignet::from_seed_with_cache_writer(&seed, |slot, node| {
            cache[slot] = *node;
        });
        let id = compact.id();
        let fast = CompactSignet::from_seed_and_id(&seed, id);
        assert_eq!(fast.id(), id);

        let opt_rand = [0xA7u8; 32];
        // Crosses BLAKE3 block (64 B), chunk (1024 B), and host SMALL_SLICE_LIMIT (16384 B) boundaries.
        let mut msg = [0u8; 16_385];
        for (i, b) in msg.iter_mut().enumerate() {
            *b = u8::try_from((i * 31 + 7) & 0xFF).unwrap();
        }
        for &len in &[0usize, 63, 64, 1024, 1025, 16_384, 16_385] {
            let slice = &msg[..len];
            let mut sig_slice = [0u8; IMPRINT_LEN];
            fast.imprint_into(&opt_rand, slice, |slot| cache[slot], &mut sig_slice);

            let mut sig_stream = [0u8; IMPRINT_LEN];
            fast.imprint_with_into(
                &opt_rand,
                |sink| {
                    sink.update(&[]);
                    for chunk in slice.chunks(1023) {
                        sink.update(chunk);
                    }
                    Ok::<(), ()>(())
                },
                |slot| cache[slot],
                &mut sig_stream,
            )
            .unwrap();
            assert_eq!(sig_slice, sig_stream);

            let imp = Imprint::from_bytes(&sig_slice);
            assert_eq!(id.verify(slice, &imp), Ok(()));
            assert_eq!(
                id.verify_with(&imp, |sink| {
                    for chunk in slice.chunks(63) {
                        sink.update(chunk);
                    }
                    Ok::<(), ()>(())
                }),
                Ok(())
            );
            let mut bad = sig_slice;
            bad[IMPRINT_LEN - 1] ^= 0x01;
            assert_eq!(id.verify_bytes(slice, &bad), Err(InvalidImprint));
            assert_eq!(
                id.verify_with(&Imprint::from_bytes(&bad), |sink| {
                    sink.update(slice);
                    Ok::<(), ()>(())
                }),
                Err(VerifyError::InvalidImprint)
            );
        }
    }
}
