//! Zero-allocation `#![no_std]` signer (`CompactSignet`) for Cortex-M33/M55 and other
//! RAM-constrained environments (`4 KiB` Flash top-tree cache `h = 5..=11`, `4,096` top-layer leaves).
//!
//! Produces **bit-for-bit identical** keys and `7,632 B` signatures to host `Signet` for the
//! same `(seed, opt_rand, message)`.

use crate::few_time::fors_sign_compact;
use crate::one_time::{wots_pk_single, wots_sign_single_into};
use crate::params::{
    COMPACT_CACHE_MIN_H, COMPACT_CACHE_SLOTS, COMPACT_CACHE_SUB_LEAVES, DOM_HT_ROOT, FORS_A, FORS_K, H_L2, H_L3, H_LAYERS, HT_LAYERS, HtCoords, IMPRINT_LEN,
    L3_LEAVES, N, PublicKey, R_LEN, SEED_LEN, SecretKey, WOTS_LEN, addr_ht_node, addr_simple, ensure_init, finalize_imprint, hash_c2_single_32,
    hash_c2_single_n, heap_id, parse_digest, split_seed,
};
use crate::{ImprintError, SignetId, Sink};
use blake3_servil_core::Hash;
use blake3_servil_core::throughput::TreeHasher;
use blincs_verify::__internal::{WIRE_CKPTS_OFF, WIRE_FORS_AUTH_OFF, WIRE_FORS_SK_OFF, WIRE_HT_AUTH_OFF, WIRE_HT_WOTS_OFF, WIRE_R_OFF};
use core::fmt;

/// Number of 16-byte cache slots in [`CompactSignet`]'s serialized top-layer (`h = 5..=11`)
/// Merkle cache (`256` slots = `4,096` bytes; slots `2..256` hold `h = 5..=11`; slots `0..=1` unused).
pub const TOP_CACHE_SLOTS: usize = COMPACT_CACHE_SLOTS;

/// Zero-allocation `#![no_std]` `BLINCS` (`PID = 0x67`) signing key (zero heap allocations).
///
/// Key generation streams all `4,096` top-layer leaves through a 12-node (`192 B`) Merkle stack,
/// optionally writing the `254` upper internal nodes (`h = 5..=11`, `4 KiB`) to external Flash
/// via [`CompactSignet::from_seed_with_cache_writer`]. Signing recomputes only the `32`-leaf L3
/// subtree below `h = 5` (verified directly against the `h = 5` Flash cache node) and reads
/// `h = 5..12` siblings directly from the Flash cache.
#[derive(Clone)]
pub struct CompactSignet {
    seed: [u8; SEED_LEN],
    sk: SecretKey,
    pk: PublicKey,
}

impl CompactSignet {
    /// Derive a `CompactSignet` from a 64-byte `(sk_seed || pk_seed)` without storing a Flash cache.
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        Self::from_seed_with_cache_writer(seed, |_, _| {})
    }

    /// Derive a `CompactSignet` from a 64-byte `(sk_seed || pk_seed)`, emitting every layer-3
    /// internal cache node at heights `h = 5..=11` (`slot in 2..256`, `4 KiB` total) to
    /// `emit_cache_node`.
    pub fn from_seed_with_cache_writer(seed: &[u8; SEED_LEN], mut emit_cache_node: impl FnMut(usize, &[u8; N])) -> Self {
        ensure_init();
        let (sk_seed, pk_seed) = split_seed(seed);
        let sk = SecretKey::from_sk_seed(&sk_seed);
        let sk_th = sk.sk_on_core();
        let pub_th = PublicKey::from_parts(pk_seed, [0u8; 32]).pub_on_core();

        // Stream all 4,096 L3 leaves through a 12-node (192 B) Merkle authentication stack.
        let mut stack = [[0u8; N]; H_L3];
        let mut root32 = [0u8; 32];
        for leaf in 0..L3_LEAVES {
            let mut node = wots_pk_single(&sk, &sk_th, &pub_th, 3, u64::try_from(leaf).expect("leaf < 4096"));
            let mut idx = leaf;
            for (h, slot) in stack.iter_mut().enumerate() {
                if (idx & 1) == 0 {
                    *slot = node;
                    break;
                }
                let parent_u = idx >> 1;
                let parent_h = h + 1;
                if parent_h == H_L3 {
                    root32 = hash_c2_single_32(&pub_th, slot, &node, addr_simple(DOM_HT_ROOT));
                    break;
                }
                let hid = heap_id(H_L3, parent_h, parent_u);
                node = hash_c2_single_n(&pub_th, slot, &node, addr_ht_node(3, 0, hid));
                if parent_h >= COMPACT_CACHE_MIN_H {
                    emit_cache_node(usize::from(hid), &node);
                }
                idx = parent_u;
            }
        }

        let pk = PublicKey::from_parts(pk_seed, root32);
        Self { seed: *seed, sk, pk }
    }

    /// Reconstruct a `CompactSignet` instantaneously from a persisted `(seed, id)` pair without
    /// recomputing the top layer. Panics if `seed[32..64] != id[0..32]`; any `root32` mismatch
    /// fails closed inside pre-release self-verification (and in the `h = 5` cache check).
    pub fn from_seed_and_id(seed: &[u8; SEED_LEN], id: SignetId) -> Self {
        ensure_init();
        let (sk_seed, pk_seed) = split_seed(seed);
        let id_bytes = id.as_bytes();
        let id_pk_seed: [u8; 32] = id_bytes[..32].try_into().expect("32 B");
        assert!(Hash::from_bytes(pk_seed) == id_pk_seed, "CompactSignet seed pk_seed != SignetId pk_seed");
        let root32: [u8; 32] = id_bytes[32..64].try_into().expect("32 B");
        let sk = SecretKey::from_sk_seed(&sk_seed);
        let pk = PublicKey::from_parts(pk_seed, root32);
        Self { seed: *seed, sk, pk }
    }

    /// The 64-byte persisted keypair seed (`sk_seed || pk_seed`).
    #[inline]
    pub fn seed(&self) -> &[u8; SEED_LEN] {
        &self.seed
    }

    /// The 64-byte verifying key (`SignetId = P || root32`).
    #[inline]
    pub fn id(&self) -> SignetId {
        SignetId::from_bytes(&self.pk.vk_bytes())
    }

    /// Sign an in-memory `message` into `out` using caller-supplied `opt_rand` and a reader for the
    /// `4 KiB` top-layer cache (`h = 5..=11`).
    ///
    /// Production callers must draw 32 fresh bytes for `opt_rand` from a 256-bit-strength
    /// cryptographic RBG on every signing call and abort on any RNG error or incomplete fill.
    ///
    /// **Crash-Only contract:** `imprint_into` writes directly into `out` to minimize embedded
    /// stack RAM and panics if the `h = 5` cache check, `glitch-hardening` check, or pre-release
    /// self-verification fails. Build with `panic = "abort"` and never wrap signing in
    /// `std::panic::catch_unwind`:
    ///
    /// ```compile_fail
    /// use blincs::{CompactSignet, IMPRINT_LEN};
    ///
    /// fn cannot_catch_unwind(sk: &CompactSignet, out: &mut [u8; IMPRINT_LEN]) {
    ///     let _ = std::panic::catch_unwind(|| sk.imprint_into(&[0u8; 32], b"hi", |_| [0u8; 16], out));
    /// }
    /// ```
    pub fn imprint_into(&self, opt_rand: &[u8; 32], message: &[u8], read_cache_node: impl Fn(usize) -> [u8; N], out: &mut [u8; IMPRINT_LEN]) {
        finalize_imprint(
            out,
            |buf| {
                let (r, digest) = crate::content::derive_r_digest_from_slice(&self.sk, &self.pk, opt_rand, message);
                self.sign_once(&r, &digest, &read_cache_node, buf);
            },
            |buf| self.id().verify_bytes(message, buf).is_ok(),
        );
    }

    /// Stream-sign a message provided by `feed` into `out` (`feed` is invoked twice with fail-closed
    /// pass-2 `R` recheck under `SK_prf`).
    pub fn imprint_with_into<E>(
        &self,
        opt_rand: &[u8; 32],
        feed: impl for<'s> Fn(&mut Sink<'s>) -> Result<(), E>,
        read_cache_node: impl Fn(usize) -> [u8; N],
        out: &mut [u8; IMPRINT_LEN],
    ) -> Result<(), ImprintError<E>> {
        let sd = crate::content::derive_r_h1_digest_from_stream(&self.sk, &self.pk, opt_rand, feed)?;
        finalize_imprint(out, |buf| self.sign_once(&sd.r, &sd.digest, &read_cache_node, buf), |buf| self.id().__verify_prehashed_h1(&sd.r, &sd.h1, buf));
        Ok(())
    }

    #[inline(never)]
    fn sign_once(&self, r: &[u8; R_LEN], digest: &[u8; 32], read_cache_node: &impl Fn(usize) -> [u8; N], out: &mut [u8; IMPRINT_LEN]) {
        let sk_th = self.sk.sk_on_core();
        let pub_th = self.pk.pub_on_core();

        let (leaf, fidx) = parse_digest(digest);
        let coords = HtCoords::from_leaf(leaf);

        out[WIRE_R_OFF..WIRE_R_OFF + R_LEN].copy_from_slice(r);

        // 1. Streaming FORS signing directly into wire buffer (`~400 B` stack).
        let (head, rest) = out.split_at_mut(WIRE_FORS_AUTH_OFF);
        let fors_sk_out = &mut head[WIRE_FORS_SK_OFF..WIRE_FORS_SK_OFF + FORS_K * N];
        let fors_auth_out = &mut rest[..FORS_A * FORS_K * N];
        let fors_root = fors_sign_compact(&self.sk, &sk_th, &pub_th, leaf, &fidx, fors_sk_out, fors_auth_out);

        let mut ckpts = [[0u8; N]; HT_LAYERS];
        ckpts[0] = fors_root;

        // 2. Layers 0, 1, 2: stream subtree (`128`, `128`, `256` leaves) through an 8-node stack!
        for l in 0..3usize {
            let l_u8 = u8::try_from(l).expect("l < 3");
            let hl = H_LAYERS[l];
            let target = usize::from(coords.idx[l]);
            wots_sign_single_into(&self.sk, &sk_th, &pub_th, l_u8, coords.gkp[l], &ckpts[l], &mut out[WIRE_HT_WOTS_OFF[l]..WIRE_HT_WOTS_OFF[l] + WOTS_LEN * N]);
            let root_l = stream_subtree_compact(
                &self.sk,
                (&sk_th, &pub_th),
                l_u8,
                coords.tree[l],
                hl,
                target,
                &mut out[WIRE_HT_AUTH_OFF[l]..WIRE_HT_AUTH_OFF[l] + hl * N],
            );
            ckpts[l + 1] = root_l;
        }

        // 3. Layer 3 (`H_L3 = 12`): WOTS+ sig + 32-leaf subtree below `h = 5` + Flash cache `h = 5..11`.
        let idx3 = usize::from(coords.idx[3]);
        wots_sign_single_into(&self.sk, &sk_th, &pub_th, 3, coords.gkp[3], &ckpts[3], &mut out[WIRE_HT_WOTS_OFF[3]..WIRE_HT_WOTS_OFF[3] + WOTS_LEN * N]);

        let sub_idx = idx3 >> COMPACT_CACHE_MIN_H;
        let sub_start = sub_idx << COMPACT_CACHE_MIN_H;
        let sub_target = idx3 & (COMPACT_CACHE_SUB_LEAVES - 1);
        let l3_auth = &mut out[WIRE_HT_AUTH_OFF[3]..WIRE_HT_AUTH_OFF[3] + H_L3 * N];

        let mut stack = [[0u8; N]; COMPACT_CACHE_MIN_H];
        let mut sub_root = [0u8; N];
        for local in 0..COMPACT_CACHE_SUB_LEAVES {
            let gkp = u64::try_from(sub_start + local).expect("gkp < 4096");
            let mut node = wots_pk_single(&self.sk, &sk_th, &pub_th, 3, gkp);
            if local == (sub_target ^ 1) {
                l3_auth[..N].copy_from_slice(&node);
            }
            let mut cur_u = local;
            for (h, slot) in stack.iter_mut().enumerate() {
                if (cur_u & 1) == 0 {
                    *slot = node;
                    break;
                }
                let parent_local_u = cur_u >> 1;
                let parent_h = h + 1;
                let global_u = (sub_start >> parent_h) + parent_local_u;
                let hid = heap_id(H_L3, parent_h, global_u);
                node = hash_c2_single_n(&pub_th, slot, &node, addr_ht_node(3, 0, hid));
                if parent_h < COMPACT_CACHE_MIN_H && parent_local_u == ((sub_target >> parent_h) ^ 1) {
                    l3_auth[parent_h * N..(parent_h + 1) * N].copy_from_slice(&node);
                }
                cur_u = parent_local_u;
                if parent_h == COMPACT_CACHE_MIN_H {
                    sub_root = node;
                }
            }
        }

        // Fail-closed check: recomputed h = 5 subtree root MUST equal cached Flash node!
        let cached_sub_root = read_cache_node(usize::from(heap_id(H_L3, COMPACT_CACHE_MIN_H, sub_idx)));
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        a[..N].copy_from_slice(&sub_root);
        b[..N].copy_from_slice(&cached_sub_root);
        assert!(Hash::from_bytes(a) == b, "BLINCS CompactSignet h=5 Flash cache mismatch");

        let mut pos = usize::from(heap_id(H_L3, COMPACT_CACHE_MIN_H, sub_idx));
        for h in COMPACT_CACHE_MIN_H..H_L3 {
            let sib = read_cache_node(pos ^ 1);
            l3_auth[h * N..(h + 1) * N].copy_from_slice(&sib);
            pos >>= 1;
        }

        // Write ckpts[0..3].
        out[WIRE_CKPTS_OFF..WIRE_CKPTS_OFF + HT_LAYERS * N].copy_from_slice(ckpts.as_flattened());
    }
}

/// Stream a `2^hl`-leaf subtree (`hl in {7, 7, 8}`) through an 8-node (`128 B`) Merkle stack,
/// writing `hl` authentication siblings into `auth_out` and returning the subtree root.
fn stream_subtree_compact(
    sk: &SecretKey,
    (sk_th, pub_th): (&TreeHasher, &TreeHasher),
    layer: u8,
    tree: u64,
    hl: usize,
    target: usize,
    auth_out: &mut [u8],
) -> [u8; N] {
    let n_leaves = 1usize << hl;
    let gkp_base = tree << hl;
    let mut stack = [[0u8; N]; H_L2];
    let mut root = [0u8; N];

    for local in 0..n_leaves {
        let gkp = gkp_base | u64::try_from(local).expect("local < 256");
        let mut node = wots_pk_single(sk, sk_th, pub_th, layer, gkp);
        if local == (target ^ 1) {
            auth_out[..N].copy_from_slice(&node);
        }
        let mut cur_u = local;
        for (h, slot) in stack[..hl].iter_mut().enumerate() {
            if (cur_u & 1) == 0 {
                *slot = node;
                break;
            }
            let parent_u = cur_u >> 1;
            let parent_h = h + 1;
            let hid = heap_id(hl, parent_h, parent_u);
            node = hash_c2_single_n(pub_th, slot, &node, addr_ht_node(layer, tree, hid));
            if parent_h < hl && parent_u == ((target >> parent_h) ^ 1) {
                auth_out[parent_h * N..(parent_h + 1) * N].copy_from_slice(&node);
            }
            cur_u = parent_u;
            if parent_h == hl {
                root = node;
            }
        }
    }
    root
}

impl fmt::Debug for CompactSignet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompactSignet").field("id", &self.id()).finish_non_exhaustive()
    }
}
