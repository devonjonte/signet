//! Standalone `#![no_std]`, zero-allocation, zero-ROM-table verifier for `BLINCS-128` (`PID = 0x60`).
//!
//! Provides two independent verification entry points:
//! - [`SignetId::verify`]: wide-batched wave-major verification over an in-memory `&[u8; 6240]`
//!   signature (fastest on AVX-512, AVX2, AArch64 NEON, and Cortex-M55 Helium MVE).
//! - [`SignetId::verify_streaming`]: single-pass forward-streaming verification consuming the
//!   `6,240 B` signature strictly monotonically from byte `0` to `6,240` with **`3.3 KiB` Cortex-M33 /
//!   `4.4 KiB` Cortex-M55 MVE total peak stack** (including `blake3-servil-core`) and zero signature
//!   buffering (ideal for RAM-constrained Cortex-M33/M55 targets).

#![no_std]
#![forbid(unsafe_code)]

use blake3_servil_core::throughput::TreeHasher;
use blake3_servil_core::{Hash, Mode, convenience, initialize};
use core::array::TryFromSliceError;
use core::error::Error;
use core::fmt;

/// Normative suite identifier for `BLINCS-128` (`PID = 0x60`).
pub const SUITE_NAME: &str = "BLINCS-BLAKE3-q1e9-128-w4c-f16a9-t4-7-8-16";
/// Normative protocol identifier (`PID = 0x60`).
pub const PID: u8 = 0x60;
/// Byte length of a [`SignetId`] verifying key (`32` bytes: `pk_seed(16) || root(16)`).
pub const SIGNET_ID_LEN: usize = 32;
/// Byte length of a `BLINCS-128` (`PID = 0x60`) wire signature (`6,240` bytes).
pub const IMPRINT_LEN: usize = 6_240;

const N: usize = 16;
const SALT_LEN: usize = 32;
const PUB_KEY_LABEL: &[u8; 15] = b"BLINCS-128-PUB\0";

const HT_LAYERS: usize = 3;
const H_L0: usize = 7;
const H_L1: usize = 8;
const H_L2: usize = 16;
const TOP_LOW_H: usize = 8;
const TOP_HIGH_H: usize = H_L2 - TOP_LOW_H;
const HYPER_BITS: usize = H_L0 + H_L1 + H_L2;
const HYPER_MASK: u32 = (1u32 << HYPER_BITS) - 1;

const WOTS_STEPS: u8 = 3;
const WOTS_LEN: usize = 64;
const WOTS_SIGMA: u16 = 68;
const CTR_W_LIMIT: u32 = 1u32 << 21;

const FORS_K: usize = 16;
const FORS_A: usize = 9;
const FORS_T: usize = 1 << FORS_A;
const FORS_MASK: u16 = (1u16 << FORS_A) - 1;
const GRIND_F_MASK: u16 = (1u16 << 14) - 1;

const CKPT_COUNT: usize = 4;
const WAVE_LANES: [usize; FORS_A] = [20, 20, 20, 20, 20, 20, 20, 19, 16];

const WIRE_SALT_OFF: usize = 0;
const WIRE_CTR_F_OFF: usize = 32;
const WIRE_CTR_W_OFF: usize = 36;
const WIRE_CKPTS_OFF: usize = 48;
const WIRE_FORS_LEAVES_OFF: usize = 112;
const WIRE_WOTS_OFF: usize = 368;
const WIRE_MERKLE_OFF: usize = 3_440;
const HEADER_LEN: usize = WIRE_FORS_LEAVES_OFF; // 112 B

const DOM_K_V: u64 = 0x1;
const DOM_K_1: u64 = 0x2;
const DOM_H_SUBSET: u64 = 0x3;
const DOM_FORS_LEAF: u64 = 0x5;
const DOM_FORS_NODE: u64 = 0x6;
const DOM_H_COMMIT: u64 = 0x7;
const DOM_WOTS_CHAIN: u64 = 0x9;
const DOM_WOTS_OTK: u64 = 0xA;
const DOM_HT_NODE: u64 = 0xB;
const DOM_H_WOTS: u64 = 0xC;
const PID_SHIFTED: u64 = (PID as u64) << 46;

#[inline]
const fn t_k_v() -> u64 {
    (DOM_K_V << 54) | PID_SHIFTED
}
#[inline]
const fn t_k_1() -> u64 {
    (DOM_K_1 << 54) | PID_SHIFTED
}
#[inline]
const fn t_h_subset(ctr_f: u32) -> u64 {
    (DOM_H_SUBSET << 54) | PID_SHIFTED | (ctr_f as u64)
}
#[inline]
const fn t_fors_leaf(j: u32, leaf: u16) -> u64 {
    (DOM_FORS_LEAF << 54) | ((j as u64) << 13) | (leaf as u64)
}
#[inline]
const fn t_fors_node(j: u32, h: u8, u: u16) -> u64 {
    (DOM_FORS_NODE << 54) | ((j as u64) << 16) | ((h as u64) << 12) | (u as u64)
}
#[inline]
const fn t_h_commit(j: u32, lvl: u8, q: u8) -> u64 {
    (DOM_H_COMMIT << 54) | ((j as u64) << 4) | ((lvl as u64) << 2) | (q as u64)
}
#[inline]
const fn t_wots_chain(layer: u8, gi: u32, c: u8, step: u8) -> u64 {
    (DOM_WOTS_CHAIN << 54) | ((layer as u64) << 39) | ((gi as u64) << 8) | ((c as u64) << 2) | (step as u64)
}
#[inline]
const fn t_wots_otk(layer: u8, gi: u32, lvl: u8, q: u8) -> u64 {
    (DOM_WOTS_OTK << 54) | ((layer as u64) << 37) | ((gi as u64) << 6) | ((lvl as u64) << 4) | (q as u64)
}
#[inline]
const fn t_ht_node(layer: u8, tree: u32, h: u8, u: u16) -> u64 {
    (DOM_HT_NODE << 54) | ((layer as u64) << 44) | ((tree as u64) << 20) | ((h as u64) << 15) | (u as u64)
}
#[inline]
const fn t_h_wots(layer: u8, gi: u32, ctr_w: u32) -> u64 {
    (DOM_H_WOTS << 54) | ((layer as u64) << 52) | ((gi as u64) << 21) | (ctr_w as u64)
}

/// Error returned when a signature does not verify under a [`SignetId`] and message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidImprint;

impl fmt::Display for InvalidImprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid BLINCS-128 imprint")
    }
}

impl Error for InvalidImprint {}

/// Error returned by [`SignetId::verify_streaming`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamVerifyError<E> {
    /// The signature failed cryptographic verification.
    InvalidImprint,
    /// The caller's forward signature reader returned an error.
    Reader(E),
}

impl<E: fmt::Display> fmt::Display for StreamVerifyError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidImprint => f.write_str("invalid BLINCS-128 imprint"),
            Self::Reader(e) => write!(f, "signature reader failed: {e}"),
        }
    }
}

impl<E: Error + 'static> Error for StreamVerifyError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Reader(e) => Some(e),
            Self::InvalidImprint => None,
        }
    }
}

/// 32-byte `BLINCS-128` (`PID = 0x60`) verifying key (`pk_seed(16) || root(16)`).
#[derive(Clone, Copy)]
pub struct SignetId {
    bytes: [u8; SIGNET_ID_LEN],
    root: [u8; N],
    pub_key: [u8; 32],
    k_v: [u8; 32],
}

impl SignetId {
    /// Construct a `SignetId` from its 32-byte canonical wire encoding (`pk_seed || root`).
    pub fn from_bytes(bytes: &[u8; SIGNET_ID_LEN]) -> Self {
        initialize();
        let mut pub_key = [0u8; 32];
        pub_key[..N].copy_from_slice(&bytes[..N]);
        pub_key[N..31].copy_from_slice(PUB_KEY_LABEL);
        pub_key[31] = PID;
        let mut root = [0u8; N];
        root.copy_from_slice(&bytes[N..]);
        let pub_th = TreeHasher::new(Mode::Keyed(&pub_key)).on_this_core();
        let k_v = *pub_th.compress_at(&root, t_k_v()).as_bytes();
        Self { bytes: *bytes, root, pub_key, k_v }
    }

    /// View the 32-byte canonical wire encoding (`pk_seed || root`).
    #[inline]
    pub fn as_bytes(&self) -> &[u8; SIGNET_ID_LEN] {
        &self.bytes
    }

    /// Verify a `6,240 B` wire signature over an in-memory `message` using the wide-batched
    /// wave-major SIMD path.
    pub fn verify(&self, message: &[u8], sig: &[u8; IMPRINT_LEN]) -> Result<(), InvalidImprint> {
        let mut r = [0u8; SALT_LEN];
        r.copy_from_slice(&sig[WIRE_SALT_OFF..WIRE_SALT_OFF + SALT_LEN]);
        let kv_th = TreeHasher::new(Mode::Keyed(&self.k_v)).on_this_core();
        let k_1 = *kv_th.compress_at(&r, t_k_1()).as_bytes();
        let mu = *convenience::hash_with(Mode::Keyed(&k_1), message).as_bytes();
        if self.verify_slice_from_mu(&kv_th, &mu, sig) { Ok(()) } else { Err(InvalidImprint) }
    }

    /// Single-pass forward-streaming verification consuming the `6,240 B` signature strictly
    /// monotonically from byte `0` to `6,240` via `read_exact` (`3.3 KiB` Cortex-M33 / `4.4 KiB`
    /// Cortex-M55 MVE total peak stack including `blake3-servil-core`, zero signature buffer).
    ///
    /// `hash_message_with_k1` receives the 32-byte message key `K_1` (derived immediately after
    /// reading the first 32 bytes `R` of the signature) and returns `mu = BLAKE3_keyed(K_1, M)`.
    pub fn verify_streaming<E>(
        &self,
        mut read_exact: impl FnMut(&mut [u8]) -> Result<(), E>,
        hash_message_with_k1: impl FnOnce(&[u8; 32]) -> Result<[u8; 32], E>,
    ) -> Result<(), StreamVerifyError<E>> {
        // 1. Read 112 B header [R(32) | ctr_f(4) | ctr_w(12) | ckpts(64)].
        let mut hdr = [0u8; HEADER_LEN];
        read_exact(&mut hdr).map_err(StreamVerifyError::Reader)?;
        let mut r = [0u8; SALT_LEN];
        r.copy_from_slice(&hdr[WIRE_SALT_OFF..WIRE_SALT_OFF + SALT_LEN]);

        let kv_th = TreeHasher::new(Mode::Keyed(&self.k_v)).on_this_core();
        let pub_th = TreeHasher::new(Mode::Keyed(&self.pub_key)).on_this_core();
        let k_1 = *kv_th.compress_at(&r, t_k_1()).as_bytes();
        let mu = hash_message_with_k1(&k_1).map_err(StreamVerifyError::Reader)?;

        let ctr_f = u32::from_le_bytes([hdr[WIRE_CTR_F_OFF], hdr[WIRE_CTR_F_OFF + 1], hdr[WIRE_CTR_F_OFF + 2], hdr[WIRE_CTR_F_OFF + 3]]);
        let x0 = *kv_th.compress_at(&mu, t_h_subset(ctr_f)).as_bytes();
        let Some((j, fors_idx)) = parse_subset(&x0) else {
            return Err(StreamVerifyError::InvalidImprint);
        };
        let (gi, tree, leaf) = ht_coords(j);

        let mut ctr_w = [0u32; HT_LAYERS];
        for (l, slot) in ctr_w.iter_mut().enumerate() {
            let off = WIRE_CTR_W_OFF + l * 4;
            *slot = u32::from_le_bytes([hdr[off], hdr[off + 1], hdr[off + 2], hdr[off + 3]]);
            if *slot >= CTR_W_LIMIT {
                return Err(StreamVerifyError::InvalidImprint);
            }
        }
        let mut ckpts = [[0u8; N]; CKPT_COUNT];
        for (c, slot) in ckpts.iter_mut().enumerate() {
            let off = WIRE_CKPTS_OFF + c * N;
            slot.copy_from_slice(&hdr[off..off + N]);
        }

        // 2. Read 256 B FORS raw leaves -> hash 16 FORS leaves + 3 H_WOTS in one `#[inline(never)]` phase!
        let (mut cur_fors, hwots_digests) = stream_phase1_fors_hwots(&pub_th, j, &fors_idx, &gi, &ctr_w, &ckpts, &mut read_exact)?;

        // 3. Stream WOTS layers 0, 1, 2 sequentially in 16-element (256 B = 4 OTK quad) chunks.
        let mut ht_leaves = [[0u8; N]; HT_LAYERS];
        for l in 0..HT_LAYERS {
            let l_u8 = u8::try_from(l).expect("l < 3");
            let (digits, sum) = decode_wots_digits(&hwots_digests[l]);
            if sum != WOTS_SIGMA {
                return Err(StreamVerifyError::InvalidImprint);
            }
            ht_leaves[l] = stream_wots_layer(&pub_th, l_u8, gi[l], &digits, &mut read_exact)?;
        }

        // 4. Stream 9 wave-major Merkle sibling rows (max 320 B/wave -> 20 lanes lockstep!).
        let [cur_l0, cur_l1, cur_l2_lo, cur_l2_hi] =
            stream_merkle_waves(&pub_th, j, &tree, &leaf, &fors_idx, &mut cur_fors, &ht_leaves, &ckpts[3], &mut read_exact)?;

        // 5. 4-ary h_commit + constant-time 5-way checkpoint & root check via blake3-servil-core Hash::eq.
        let computed_val0 = fold_h_commit(&pub_th, j, &cur_fors);
        if ct_eq_5_nodes(&[computed_val0, cur_l0, cur_l1, cur_l2_lo, cur_l2_hi], &[ckpts[0], ckpts[1], ckpts[2], ckpts[3], self.root]) {
            Ok(())
        } else {
            Err(StreamVerifyError::InvalidImprint)
        }
    }

    fn verify_slice_from_mu(&self, kv_th: &TreeHasher, mu: &[u8; 32], sig: &[u8; IMPRINT_LEN]) -> bool {
        let pub_th = TreeHasher::new(Mode::Keyed(&self.pub_key)).on_this_core();

        let ctr_f = u32::from_le_bytes([sig[WIRE_CTR_F_OFF], sig[WIRE_CTR_F_OFF + 1], sig[WIRE_CTR_F_OFF + 2], sig[WIRE_CTR_F_OFF + 3]]);
        let x0 = *kv_th.compress_at(mu, t_h_subset(ctr_f)).as_bytes();
        let Some((j, fors_idx)) = parse_subset(&x0) else {
            return false;
        };
        let (gi, tree, leaf) = ht_coords(j);

        let mut ctr_w = [0u32; HT_LAYERS];
        for (l, slot) in ctr_w.iter_mut().enumerate() {
            let off = WIRE_CTR_W_OFF + l * 4;
            *slot = u32::from_le_bytes([sig[off], sig[off + 1], sig[off + 2], sig[off + 3]]);
            if *slot >= CTR_W_LIMIT {
                return false;
            }
        }
        let mut ckpts = [[0u8; N]; CKPT_COUNT];
        for (c, slot) in ckpts.iter_mut().enumerate() {
            let off = WIRE_CKPTS_OFF + c * N;
            slot.copy_from_slice(&sig[off..off + N]);
        }

        let Some((mut cur_fors, digits)) = verify_phase1_slice(&pub_th, j, &fors_idx, &gi, &ctr_w, &ckpts, sig) else {
            return false;
        };

        let ht_leaves = verify_wots_slice(&pub_th, &gi, &digits, sig);
        let [cur_l0, cur_l1, cur_l2_lo, cur_l2_hi] = verify_merkle_waves_slice(&pub_th, j, &tree, &leaf, &fors_idx, &mut cur_fors, &ht_leaves, &ckpts[3], sig);

        let computed_val0 = fold_h_commit(&pub_th, j, &cur_fors);
        ct_eq_5_nodes(&[computed_val0, cur_l0, cur_l1, cur_l2_lo, cur_l2_hi], &[ckpts[0], ckpts[1], ckpts[2], ckpts[3], self.root])
    }
}

type StreamPhase1Out = ([[u8; N]; FORS_K], [[u8; N]; HT_LAYERS]);

#[inline(never)]
fn stream_phase1_fors_hwots<E>(
    pub_th: &TreeHasher,
    j: u32,
    fors_idx: &[u16; FORS_K],
    gi: &[u32; HT_LAYERS],
    ctr_w: &[u32; HT_LAYERS],
    ckpts: &[[u8; N]; CKPT_COUNT],
    read_exact: &mut impl FnMut(&mut [u8]) -> Result<(), E>,
) -> Result<StreamPhase1Out, StreamVerifyError<E>> {
    let mut p1_in = [[0u8; N]; 19];
    read_exact(p1_in[..FORS_K].as_flattened_mut()).map_err(StreamVerifyError::Reader)?;
    let mut p1_ctr = [0u64; 19];
    for m in 0..FORS_K {
        let fl = u16::try_from(m * FORS_T + usize::from(fors_idx[m])).expect("leaf < 8192");
        p1_ctr[m] = t_fors_leaf(j, fl);
    }
    for l in 0..HT_LAYERS {
        p1_in[FORS_K + l] = ckpts[l];
        p1_ctr[FORS_K + l] = t_h_wots(u8::try_from(l).expect("l < 3"), gi[l], ctr_w[l]);
    }
    let mut p1_out = [[0u8; N]; 19];
    pub_th.compress_many_at_trunc16(&p1_in, &p1_ctr, &mut p1_out);

    let mut cur_fors = [[0u8; N]; FORS_K];
    cur_fors.copy_from_slice(&p1_out[..FORS_K]);
    let mut hwots = [[0u8; N]; HT_LAYERS];
    hwots.copy_from_slice(&p1_out[FORS_K..FORS_K + HT_LAYERS]);
    Ok((cur_fors, hwots))
}

#[inline(never)]
fn stream_wots_layer<E>(
    pub_th: &TreeHasher,
    l_u8: u8,
    gi: u32,
    digits: &[u8; WOTS_LEN],
    read_exact: &mut impl FnMut(&mut [u8]) -> Result<(), E>,
) -> Result<[u8; N], StreamVerifyError<E>> {
    let mut mid16 = [[0u8; N]; 16];
    let mut grp_buf = [[0u8; N]; 16];
    let mut step_in = [[0u8; N]; 16];
    let mut step_ctr = [0u64; 16];
    let mut step_idx = [0u8; 16];
    let mut step_out = [[0u8; N]; 16];
    let mut otk_ctr = [0u64; 4];
    for chunk in 0..4 {
        let q_base = chunk * 4;
        let c_base = chunk * 16;
        read_exact(grp_buf.as_flattened_mut()).map_err(StreamVerifyError::Reader)?;
        for step in 0..WOTS_STEPS {
            let min_d = WOTS_STEPS - step;
            let mut cnt = 0usize;
            for (k, &elem) in grp_buf.iter().enumerate() {
                let c = c_base + k;
                if digits[c] >= min_d {
                    step_in[cnt] = elem;
                    step_ctr[cnt] = t_wots_chain(l_u8, gi, u8::try_from(c).expect("c < 64"), step);
                    step_idx[cnt] = u8::try_from(k).expect("k < 16");
                    cnt += 1;
                }
            }
            if cnt > 0 {
                pub_th.compress_many_at_trunc16(&step_in[..cnt], &step_ctr[..cnt], &mut step_out[..cnt]);
                for i in 0..cnt {
                    grp_buf[usize::from(step_idx[i])] = step_out[i];
                }
            }
        }
        for (q_rel, c_slot) in otk_ctr.iter_mut().enumerate() {
            *c_slot = t_wots_otk(l_u8, gi, 0, u8::try_from(q_base + q_rel).expect("q < 16"));
        }
        let (blks4, rem) = grp_buf.as_flattened().as_chunks::<64>();
        assert!(rem.is_empty());
        pub_th.compress_many_at_trunc16(blks4, &otk_ctr, &mut mid16[q_base..q_base + 4]);
    }
    for (q, c_slot) in otk_ctr.iter_mut().enumerate() {
        *c_slot = t_wots_otk(l_u8, gi, 1, u8::try_from(q).expect("q < 4"));
    }
    let (blk1, rem1) = mid16.as_flattened().as_chunks::<64>();
    assert!(rem1.is_empty());
    let mut mid4 = [[0u8; N]; 4];
    pub_th.compress_many_at_trunc16(blk1, &otk_ctr, &mut mid4);
    let (blk2, rem2) = mid4.as_flattened().as_chunks::<64>();
    assert!(rem2.is_empty());
    let full = *pub_th.compress_at(&blk2[0], t_wots_otk(l_u8, gi, 2, 0)).as_bytes();
    let mut leaf_out = [0u8; N];
    leaf_out.copy_from_slice(&full[..N]);
    Ok(leaf_out)
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn stream_merkle_waves<E>(
    pub_th: &TreeHasher,
    j: u32,
    tree: &[u32; HT_LAYERS],
    leaf: &[u16; HT_LAYERS],
    fors_idx: &[u16; FORS_K],
    cur_fors: &mut [[u8; N]; FORS_K],
    ht_leaves: &[[u8; N]; HT_LAYERS],
    ckpt_top_mid: &[u8; N],
    read_exact: &mut impl FnMut(&mut [u8]) -> Result<(), E>,
) -> Result<[[u8; N]; 4], StreamVerifyError<E>> {
    let mut cur_l0 = ht_leaves[0];
    let mut cur_l1 = ht_leaves[1];
    let mut cur_l2_lo = ht_leaves[2];
    let mut cur_l2_hi = *ckpt_top_mid;
    let mut sib_row = [[0u8; N]; 20];
    let mut m_in = [[0u8; 32]; 20];
    let mut m_ctr = [0u64; 20];
    let mut m_out = [[0u8; N]; 20];

    for (w, &lanes) in WAVE_LANES.iter().enumerate() {
        read_exact(sib_row[..lanes].as_flattened_mut()).map_err(StreamVerifyError::Reader)?;
        let h_u8 = u8::try_from(w + 1).expect("w + 1 <= 9");
        let mut lane = 0usize;
        for m in 0..FORS_K {
            let node_idx = usize::from(fors_idx[m]) >> w;
            order_pair(&mut m_in[lane], &cur_fors[m], &sib_row[lane], (node_idx & 1) != 0);
            let u_global = (m << (FORS_A - 1 - w)) + (node_idx >> 1);
            m_ctr[lane] = t_fors_node(j, h_u8, u16::try_from(u_global).expect("u < 4096"));
            lane += 1;
        }
        let l0_lane = if w < H_L0 {
            let idx = usize::from(leaf[0]) >> w;
            order_pair(&mut m_in[lane], &cur_l0, &sib_row[lane], (idx & 1) != 0);
            m_ctr[lane] = t_ht_node(0, tree[0], h_u8, u16::try_from(idx >> 1).expect("u < 64"));
            let at = lane;
            lane += 1;
            Some(at)
        } else {
            None
        };
        let l1_lane = if w < H_L1 {
            let idx = usize::from(leaf[1]) >> w;
            order_pair(&mut m_in[lane], &cur_l1, &sib_row[lane], (idx & 1) != 0);
            m_ctr[lane] = t_ht_node(1, tree[1], h_u8, u16::try_from(idx >> 1).expect("u < 128"));
            let at = lane;
            lane += 1;
            Some(at)
        } else {
            None
        };
        let l2_lo_lane = if w < TOP_LOW_H {
            let idx = usize::from(leaf[2]) >> w;
            order_pair(&mut m_in[lane], &cur_l2_lo, &sib_row[lane], (idx & 1) != 0);
            m_ctr[lane] = t_ht_node(2, 0, h_u8, u16::try_from(idx >> 1).expect("u < 32768"));
            let at = lane;
            lane += 1;
            Some(at)
        } else {
            None
        };
        let l2_hi_lane = if w < TOP_HIGH_H {
            let hi_h = TOP_LOW_H + w;
            let idx = usize::from(leaf[2]) >> hi_h;
            order_pair(&mut m_in[lane], &cur_l2_hi, &sib_row[lane], (idx & 1) != 0);
            m_ctr[lane] = t_ht_node(2, 0, u8::try_from(hi_h + 1).expect("h <= 16"), u16::try_from(idx >> 1).expect("u < 128"));
            let at = lane;
            lane += 1;
            Some(at)
        } else {
            None
        };
        assert_eq!(lane, lanes);
        pub_th.compress_many_at_trunc16(&m_in[..lanes], &m_ctr[..lanes], &mut m_out[..lanes]);
        cur_fors.copy_from_slice(&m_out[..FORS_K]);
        if let Some(at) = l0_lane {
            cur_l0 = m_out[at];
        }
        if let Some(at) = l1_lane {
            cur_l1 = m_out[at];
        }
        if let Some(at) = l2_lo_lane {
            cur_l2_lo = m_out[at];
        }
        if let Some(at) = l2_hi_lane {
            cur_l2_hi = m_out[at];
        }
    }
    Ok([cur_l0, cur_l1, cur_l2_lo, cur_l2_hi])
}

#[inline(never)]
#[allow(clippy::type_complexity)]
fn verify_phase1_slice(
    pub_th: &TreeHasher,
    j: u32,
    fors_idx: &[u16; FORS_K],
    gi: &[u32; HT_LAYERS],
    ctr_w: &[u32; HT_LAYERS],
    ckpts: &[[u8; N]; CKPT_COUNT],
    sig: &[u8; IMPRINT_LEN],
) -> Option<([[u8; N]; FORS_K], [[u8; WOTS_LEN]; HT_LAYERS])> {
    let mut p1_in = [[0u8; N]; 19];
    let mut p1_ctr = [0u64; 19];
    for m in 0..FORS_K {
        let off = WIRE_FORS_LEAVES_OFF + m * N;
        p1_in[m].copy_from_slice(&sig[off..off + N]);
        let fl = u16::try_from(m * FORS_T + usize::from(fors_idx[m])).expect("leaf < 8192");
        p1_ctr[m] = t_fors_leaf(j, fl);
    }
    for l in 0..HT_LAYERS {
        p1_in[FORS_K + l] = ckpts[l];
        p1_ctr[FORS_K + l] = t_h_wots(u8::try_from(l).expect("l < 3"), gi[l], ctr_w[l]);
    }
    let mut p1_out = [[0u8; N]; 19];
    pub_th.compress_many_at_trunc16(&p1_in, &p1_ctr, &mut p1_out);

    let mut digits = [[0u8; WOTS_LEN]; HT_LAYERS];
    for l in 0..HT_LAYERS {
        let (d, sum) = decode_wots_digits(&p1_out[FORS_K + l]);
        if sum != WOTS_SIGMA {
            return None;
        }
        digits[l] = d;
    }

    let mut cur_fors = [[0u8; N]; FORS_K];
    cur_fors.copy_from_slice(&p1_out[..FORS_K]);
    Some((cur_fors, digits))
}

#[cfg(target_arch = "arm")]
#[inline(never)]
fn verify_wots_slice(pub_th: &TreeHasher, gi: &[u32; HT_LAYERS], digits: &[[u8; WOTS_LEN]; HT_LAYERS], sig: &[u8; IMPRINT_LEN]) -> [[u8; N]; HT_LAYERS] {
    let mut ht_leaves = [[0u8; N]; HT_LAYERS];
    for (l, leaf_out) in ht_leaves.iter_mut().enumerate() {
        let l_u8 = u8::try_from(l).expect("l < 3");
        let l_off = WIRE_WOTS_OFF + l * WOTS_LEN * N;
        let mut mid16 = [[0u8; N]; 16];
        let mut grp = [[0u8; N]; 16];
        let mut s_in = [[0u8; N]; 16];
        let mut s_ctr = [0u64; 16];
        let mut s_idx = [0u8; 16];
        let mut s_out = [[0u8; N]; 16];
        let mut otk_ctr = [0u64; 4];
        for chunk in 0..4 {
            let q_base = chunk * 4;
            let c_base = chunk * 16;
            let base = l_off + c_base * N;
            grp.as_flattened_mut().copy_from_slice(&sig[base..base + 16 * N]);
            for step in 0..WOTS_STEPS {
                let min_d = WOTS_STEPS - step;
                let mut cnt = 0usize;
                for (k, &elem) in grp.iter().enumerate() {
                    let c = c_base + k;
                    if digits[l][c] >= min_d {
                        s_in[cnt] = elem;
                        s_ctr[cnt] = t_wots_chain(l_u8, gi[l], u8::try_from(c).expect("c < 64"), step);
                        s_idx[cnt] = u8::try_from(k).expect("k < 16");
                        cnt += 1;
                    }
                }
                if cnt > 0 {
                    pub_th.compress_many_at_trunc16(&s_in[..cnt], &s_ctr[..cnt], &mut s_out[..cnt]);
                    for i in 0..cnt {
                        grp[usize::from(s_idx[i])] = s_out[i];
                    }
                }
            }
            for (q_rel, c_slot) in otk_ctr.iter_mut().enumerate() {
                *c_slot = t_wots_otk(l_u8, gi[l], 0, u8::try_from(q_base + q_rel).expect("q < 16"));
            }
            let (blk4, rem4) = grp.as_flattened().as_chunks::<64>();
            assert!(rem4.is_empty());
            pub_th.compress_many_at_trunc16(blk4, &otk_ctr, &mut mid16[q_base..q_base + 4]);
        }
        for (q, c_slot) in otk_ctr.iter_mut().enumerate() {
            *c_slot = t_wots_otk(l_u8, gi[l], 1, u8::try_from(q).expect("q < 4"));
        }
        let (blk1, rem1) = mid16.as_flattened().as_chunks::<64>();
        assert!(rem1.is_empty());
        let mut mid4 = [[0u8; N]; 4];
        pub_th.compress_many_at_trunc16(blk1, &otk_ctr, &mut mid4);
        let (blk2, rem2) = mid4.as_flattened().as_chunks::<64>();
        assert!(rem2.is_empty());
        let full = *pub_th.compress_at(&blk2[0], t_wots_otk(l_u8, gi[l], 2, 0)).as_bytes();
        leaf_out.copy_from_slice(&full[..N]);
    }
    ht_leaves
}

#[cfg(not(target_arch = "arm"))]
#[inline(never)]
fn verify_wots_slice(pub_th: &TreeHasher, gi: &[u32; HT_LAYERS], digits: &[[u8; WOTS_LEN]; HT_LAYERS], sig: &[u8; IMPRINT_LEN]) -> [[u8; N]; HT_LAYERS] {
    // Bucket-sort all 192 chains once by digit (d == 3 -> [0..c3], d == 2 -> [c3..c32],
    // d == 1 -> [c32..n_nz], d == 0 -> directly into zero-copy 4-ary OTK input buffer `buf64`).
    let mut cnt = [0usize; 4];
    for l_digits in digits {
        for &d in l_digits {
            cnt[usize::from(d)] += 1;
        }
    }
    let c3 = cnt[3];
    let c32 = c3 + cnt[2];
    let n_nz = c32 + cnt[1];
    let mut cur_pos = [0usize, c32, c3, 0];

    let mut buf64 = [[0u8; 64]; 48];
    let mut w_in = [[0u8; N]; HT_LAYERS * WOTS_LEN];
    let mut w_out = [[0u8; N]; HT_LAYERS * WOTS_LEN];
    let mut w_ctr = [0u64; HT_LAYERS * WOTS_LEN];
    let mut w_dst = [0u16; HT_LAYERS * WOTS_LEN];
    let (wots_chunks, rem) = sig[WIRE_WOTS_OFF..WIRE_WOTS_OFF + HT_LAYERS * WOTS_LEN * N].as_chunks::<N>();
    assert!(rem.is_empty());
    {
        let flat = buf64.as_flattened_mut();
        for (l, l_digits) in digits.iter().enumerate() {
            let l_u8 = u8::try_from(l).expect("l < 3");
            let base = l * WOTS_LEN;
            for (c, &d) in l_digits.iter().enumerate() {
                let g_idx = base + c;
                if d == 0 {
                    flat[g_idx * N..(g_idx + 1) * N].copy_from_slice(&wots_chunks[g_idx]);
                } else {
                    let slot = cur_pos[usize::from(d)];
                    cur_pos[usize::from(d)] = slot + 1;
                    w_in[slot] = wots_chunks[g_idx];
                    w_ctr[slot] = t_wots_chain(l_u8, gi[l], u8::try_from(c).expect("c < 64"), WOTS_STEPS - d);
                    w_dst[slot] = u16::try_from(g_idx).expect("g_idx < 192");
                }
            }
        }
    }

    if c3 > 0 {
        pub_th.compress_many_at_trunc16(&w_in[..c3], &w_ctr[..c3], &mut w_out[..c3]);
        w_in[..c3].copy_from_slice(&w_out[..c3]);
        for ctr in &mut w_ctr[..c3] {
            *ctr += 1;
        }
    }
    if c32 > 0 {
        pub_th.compress_many_at_trunc16(&w_in[..c32], &w_ctr[..c32], &mut w_out[..c32]);
        w_in[..c32].copy_from_slice(&w_out[..c32]);
        for ctr in &mut w_ctr[..c32] {
            *ctr += 1;
        }
    }
    if n_nz > 0 {
        pub_th.compress_many_at_trunc16(&w_in[..n_nz], &w_ctr[..n_nz], &mut w_out[..n_nz]);
        let flat = buf64.as_flattened_mut();
        for i in 0..n_nz {
            let g_idx = usize::from(w_dst[i]);
            flat[g_idx * N..(g_idx + 1) * N].copy_from_slice(&w_out[i]);
        }
    }

    // Zero-copy 4-ary WOTS_OTK: 48 -> 12 -> 3 across all 3 layers!
    for (l, &gi_l) in gi.iter().enumerate() {
        let l_u8 = u8::try_from(l).expect("l < 3");
        for q in 0..16 {
            w_ctr[l * 16 + q] = t_wots_otk(l_u8, gi_l, 0, u8::try_from(q).expect("q < 16"));
        }
    }
    let mut mid48 = [[0u8; N]; 48];
    pub_th.compress_many_at_trunc16(&buf64, &w_ctr[..48], &mut mid48);

    for (l, &gi_l) in gi.iter().enumerate() {
        let l_u8 = u8::try_from(l).expect("l < 3");
        for q in 0..4 {
            w_ctr[l * 4 + q] = t_wots_otk(l_u8, gi_l, 1, u8::try_from(q).expect("q < 4"));
        }
    }
    let (blk1, rem1) = mid48.as_flattened().as_chunks::<64>();
    assert!(rem1.is_empty());
    let mut mid12 = [[0u8; N]; 12];
    pub_th.compress_many_at_trunc16(blk1, &w_ctr[..12], &mut mid12);

    for (l, &gi_l) in gi.iter().enumerate() {
        w_ctr[l] = t_wots_otk(u8::try_from(l).expect("l < 3"), gi_l, 2, 0);
    }
    let (blk2, rem2) = mid12.as_flattened().as_chunks::<64>();
    assert!(rem2.is_empty());
    let mut ht_leaves = [[0u8; N]; HT_LAYERS];
    pub_th.compress_many_at_trunc16(blk2, &w_ctr[..HT_LAYERS], &mut ht_leaves);
    ht_leaves
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn verify_merkle_waves_slice(
    pub_th: &TreeHasher,
    j: u32,
    tree: &[u32; HT_LAYERS],
    leaf: &[u16; HT_LAYERS],
    fors_idx: &[u16; FORS_K],
    cur_fors: &mut [[u8; N]; FORS_K],
    ht_leaves: &[[u8; N]; HT_LAYERS],
    top_mid: &[u8; N],
    sig: &[u8; IMPRINT_LEN],
) -> [[u8; N]; 4] {
    let mut cur_l0 = ht_leaves[0];
    let mut cur_l1 = ht_leaves[1];
    let mut cur_l2_lo = ht_leaves[2];
    let mut cur_l2_hi = *top_mid;
    let mut m_in = [[0u8; 32]; 20];
    let mut m_ctr = [0u64; 20];
    let mut m_out = [[0u8; N]; 20];
    let mut sib_pos = WIRE_MERKLE_OFF;

    for (w, &expected_lanes) in WAVE_LANES.iter().enumerate() {
        let h_u8 = u8::try_from(w + 1).expect("w + 1 <= 9");
        let mut lane = 0usize;
        for (m, cur_m) in cur_fors.iter().enumerate() {
            let sib = &sig[sib_pos..sib_pos + N];
            sib_pos += N;
            let node_idx = usize::from(fors_idx[m]) >> w;
            order_pair_slice(&mut m_in[lane], cur_m, sib, (node_idx & 1) != 0);
            let u_global = (m << (FORS_A - 1 - w)) + (node_idx >> 1);
            m_ctr[lane] = t_fors_node(j, h_u8, u16::try_from(u_global).expect("u < 4096"));
            lane += 1;
        }
        let l0_lane = if w < H_L0 {
            let sib = &sig[sib_pos..sib_pos + N];
            sib_pos += N;
            let idx = usize::from(leaf[0]) >> w;
            order_pair_slice(&mut m_in[lane], &cur_l0, sib, (idx & 1) != 0);
            m_ctr[lane] = t_ht_node(0, tree[0], h_u8, u16::try_from(idx >> 1).expect("u < 64"));
            let at = lane;
            lane += 1;
            Some(at)
        } else {
            None
        };
        let l1_lane = if w < H_L1 {
            let sib = &sig[sib_pos..sib_pos + N];
            sib_pos += N;
            let idx = usize::from(leaf[1]) >> w;
            order_pair_slice(&mut m_in[lane], &cur_l1, sib, (idx & 1) != 0);
            m_ctr[lane] = t_ht_node(1, tree[1], h_u8, u16::try_from(idx >> 1).expect("u < 128"));
            let at = lane;
            lane += 1;
            Some(at)
        } else {
            None
        };
        let l2_lo_lane = if w < TOP_LOW_H {
            let sib = &sig[sib_pos..sib_pos + N];
            sib_pos += N;
            let idx = usize::from(leaf[2]) >> w;
            order_pair_slice(&mut m_in[lane], &cur_l2_lo, sib, (idx & 1) != 0);
            m_ctr[lane] = t_ht_node(2, 0, h_u8, u16::try_from(idx >> 1).expect("u < 32768"));
            let at = lane;
            lane += 1;
            Some(at)
        } else {
            None
        };
        let l2_hi_lane = if w < TOP_HIGH_H {
            let sib = &sig[sib_pos..sib_pos + N];
            sib_pos += N;
            let hi_h = TOP_LOW_H + w;
            let idx = usize::from(leaf[2]) >> hi_h;
            order_pair_slice(&mut m_in[lane], &cur_l2_hi, sib, (idx & 1) != 0);
            m_ctr[lane] = t_ht_node(2, 0, u8::try_from(hi_h + 1).expect("h <= 16"), u16::try_from(idx >> 1).expect("u < 128"));
            let at = lane;
            lane += 1;
            Some(at)
        } else {
            None
        };
        assert_eq!(lane, expected_lanes);
        pub_th.compress_many_at_trunc16(&m_in[..lane], &m_ctr[..lane], &mut m_out[..lane]);
        cur_fors.copy_from_slice(&m_out[..FORS_K]);
        if let Some(at) = l0_lane {
            cur_l0 = m_out[at];
        }
        if let Some(at) = l1_lane {
            cur_l1 = m_out[at];
        }
        if let Some(at) = l2_lo_lane {
            cur_l2_lo = m_out[at];
        }
        if let Some(at) = l2_hi_lane {
            cur_l2_hi = m_out[at];
        }
    }
    assert_eq!(sib_pos, IMPRINT_LEN);
    [cur_l0, cur_l1, cur_l2_lo, cur_l2_hi]
}

impl PartialEq for SignetId {
    fn eq(&self, other: &Self) -> bool {
        Hash::from_bytes(self.bytes) == other.bytes
    }
}

impl Eq for SignetId {}

impl AsRef<[u8]> for SignetId {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl TryFrom<&[u8]> for SignetId {
    type Error = TryFromSliceError;

    #[inline]
    fn try_from(slice: &[u8]) -> Result<Self, Self::Error> {
        let arr: &[u8; SIGNET_ID_LEN] = slice.try_into()?;
        Ok(Self::from_bytes(arr))
    }
}

impl fmt::Debug for SignetId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SignetId").field(&self.bytes).finish()
    }
}

#[inline]
fn order_pair(dst: &mut [u8; 32], cur: &[u8; N], sib: &[u8; N], is_right: bool) {
    if !is_right {
        dst[..N].copy_from_slice(cur);
        dst[N..].copy_from_slice(sib);
    } else {
        dst[..N].copy_from_slice(sib);
        dst[N..].copy_from_slice(cur);
    }
}

#[inline]
fn order_pair_slice(dst: &mut [u8; 32], cur: &[u8; N], sib: &[u8], is_right: bool) {
    if !is_right {
        dst[..N].copy_from_slice(cur);
        dst[N..].copy_from_slice(sib);
    } else {
        dst[..N].copy_from_slice(sib);
        dst[N..].copy_from_slice(cur);
    }
}

#[inline]
fn parse_subset(x0: &[u8; 32]) -> Option<(u32, [u16; FORS_K])> {
    if (u16::from_le_bytes([x0[4], x0[5]]) & GRIND_F_MASK) != 0 {
        return None;
    }
    let j = u32::from_le_bytes([x0[0], x0[1], x0[2], x0[3]]) & HYPER_MASK;
    let mut fors_idx = [0u16; FORS_K];
    for (m, slot) in fors_idx.iter_mut().enumerate() {
        let bit = m * 9;
        let byte = 8 + (bit >> 3);
        let shift = bit & 7;
        *slot = (u16::from_le_bytes([x0[byte], x0[byte + 1]]) >> shift) & FORS_MASK;
    }
    Some((j, fors_idx))
}

#[inline]
fn ht_coords(j: u32) -> ([u32; HT_LAYERS], [u32; HT_LAYERS], [u16; HT_LAYERS]) {
    let gi0 = j;
    let tree0 = gi0 >> H_L0;
    let leaf0 = u16::try_from(gi0 & ((1 << H_L0) - 1)).expect("leaf0 < 128");
    let gi1 = tree0;
    let tree1 = gi1 >> H_L1;
    let leaf1 = u16::try_from(gi1 & ((1 << H_L1) - 1)).expect("leaf1 < 256");
    let gi2 = tree1;
    let leaf2 = u16::try_from(gi2 & ((1 << H_L2) - 1)).expect("leaf2 < 65536");
    ([gi0, gi1, gi2], [tree0, tree1, 0], [leaf0, leaf1, leaf2])
}

#[inline]
fn decode_wots_digits(hash16: &[u8; N]) -> ([u8; WOTS_LEN], u16) {
    let mut digits = [0u8; WOTS_LEN];
    let mut sum = 0u16;
    for (byte_idx, &b) in hash16.iter().enumerate() {
        let d0 = b & 3;
        let d1 = (b >> 2) & 3;
        let d2 = (b >> 4) & 3;
        let d3 = (b >> 6) & 3;
        digits[4 * byte_idx] = d0;
        digits[4 * byte_idx + 1] = d1;
        digits[4 * byte_idx + 2] = d2;
        digits[4 * byte_idx + 3] = d3;
        sum += u16::from(d0) + u16::from(d1) + u16::from(d2) + u16::from(d3);
    }
    (digits, sum)
}

#[inline]
fn fold_h_commit(pub_th: &TreeHasher, j: u32, roots: &[[u8; N]; FORS_K]) -> [u8; N] {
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
    pub_th.compress_many_at_trunc16(&blk0, &ctr0, &mut mid);
    let mut blk1 = [0u8; 64];
    blk1[0..16].copy_from_slice(&mid[0]);
    blk1[16..32].copy_from_slice(&mid[1]);
    blk1[32..48].copy_from_slice(&mid[2]);
    blk1[48..64].copy_from_slice(&mid[3]);
    let full = *pub_th.compress_at(&blk1, t_h_commit(j, 1, 0)).as_bytes();
    let mut out = [0u8; N];
    out.copy_from_slice(&full[..N]);
    out
}

/// Constant-time equality over five 16-byte nodes via `blake3-servil-core`'s branchless `Hash::eq`
/// (three non-short-circuiting 32-byte comparisons).
#[inline]
fn ct_eq_5_nodes(a: &[[u8; N]; 5], b: &[[u8; N]; 5]) -> bool {
    let mut x = [0u8; 32];
    let mut y = [0u8; 32];
    x[..N].copy_from_slice(&a[0]);
    x[N..].copy_from_slice(&a[1]);
    y[..N].copy_from_slice(&b[0]);
    y[N..].copy_from_slice(&b[1]);
    let eq0 = Hash::from_bytes(x) == y;

    x[..N].copy_from_slice(&a[2]);
    x[N..].copy_from_slice(&a[3]);
    y[..N].copy_from_slice(&b[2]);
    y[N..].copy_from_slice(&b[3]);
    let eq1 = Hash::from_bytes(x) == y;

    x[..N].copy_from_slice(&a[4]);
    x[N..].fill(0);
    y[..N].copy_from_slice(&b[4]);
    y[N..].fill(0);
    let eq2 = Hash::from_bytes(x) == y;

    eq0 & eq1 & eq2
}
