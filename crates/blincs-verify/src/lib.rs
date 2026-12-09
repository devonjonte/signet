//! Standalone `#![no_std]`, zero-allocation, zero-ROM-table verifier for `BLINCS-128` (`PID = 0x63`).
//!
//! Provides two independent verification entry points:
//! - [`SignetId::verify`]: wide-batched wave-major verification over an in-memory `&[u8; 6520]`
//!   signature (zero-copy ping-pong WOTS+C and in-place `[20×7, 19×1, 16×2]` Merkle waves on
//!   desktop/server, low-stack 16-chain WOTS chunking on 32-bit ARM).
//! - [`SignetId::verify_streaming`]: single-pass forward-streaming verification consuming the
//!   `6,520 B` signature strictly monotonically from byte `0` to `6,520` with zero signature
//!   buffering (ideal for RAM-constrained Cortex-M33/M55 targets).

#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "std")]
extern crate std;

use blake3_servil_core::throughput::TreeHasher;
use blake3_servil_core::{Hash, Mode, convenience, initialize};
use core::array::TryFromSliceError;
use core::borrow::Borrow;
use core::error::Error;
use core::fmt;

/// Normative suite identifier for `BLINCS-128` (`PID = 0x63`).
pub const SUITE_NAME: &str = "BLINCS-BLAKE3-q1e9-128-w4c72-f16a10-t4-7-8-16";
/// Normative protocol identifier (`PID = 0x63`).
pub const PID: u8 = 0x63;
/// Byte length of a [`SignetId`] verifying key (`32` bytes: `vk = K_V`).
pub const SIGNET_ID_LEN: usize = 32;
/// Byte length of a `BLINCS-128` (`PID = 0x63`) wire signature (`6,520` bytes).
pub const IMPRINT_LEN: usize = 6_520;

const N: usize = 16;
const PK_SEED_LEN: usize = 24;
const SALT_LEN: usize = 32;
const PUB_KEY_LABEL: &[u8; 7] = b"BLINCS\0";

const HT_LAYERS: usize = 3;
const H_L0: usize = 7;
const H_L1: usize = 8;
const H_L2: usize = 16;
const TOP_LOW_H: usize = 8;
const HYPER_BITS: usize = H_L0 + H_L1 + H_L2;
const HYPER_MASK: u32 = (1u32 << HYPER_BITS) - 1;

const WOTS_STEPS: u8 = 3;
const WOTS_LEN: usize = 64;
const WOTS_SIGMA: u16 = 72;
const CTR_W_LIMIT: u32 = 1u32 << 21;

const FORS_K: usize = 16;
const FORS_A: usize = 10;
const FORS_T: usize = 1 << FORS_A;
const FORS_MASK: u16 = (1u16 << FORS_A) - 1;
const GRIND_F_MASK: u16 = (1u16 << 8) - 1;

const CKPT_COUNT: usize = 4;
const WAVE_LANES: [usize; FORS_A] = [20, 20, 20, 20, 20, 20, 20, 19, 16, 16];

const WIRE_SALT_OFF: usize = 0;
const WIRE_PK_SEED_OFF: usize = 32;
const WIRE_CTR_F_OFF: usize = 56;
const WIRE_CTR_W_OFF: usize = 60;
const WIRE_CKPTS_OFF: usize = 72;
const WIRE_FORS_LEAVES_OFF: usize = 136;
const WIRE_WOTS_OFF: usize = 392;
const WIRE_MERKLE_OFF: usize = 3_464;
const HEADER_LEN: usize = WIRE_FORS_LEAVES_OFF; // 136 B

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
    (DOM_FORS_LEAF << 54) | ((j as u64) << 14) | (leaf as u64)
}
#[inline]
const fn t_fors_node(j: u32, h: u8, u: u16) -> u64 {
    (DOM_FORS_NODE << 54) | ((j as u64) << 17) | ((h as u64) << 13) | (u as u64)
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

#[inline]
fn hash_message_slice(k_1: &[u8; 32], message: &[u8]) -> [u8; 32] {
    if message.len() <= 64 {
        *TreeHasher::new(Mode::Keyed(k_1)).on_this_core().compress_at(message, 0).as_bytes()
    } else if message.len() <= 16_384 {
        *TreeHasher::new(Mode::Keyed(k_1)).on_this_core().hash(message).as_bytes()
    } else {
        *TreeHasher::new(Mode::Keyed(k_1)).hash(message).as_bytes()
    }
}

#[inline]
fn expand_pub_key(pk_seed: &[u8]) -> [u8; 32] {
    let mut key = [0u8; 32];
    key[..PK_SEED_LEN].copy_from_slice(pk_seed);
    key[PK_SEED_LEN..31].copy_from_slice(PUB_KEY_LABEL);
    key[31] = PID;
    key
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

/// Single-pass message byte sink passed to [`SignetId::verify_with`] and
/// [`SignetId::verify_streaming`].
///
/// The underlying keyed-BLAKE3 hasher (`Mode::Keyed(&k_1)`) is initialized internally before the
/// caller's closure runs and `k_1` is never exposed, preventing accidental unkeyed or wrong-mode
/// hashing. Feed raw message bytes via [`VerifySink::update`] (or `std::io::Write` when the `std`
/// feature is enabled).
pub struct VerifySink<'a> {
    hasher: &'a mut convenience::Hasher,
    total_bytes: u64,
    overflowed: bool,
}

impl fmt::Debug for VerifySink<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifySink").field("total_bytes", &self.total_bytes).field("overflowed", &self.overflowed).finish()
    }
}

impl<'a> VerifySink<'a> {
    fn new(hasher: &'a mut convenience::Hasher) -> Self {
        Self { hasher, total_bytes: 0, overflowed: false }
    }

    fn push(&mut self, bytes: &[u8]) -> bool {
        if self.overflowed {
            return false;
        }
        let Some(total) = u64::try_from(bytes.len()).ok().and_then(|n| self.total_bytes.checked_add(n)) else {
            self.overflowed = true;
            return false;
        };
        self.total_bytes = total;
        self.hasher.update(bytes);
        true
    }

    /// Feed a slice of message bytes into `H_MSG(K_1; M)`.
    ///
    /// If the cumulative byte count would exceed `u64::MAX`, the sink enters a sticky overflowed
    /// state and ignores subsequent writes.
    pub fn update(&mut self, bytes: &[u8]) {
        let _ = self.push(bytes);
    }

    #[doc(hidden)]
    pub fn __set_total_for_test(&mut self, total: u64) {
        self.total_bytes = total;
    }
}

#[cfg(feature = "std")]
impl std::io::Write for VerifySink<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if !self.push(buf) {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "stream length exceeds u64::MAX"));
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Error returned by [`SignetId::verify_with`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError<E> {
    /// The signature failed cryptographic verification.
    InvalidImprint,
    /// The streamed message exceeded `u64::MAX` bytes.
    StreamTooLong,
    /// The caller's message producer returned an error.
    Producer(E),
}

impl<E: fmt::Display> fmt::Display for VerifyError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidImprint => f.write_str("invalid BLINCS-128 imprint"),
            Self::StreamTooLong => f.write_str("streamed message exceeds u64::MAX bytes"),
            Self::Producer(e) => write!(f, "message producer failed: {e}"),
        }
    }
}

impl<E: Error + 'static> Error for VerifyError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Producer(e) => Some(e),
            Self::InvalidImprint | Self::StreamTooLong => None,
        }
    }
}

/// Error returned by [`SignetId::verify_streaming`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamVerifyError<E> {
    /// The signature failed cryptographic verification.
    InvalidImprint,
    /// The streamed message exceeded `u64::MAX` bytes.
    StreamTooLong,
    /// The caller's forward signature reader or message producer returned an error.
    Reader(E),
}

impl<E: fmt::Display> fmt::Display for StreamVerifyError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidImprint => f.write_str("invalid BLINCS-128 imprint"),
            Self::StreamTooLong => f.write_str("streamed message exceeds u64::MAX bytes"),
            Self::Reader(e) => write!(f, "signature/message reader failed: {e}"),
        }
    }
}

impl<E: Error + 'static> Error for StreamVerifyError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Reader(e) => Some(e),
            Self::InvalidImprint | Self::StreamTooLong => None,
        }
    }
}

/// 32-byte `BLINCS-128` (`PID = 0x63`) verifying key (`vk = K_V`).
#[derive(Clone, Copy)]
pub struct SignetId {
    bytes: [u8; SIGNET_ID_LEN],
}

impl SignetId {
    /// Construct a `SignetId` from its 32-byte canonical wire encoding (`vk = K_V`).
    #[inline]
    pub fn from_bytes(bytes: &[u8; SIGNET_ID_LEN]) -> Self {
        initialize();
        Self { bytes: *bytes }
    }

    /// View the 32-byte canonical wire encoding (`vk = K_V`).
    #[inline]
    pub fn as_bytes(&self) -> &[u8; SIGNET_ID_LEN] {
        &self.bytes
    }

    /// Verify a `6,520 B` wire signature (`&[u8; IMPRINT_LEN]` or `&blincs::Imprint`) over an
    /// in-memory `message` using the wide-batched wave-major SIMD path.
    #[inline]
    pub fn verify<S: Borrow<[u8; IMPRINT_LEN]> + ?Sized>(&self, message: &[u8], sig: &S) -> Result<(), InvalidImprint> {
        self.verify_bytes(message, sig.borrow())
    }

    /// Verify a raw `6,520 B` wire signature over an in-memory `message`.
    pub fn verify_bytes(&self, message: &[u8], sig: &[u8; IMPRINT_LEN]) -> Result<(), InvalidImprint> {
        let Some(ctr_w) = parse_ctr_w(sig) else {
            return Err(InvalidImprint);
        };
        let mut r = [0u8; SALT_LEN];
        r.copy_from_slice(&sig[WIRE_SALT_OFF..WIRE_SALT_OFF + SALT_LEN]);
        let kv_th = TreeHasher::new(Mode::Keyed(&self.bytes)).on_this_core();
        let k_1 = *kv_th.compress_at(&r, t_k_1()).as_bytes();
        let mu = hash_message_slice(&k_1, message);
        if self.verify_slice_from_mu(&kv_th, &mu, &ctr_w, sig) { Ok(()) } else { Err(InvalidImprint) }
    }

    /// Verify a `6,520 B` wire signature (`&[u8; IMPRINT_LEN]` or `&blincs::Imprint`) over a
    /// streamed message in a single forward pass.
    ///
    /// Out-of-range WOTS+C counters (`ctr_w[l] >= 2^21`) are rejected before invoking `feed`.
    pub fn verify_with<E, S: Borrow<[u8; IMPRINT_LEN]> + ?Sized>(
        &self,
        sig: &S,
        mut feed: impl for<'s> FnMut(&mut VerifySink<'s>) -> Result<(), E>,
    ) -> Result<(), VerifyError<E>> {
        let sig = sig.borrow();
        let Some(ctr_w) = parse_ctr_w(sig) else {
            return Err(VerifyError::InvalidImprint);
        };
        let mut r = [0u8; SALT_LEN];
        r.copy_from_slice(&sig[WIRE_SALT_OFF..WIRE_SALT_OFF + SALT_LEN]);
        let kv_th = TreeHasher::new(Mode::Keyed(&self.bytes)).on_this_core();
        let k_1 = *kv_th.compress_at(&r, t_k_1()).as_bytes();
        let mut hasher = convenience::Hasher::new(Mode::Keyed(&k_1), None);
        let mut sink = VerifySink::new(&mut hasher);
        feed(&mut sink).map_err(VerifyError::Producer)?;
        if sink.overflowed {
            return Err(VerifyError::StreamTooLong);
        }
        let mu = *hasher.finalize().as_bytes();
        if self.verify_slice_from_mu(&kv_th, &mu, &ctr_w, sig) { Ok(()) } else { Err(VerifyError::InvalidImprint) }
    }

    /// Single-pass forward-streaming verification consuming the `6,520 B` signature strictly
    /// monotonically from byte `0` to `6,520` via `read_exact` (zero signature buffer) and reading
    /// the message once through [`VerifySink`] (with `K_1` bound internally so callers cannot hash
    /// unkeyed or with the wrong BLAKE3 mode).
    ///
    /// **Early return on invalid input:** fail-fast checks (`ctr_w >= 2^21` before invoking
    /// `feed_message`, `parse_subset`, and WOTS+C digit sum `!= 72`) may return
    /// `Err(StreamVerifyError::InvalidImprint)` after reading only `136 B` or `392 B` without
    /// consuming all `6,520` bytes. Framed transport callers should drain or close the stream on
    /// error.
    pub fn verify_streaming<E>(
        &self,
        mut read_exact: impl FnMut(&mut [u8]) -> Result<(), E>,
        feed_message: impl for<'s> FnOnce(&mut VerifySink<'s>) -> Result<(), E>,
    ) -> Result<(), StreamVerifyError<E>> {
        // 1. Read 136 B header [R(32) | pk_seed(24) | ctr_f(4) | ctr_w(12) | ckpts(64)].
        let mut hdr = [0u8; HEADER_LEN];
        read_exact(&mut hdr).map_err(StreamVerifyError::Reader)?;
        let Some(ctr_w) = parse_ctr_w(&hdr) else {
            return Err(StreamVerifyError::InvalidImprint);
        };
        let mut r = [0u8; SALT_LEN];
        r.copy_from_slice(&hdr[WIRE_SALT_OFF..WIRE_SALT_OFF + SALT_LEN]);

        let kv_th = TreeHasher::new(Mode::Keyed(&self.bytes)).on_this_core();
        let k_1 = *kv_th.compress_at(&r, t_k_1()).as_bytes();
        let mut msg_hasher = convenience::Hasher::new(Mode::Keyed(&k_1), None);
        let mut msg_sink = VerifySink::new(&mut msg_hasher);
        feed_message(&mut msg_sink).map_err(StreamVerifyError::Reader)?;
        if msg_sink.overflowed {
            return Err(StreamVerifyError::StreamTooLong);
        }
        let mu = *msg_hasher.finalize().as_bytes();

        let ctr_f = u32::from_le_bytes([hdr[WIRE_CTR_F_OFF], hdr[WIRE_CTR_F_OFF + 1], hdr[WIRE_CTR_F_OFF + 2], hdr[WIRE_CTR_F_OFF + 3]]);
        let x0 = *kv_th.compress_at(&mu, t_h_subset(ctr_f)).as_bytes();
        let Some((j, fors_idx)) = parse_subset(&x0) else {
            return Err(StreamVerifyError::InvalidImprint);
        };
        let (gi, tree, leaf) = ht_coords(j);

        let mut ckpts = [[0u8; N]; CKPT_COUNT];
        for (c, slot) in ckpts.iter_mut().enumerate() {
            let off = WIRE_CKPTS_OFF + c * N;
            slot.copy_from_slice(&hdr[off..off + N]);
        }

        let pub_key = expand_pub_key(&hdr[WIRE_PK_SEED_OFF..WIRE_PK_SEED_OFF + PK_SEED_LEN]);
        let pub_th = TreeHasher::new(Mode::Keyed(&pub_key)).on_this_core();

        // 2. Read 256 B FORS raw leaves -> hash 16 FORS leaves + 3 H_WOTS in one `#[inline(never)]` phase!
        let (mut cur_fors, hwots_digests) = stream_phase1_fors_hwots(&pub_th, j, &fors_idx, &gi, &ctr_w, &ckpts, &mut read_exact)?;

        // 3. Stream WOTS layers 0, 1, 2 sequentially in 16-element (256 B = 4 OTK quad) chunks.
        let mut ht_leaves = [[0u8; N]; HT_LAYERS];
        for l in 0..HT_LAYERS {
            let l_u8 = u8::try_from(l).expect("l < 3");
            if wots_digit_sum(&hwots_digests[l]) != WOTS_SIGMA {
                return Err(StreamVerifyError::InvalidImprint);
            }
            let digits = unpack_wots_digits(&hwots_digests[l]);
            ht_leaves[l] = stream_wots_layer(&pub_th, l_u8, gi[l], &digits, &mut read_exact)?;
        }

        // 4. Stream 10 wave-major Merkle sibling rows `[20 x 7, 19 x 1, 16 x 2]` (max 320 B/wave).
        let [cur_l0, cur_l1, cur_l2_lo, cur_l2_hi] =
            stream_merkle_waves(&pub_th, j, &tree, &leaf, &fors_idx, &mut cur_fors, &ht_leaves, &ckpts[3], &mut read_exact)?;

        // 5. 4-ary h_commit + K_V binding check in constant time via blake3-servil-core Hash::eq.
        let computed_val0 = fold_h_commit(&pub_th, j, &cur_fors);
        let computed_vk = *pub_th.compress_at(&cur_l2_hi, t_k_v()).as_bytes();
        if ct_eq_4_nodes_and_vk(&[computed_val0, cur_l0, cur_l1, cur_l2_lo], &ckpts, &computed_vk, &self.bytes) {
            Ok(())
        } else {
            Err(StreamVerifyError::InvalidImprint)
        }
    }

    /// Internal pre-release verifier for streaming signers that already authenticated `mu`
    /// under `K_salt` across two passes and cannot replay the caller's stream a third time.
    #[doc(hidden)]
    pub fn __verify_prehashed_mu(&self, mu: &[u8; 32], sig: &[u8; IMPRINT_LEN]) -> bool {
        let Some(ctr_w) = parse_ctr_w(sig) else {
            return false;
        };
        let kv_th = TreeHasher::new(Mode::Keyed(&self.bytes)).on_this_core();
        self.verify_slice_from_mu(&kv_th, mu, &ctr_w, sig)
    }

    fn verify_slice_from_mu(&self, kv_th: &TreeHasher, mu: &[u8; 32], ctr_w: &[u32; HT_LAYERS], sig: &[u8; IMPRINT_LEN]) -> bool {
        let ctr_f = u32::from_le_bytes([sig[WIRE_CTR_F_OFF], sig[WIRE_CTR_F_OFF + 1], sig[WIRE_CTR_F_OFF + 2], sig[WIRE_CTR_F_OFF + 3]]);
        let x0 = *kv_th.compress_at(mu, t_h_subset(ctr_f)).as_bytes();
        let Some((j, fors_idx)) = parse_subset(&x0) else {
            return false;
        };
        let (gi, tree, leaf) = ht_coords(j);

        let mut ckpts = [[0u8; N]; CKPT_COUNT];
        for (c, slot) in ckpts.iter_mut().enumerate() {
            let off = WIRE_CKPTS_OFF + c * N;
            slot.copy_from_slice(&sig[off..off + N]);
        }

        let pub_key = expand_pub_key(&sig[WIRE_PK_SEED_OFF..WIRE_PK_SEED_OFF + PK_SEED_LEN]);
        let pub_th = TreeHasher::new(Mode::Keyed(&pub_key)).on_this_core();

        let Some((mut cur_fors, digits)) = verify_phase1_slice(&pub_th, j, &fors_idx, &gi, ctr_w, &ckpts, sig) else {
            return false;
        };

        let ht_leaves = verify_wots_slice(&pub_th, &gi, &digits, sig);
        let [cur_l0, cur_l1, cur_l2_lo, cur_l2_hi] = verify_merkle_waves_slice(&pub_th, j, &tree, &leaf, &fors_idx, &mut cur_fors, &ht_leaves, &ckpts[3], sig);

        let computed_val0 = fold_h_commit(&pub_th, j, &cur_fors);
        let computed_vk = *pub_th.compress_at(&cur_l2_hi, t_k_v()).as_bytes();
        ct_eq_4_nodes_and_vk(&[computed_val0, cur_l0, cur_l1, cur_l2_lo], &ckpts, &computed_vk, &self.bytes)
    }
}

#[inline]
fn parse_ctr_w(hdr: &[u8]) -> Option<[u32; HT_LAYERS]> {
    let mut ctr_w = [0u32; HT_LAYERS];
    for (l, slot) in ctr_w.iter_mut().enumerate() {
        let off = WIRE_CTR_W_OFF + l * 4;
        *slot = u32::from_le_bytes([hdr[off], hdr[off + 1], hdr[off + 2], hdr[off + 3]]);
        if *slot >= CTR_W_LIMIT {
            return None;
        }
    }
    Some(ctr_w)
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
        let fl = u16::try_from(m * FORS_T + usize::from(fors_idx[m])).expect("leaf < 16384");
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
    let mut cur = [[0u8; N]; 20];
    cur[..FORS_K].copy_from_slice(cur_fors);
    cur[16] = ht_leaves[0];
    cur[17] = ht_leaves[1];
    cur[18] = ht_leaves[2];
    cur[19] = *ckpt_top_mid;

    let mut sib_row = [[0u8; N]; 20];
    let mut m_in = [[0u8; 32]; 20];
    let mut m_ctr = [0u64; 20];

    let mut cur_l0 = [0u8; N];
    let mut cur_l1 = [0u8; N];
    let mut cur_l2_lo = [0u8; N];
    let mut cur_l2_hi = [0u8; N];

    for (w, &lanes) in WAVE_LANES.iter().enumerate() {
        read_exact(sib_row[..lanes].as_flattened_mut()).map_err(StreamVerifyError::Reader)?;
        let h_u8 = u8::try_from(w + 1).expect("w + 1 <= 10");
        let shift_m = FORS_A - 1 - w;
        for m in 0..FORS_K {
            let node_idx = usize::from(fors_idx[m]) >> w;
            order_pair(&mut m_in[m], &cur[m], &sib_row[m], (node_idx & 1) != 0);
            let u_global = (m << shift_m) + (node_idx >> 1);
            m_ctr[m] = t_fors_node(j, h_u8, u16::try_from(u_global).expect("u < 8192"));
        }
        if w < H_L0 {
            let i0 = usize::from(leaf[0]) >> w;
            order_pair(&mut m_in[16], &cur[16], &sib_row[16], (i0 & 1) != 0);
            m_ctr[16] = t_ht_node(0, tree[0], h_u8, u16::try_from(i0 >> 1).expect("u < 64"));

            let i1 = usize::from(leaf[1]) >> w;
            order_pair(&mut m_in[17], &cur[17], &sib_row[17], (i1 & 1) != 0);
            m_ctr[17] = t_ht_node(1, tree[1], h_u8, u16::try_from(i1 >> 1).expect("u < 128"));

            let i2lo = usize::from(leaf[2]) >> w;
            order_pair(&mut m_in[18], &cur[18], &sib_row[18], (i2lo & 1) != 0);
            m_ctr[18] = t_ht_node(2, 0, h_u8, u16::try_from(i2lo >> 1).expect("u < 32768"));

            let hi_h = TOP_LOW_H + w;
            let i2hi = usize::from(leaf[2]) >> hi_h;
            order_pair(&mut m_in[19], &cur[19], &sib_row[19], (i2hi & 1) != 0);
            m_ctr[19] = t_ht_node(2, 0, u8::try_from(hi_h + 1).expect("h <= 15"), u16::try_from(i2hi >> 1).expect("u < 128"));
            pub_th.compress_many_at_trunc16(&m_in, &m_ctr, &mut cur);
            if w + 1 == H_L0 {
                cur_l0 = cur[16];
            }
        } else if w == H_L0 {
            let i1 = usize::from(leaf[1]) >> w;
            order_pair(&mut m_in[16], &cur[17], &sib_row[16], (i1 & 1) != 0);
            m_ctr[16] = t_ht_node(1, tree[1], h_u8, u16::try_from(i1 >> 1).expect("u == 0"));

            let i2lo = usize::from(leaf[2]) >> w;
            order_pair(&mut m_in[17], &cur[18], &sib_row[17], (i2lo & 1) != 0);
            m_ctr[17] = t_ht_node(2, 0, h_u8, u16::try_from(i2lo >> 1).expect("u < 256"));

            let hi_h = TOP_LOW_H + w;
            let i2hi = usize::from(leaf[2]) >> hi_h;
            order_pair(&mut m_in[18], &cur[19], &sib_row[18], (i2hi & 1) != 0);
            m_ctr[18] = t_ht_node(2, 0, u8::try_from(hi_h + 1).expect("h == 16"), u16::try_from(i2hi >> 1).expect("u == 0"));
            pub_th.compress_many_at_trunc16(&m_in[..19], &m_ctr[..19], &mut cur[..19]);
            cur_l1 = cur[16];
            cur_l2_lo = cur[17];
            cur_l2_hi = cur[18];
        } else {
            pub_th.compress_many_at_trunc16(&m_in[..FORS_K], &m_ctr[..FORS_K], &mut cur[..FORS_K]);
        }
    }
    cur_fors.copy_from_slice(&cur[..FORS_K]);
    Ok([cur_l0, cur_l1, cur_l2_lo, cur_l2_hi])
}

#[cfg_attr(target_arch = "arm", inline(never))]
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
    let (fors_leaves, rem) = sig[WIRE_FORS_LEAVES_OFF..WIRE_WOTS_OFF].as_chunks::<N>();
    assert!(rem.is_empty() && fors_leaves.len() == FORS_K);
    p1_in[..FORS_K].copy_from_slice(fors_leaves);
    for m in 0..FORS_K {
        let fl = u16::try_from(m * FORS_T + usize::from(fors_idx[m])).expect("leaf < 16384");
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
        let digest = &p1_out[FORS_K + l];
        if wots_digit_sum(digest) != WOTS_SIGMA {
            return None;
        }
        digits[l] = unpack_wots_digits(digest);
    }

    let mut cur_fors = [[0u8; N]; FORS_K];
    cur_fors.copy_from_slice(&p1_out[..FORS_K]);
    Some((cur_fors, digits))
}

#[cfg(any(target_arch = "arm", test))]
#[inline(never)]
fn verify_wots_slice_low_stack(
    pub_th: &TreeHasher,
    gi: &[u32; HT_LAYERS],
    digits: &[[u8; WOTS_LEN]; HT_LAYERS],
    sig: &[u8; IMPRINT_LEN],
) -> [[u8; N]; HT_LAYERS] {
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

#[cfg(target_arch = "arm")]
#[inline]
fn verify_wots_slice(pub_th: &TreeHasher, gi: &[u32; HT_LAYERS], digits: &[[u8; WOTS_LEN]; HT_LAYERS], sig: &[u8; IMPRINT_LEN]) -> [[u8; N]; HT_LAYERS] {
    verify_wots_slice_low_stack(pub_th, gi, digits, sig)
}

#[cfg(not(target_arch = "arm"))]
#[inline]
fn verify_wots_slice(pub_th: &TreeHasher, gi: &[u32; HT_LAYERS], digits: &[[u8; WOTS_LEN]; HT_LAYERS], sig: &[u8; IMPRINT_LEN]) -> [[u8; N]; HT_LAYERS] {
    const TOTAL: usize = HT_LAYERS * WOTS_LEN;
    let (wots_chunks, rem) = sig[WIRE_WOTS_OFF..WIRE_MERKLE_OFF].as_chunks::<N>();
    assert!(rem.is_empty() && wots_chunks.len() == TOTAL);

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

    let mut buf = [[0u8; N]; TOTAL];
    let mut w_a = [[0u8; N]; TOTAL];
    let mut w_b = [[0u8; N]; TOTAL];
    let mut w_ctr = [0u64; TOTAL];
    let mut w_dst = [0u16; TOTAL];

    for (l, l_digits) in digits.iter().enumerate() {
        let l_u8 = u8::try_from(l).expect("l < 3");
        let base = l * WOTS_LEN;
        for (c, &d) in l_digits.iter().enumerate() {
            let g_idx = base + c;
            match d {
                0 => buf[g_idx] = wots_chunks[g_idx],
                2 => {
                    let slot = cur_pos[2];
                    cur_pos[2] = slot + 1;
                    w_b[slot] = wots_chunks[g_idx];
                    w_ctr[slot] = t_wots_chain(l_u8, gi[l], u8::try_from(c).expect("c < 64"), 1);
                    w_dst[slot] = u16::try_from(g_idx).expect("g_idx < 192");
                }
                _ => {
                    let slot = cur_pos[usize::from(d)];
                    cur_pos[usize::from(d)] = slot + 1;
                    w_a[slot] = wots_chunks[g_idx];
                    w_ctr[slot] = t_wots_chain(l_u8, gi[l], u8::try_from(c).expect("c < 64"), WOTS_STEPS - d);
                    w_dst[slot] = u16::try_from(g_idx).expect("g_idx < 192");
                }
            }
        }
    }

    if c3 > 0 {
        pub_th.compress_many_at_trunc16(&w_a[..c3], &w_ctr[..c3], &mut w_b[..c3]);
        for ctr in &mut w_ctr[..c3] {
            *ctr += 1;
        }
    }
    if c32 > 0 {
        pub_th.compress_many_at_trunc16(&w_b[..c32], &w_ctr[..c32], &mut w_a[..c32]);
        for ctr in &mut w_ctr[..c32] {
            *ctr += 1;
        }
    }
    if n_nz > 0 {
        pub_th.compress_many_at_trunc16(&w_a[..n_nz], &w_ctr[..n_nz], &mut w_b[..n_nz]);
        for i in 0..n_nz {
            buf[usize::from(w_dst[i])] = w_b[i];
        }
    }

    // Zero-copy 4-ary WOTS_OTK: 48 -> 12 -> 3 (reusing `w_b` and `w_a`).
    for (l, &gi_l) in gi.iter().enumerate() {
        let base = t_wots_otk(u8::try_from(l).expect("l < 3"), gi_l, 0, 0);
        for q in 0..16 {
            w_ctr[l * 16 + q] = base + u64::try_from(q).expect("q < 16");
        }
    }
    let (blk0, rem0) = buf.as_flattened().as_chunks::<64>();
    assert!(rem0.is_empty());
    pub_th.compress_many_at_trunc16(blk0, &w_ctr[..48], &mut w_b[..48]);

    for (l, &gi_l) in gi.iter().enumerate() {
        let base = t_wots_otk(u8::try_from(l).expect("l < 3"), gi_l, 1, 0);
        w_ctr[l * 4] = base;
        w_ctr[l * 4 + 1] = base + 1;
        w_ctr[l * 4 + 2] = base + 2;
        w_ctr[l * 4 + 3] = base + 3;
    }
    let (blk1, rem1) = w_b[..48].as_flattened().as_chunks::<64>();
    assert!(rem1.is_empty());
    pub_th.compress_many_at_trunc16(blk1, &w_ctr[..12], &mut w_a[..12]);

    for (l, &gi_l) in gi.iter().enumerate() {
        w_ctr[l] = t_wots_otk(u8::try_from(l).expect("l < 3"), gi_l, 2, 0);
    }
    let (blk2, rem2) = w_a[..12].as_flattened().as_chunks::<64>();
    assert!(rem2.is_empty());
    let mut ht_leaves = [[0u8; N]; HT_LAYERS];
    pub_th.compress_many_at_trunc16(blk2, &w_ctr[..HT_LAYERS], &mut ht_leaves);
    ht_leaves
}

#[cfg_attr(target_arch = "arm", inline(never))]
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
    let (sibs, rem) = sig[WIRE_MERKLE_OFF..].as_chunks::<N>();
    assert!(rem.is_empty());

    let mut cur = [[0u8; N]; 20];
    cur[..FORS_K].copy_from_slice(cur_fors);
    cur[16] = ht_leaves[0];
    cur[17] = ht_leaves[1];
    cur[18] = ht_leaves[2];
    cur[19] = *top_mid;

    let mut m_in = [[0u8; 32]; 20];
    let mut m_ctr = [0u64; 20];
    let mut si = 0usize;

    for w in 0..H_L0 {
        let h_u8 = u8::try_from(w + 1).expect("w + 1 <= 7");
        let shift_m = FORS_A - 1 - w;
        for m in 0..FORS_K {
            let node_idx = usize::from(fors_idx[m]) >> w;
            order_pair(&mut m_in[m], &cur[m], &sibs[si], (node_idx & 1) != 0);
            let u_global = (m << shift_m) + (node_idx >> 1);
            m_ctr[m] = t_fors_node(j, h_u8, u16::try_from(u_global).expect("u < 8192"));
            si += 1;
        }
        let i0 = usize::from(leaf[0]) >> w;
        order_pair(&mut m_in[16], &cur[16], &sibs[si], (i0 & 1) != 0);
        m_ctr[16] = t_ht_node(0, tree[0], h_u8, u16::try_from(i0 >> 1).expect("u < 64"));
        si += 1;

        let i1 = usize::from(leaf[1]) >> w;
        order_pair(&mut m_in[17], &cur[17], &sibs[si], (i1 & 1) != 0);
        m_ctr[17] = t_ht_node(1, tree[1], h_u8, u16::try_from(i1 >> 1).expect("u < 128"));
        si += 1;

        let i2lo = usize::from(leaf[2]) >> w;
        order_pair(&mut m_in[18], &cur[18], &sibs[si], (i2lo & 1) != 0);
        m_ctr[18] = t_ht_node(2, 0, h_u8, u16::try_from(i2lo >> 1).expect("u < 32768"));
        si += 1;

        let hi_h = TOP_LOW_H + w;
        let i2hi = usize::from(leaf[2]) >> hi_h;
        order_pair(&mut m_in[19], &cur[19], &sibs[si], (i2hi & 1) != 0);
        m_ctr[19] = t_ht_node(2, 0, u8::try_from(hi_h + 1).expect("h <= 15"), u16::try_from(i2hi >> 1).expect("u < 128"));
        si += 1;

        pub_th.compress_many_at_trunc16(&m_in, &m_ctr, &mut cur);
    }
    let cur_l0 = cur[16];

    {
        let w = H_L0;
        let h_u8 = u8::try_from(w + 1).expect("w + 1 == 8");
        let shift_m = FORS_A - 1 - w;
        for m in 0..FORS_K {
            let node_idx = usize::from(fors_idx[m]) >> w;
            order_pair(&mut m_in[m], &cur[m], &sibs[si], (node_idx & 1) != 0);
            let u_global = (m << shift_m) + (node_idx >> 1);
            m_ctr[m] = t_fors_node(j, h_u8, u16::try_from(u_global).expect("u < 8192"));
            si += 1;
        }
        let i1 = usize::from(leaf[1]) >> w;
        order_pair(&mut m_in[16], &cur[17], &sibs[si], (i1 & 1) != 0);
        m_ctr[16] = t_ht_node(1, tree[1], h_u8, u16::try_from(i1 >> 1).expect("u == 0"));
        si += 1;

        let i2lo = usize::from(leaf[2]) >> w;
        order_pair(&mut m_in[17], &cur[18], &sibs[si], (i2lo & 1) != 0);
        m_ctr[17] = t_ht_node(2, 0, h_u8, u16::try_from(i2lo >> 1).expect("u < 256"));
        si += 1;

        let hi_h = TOP_LOW_H + w;
        let i2hi = usize::from(leaf[2]) >> hi_h;
        order_pair(&mut m_in[18], &cur[19], &sibs[si], (i2hi & 1) != 0);
        m_ctr[18] = t_ht_node(2, 0, u8::try_from(hi_h + 1).expect("h == 16"), u16::try_from(i2hi >> 1).expect("u == 0"));
        si += 1;

        pub_th.compress_many_at_trunc16(&m_in[..19], &m_ctr[..19], &mut cur[..19]);
    }
    let cur_l1 = cur[16];
    let cur_l2_lo = cur[17];
    let cur_l2_hi = cur[18];

    for w in TOP_LOW_H..FORS_A {
        let h_u8 = u8::try_from(w + 1).expect("w + 1 <= 10");
        let shift_m = FORS_A - 1 - w;
        for m in 0..FORS_K {
            let node_idx = usize::from(fors_idx[m]) >> w;
            order_pair(&mut m_in[m], &cur[m], &sibs[si], (node_idx & 1) != 0);
            let u_global = (m << shift_m) + (node_idx >> 1);
            m_ctr[m] = t_fors_node(j, h_u8, u16::try_from(u_global).expect("u < 8192"));
            si += 1;
        }
        pub_th.compress_many_at_trunc16(&m_in[..FORS_K], &m_ctr[..FORS_K], &mut cur[..FORS_K]);
    }
    assert_eq!(si, sibs.len());
    cur_fors.copy_from_slice(&cur[..FORS_K]);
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
fn parse_subset(x0: &[u8; 32]) -> Option<(u32, [u16; FORS_K])> {
    if (u16::from(x0[4]) & GRIND_F_MASK) != 0 {
        return None;
    }
    let j = u32::from_le_bytes([x0[0], x0[1], x0[2], x0[3]]) & HYPER_MASK;
    let mask = u64::from(FORS_MASK);
    let mut fors_idx = [0u16; FORS_K];
    for g in 0..4 {
        let o = 12 + g * 5;
        let v = u64::from(x0[o]) | (u64::from(x0[o + 1]) << 8) | (u64::from(x0[o + 2]) << 16) | (u64::from(x0[o + 3]) << 24) | (u64::from(x0[o + 4]) << 32);
        fors_idx[4 * g] = u16::try_from(v & mask).expect("masked <= FORS_MASK");
        fors_idx[4 * g + 1] = u16::try_from((v >> 10) & mask).expect("masked <= FORS_MASK");
        fors_idx[4 * g + 2] = u16::try_from((v >> 20) & mask).expect("masked <= FORS_MASK");
        fors_idx[4 * g + 3] = u16::try_from((v >> 30) & mask).expect("masked <= FORS_MASK");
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
fn wots_digit_sum(hash16: &[u8; N]) -> u16 {
    let lo = u64::from_le_bytes([hash16[0], hash16[1], hash16[2], hash16[3], hash16[4], hash16[5], hash16[6], hash16[7]]);
    let hi = u64::from_le_bytes([hash16[8], hash16[9], hash16[10], hash16[11], hash16[12], hash16[13], hash16[14], hash16[15]]);
    let sum = lo.count_ones() + hi.count_ones() + (lo & 0xAAAA_AAAA_AAAA_AAAA).count_ones() + (hi & 0xAAAA_AAAA_AAAA_AAAA).count_ones();
    u16::try_from(sum).expect("sum of 64 base-4 digits <= 192")
}

#[inline]
fn unpack_wots_digits(hash16: &[u8; N]) -> [u8; WOTS_LEN] {
    let mut digits = [0u8; WOTS_LEN];
    for (byte_idx, &b) in hash16.iter().enumerate() {
        digits[4 * byte_idx] = b & 3;
        digits[4 * byte_idx + 1] = (b >> 2) & 3;
        digits[4 * byte_idx + 2] = (b >> 4) & 3;
        digits[4 * byte_idx + 3] = (b >> 6) & 3;
    }
    digits
}

#[inline]
fn fold_h_commit(pub_th: &TreeHasher, j: u32, roots: &[[u8; N]; FORS_K]) -> [u8; N] {
    let (blk0, rem0) = roots.as_flattened().as_chunks::<64>();
    assert!(rem0.is_empty());
    let ctr0 = [t_h_commit(j, 0, 0), t_h_commit(j, 0, 1), t_h_commit(j, 0, 2), t_h_commit(j, 0, 3)];
    let mut mid = [[0u8; N]; 4];
    pub_th.compress_many_at_trunc16(blk0, &ctr0, &mut mid);
    let full = *pub_th.compress_at(mid.as_flattened(), t_h_commit(j, 1, 0)).as_bytes();
    let mut out = [0u8; N];
    out.copy_from_slice(&full[..N]);
    out
}

/// Constant-time equality over four 16-byte checkpoints and the 32-byte verifying key `vk = K_V`
/// via `blake3-servil-core`'s branchless `Hash::eq` (three non-short-circuiting 32-byte comparisons).
#[inline]
fn ct_eq_4_nodes_and_vk(a: &[[u8; N]; 4], b: &[[u8; N]; 4], comp_vk: &[u8; 32], vk: &[u8; 32]) -> bool {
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

    let eq2 = Hash::from_bytes(*comp_vk) == *vk;
    eq0 & eq1 & eq2
}

#[cfg(test)]
mod arm_parity_tests {
    use super::*;

    #[test]
    fn arm_low_stack_wots_matches_wide_slice_path() {
        initialize();
        let pub_key = expand_pub_key(&[0x5Au8; PK_SEED_LEN]);
        let pub_th = TreeHasher::new(Mode::Keyed(&pub_key)).on_this_core();
        let gi = [0x0123_4567u32, 0x0123_4567 >> 7, 0x0123_4567 >> 15];
        let mut digits = [[0u8; WOTS_LEN]; HT_LAYERS];
        for (l, row) in digits.iter_mut().enumerate() {
            for (c, slot) in row.iter_mut().enumerate() {
                *slot = u8::try_from((l + c) & 3).expect("digit < 4");
            }
        }
        let mut sig = [0u8; IMPRINT_LEN];
        for (i, b) in sig[WIRE_WOTS_OFF..WIRE_MERKLE_OFF].iter_mut().enumerate() {
            *b = u8::try_from((i.wrapping_mul(37).wrapping_add(11)) & 0xFF).expect("byte");
        }
        let wide = verify_wots_slice(&pub_th, &gi, &digits, &sig);
        let arm = verify_wots_slice_low_stack(&pub_th, &gi, &digits, &sig);
        assert_eq!(arm, wide, "ARM low-stack WOTS verifier diverged from wide ping-pong path");
    }
}
