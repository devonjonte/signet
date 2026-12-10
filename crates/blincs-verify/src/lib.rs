//! Standalone `#![no_std]`, zero-allocation, zero-ROM-table verifier for `BLINCS`
//! (`SLINCS-128[BLAKE3]`, `PID = 0x67`).
//!
//! Provides two independent verification entry points:
//! - [`SignetId::verify`]: wide-batched verification over an in-memory `&[u8; 7632]` signature
//!   using bucketed `C_1` (`Packed<24>` + `chain24_addr8`) across all 4 WOTS+ layers and 15 FORS
//!   leaves followed by a static unified `C_2` (`Packed<40>`) wave scheduler across FORS, WOTS+,
//!   and hypertree layers (and low-stack chunking on 32-bit ARM).
//! - [`SignetId::verify_streaming`]: single-pass forward-streaming verification consuming the
//!   `7,632 B` signature strictly monotonically from byte `0` to `7,632` with `~0.7 KiB` working
//!   RAM and immediate per-layer early rejection (ideal for Cortex-M33/M55 targets).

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

/// Normative suite identifier for `BLINCS` (`SLINCS-128[BLAKE3]`, `PID = 0x67`).
pub const SUITE_NAME: &str = "BLINCS";
/// Normative protocol identifier (`PID = 0x67`, `SLINCS-128[BLAKE3]`).
pub const PID: u8 = 0x67;
/// Byte length of a [`SignetId`] verifying key (`64` bytes: `P (32 B) || root32 (32 B)`).
pub const SIGNET_ID_LEN: usize = 64;
/// Byte length of a `BLINCS` (`PID = 0x67`) wire signature (`7,632` bytes).
pub const IMPRINT_LEN: usize = 7_632;

/// Internal shared `BLINCS` (`PID = 0x67`) protocol primitives consumed by the sibling
/// `blincs` signing crate (not part of the stable public API of `blincs-verify`).
#[doc(hidden)]
pub mod __internal {
    use super::{IMPRINT_LEN, PID, SIGNET_ID_LEN, TreeHasher};
    use blake3_servil_core::{Mode, initialize};

    pub const N: usize = 16;
    pub const PK_SEED_LEN: usize = 32;
    pub const R_LEN: usize = 32;

    pub const HT_LAYERS: usize = 4;
    pub const H_L0: usize = 7;
    pub const H_L1: usize = 7;
    pub const H_L2: usize = 8;
    pub const H_L3: usize = 12;
    pub const H_LAYERS: [usize; HT_LAYERS] = [H_L0, H_L1, H_L2, H_L3];
    pub const HYPER_BITS: usize = H_L0 + H_L1 + H_L2 + H_L3; // 34

    pub const WOTS_STEPS: u8 = 3;
    pub const WOTS_L1: usize = 64;
    pub const WOTS_L2: usize = 4;
    pub const WOTS_LEN: usize = WOTS_L1 + WOTS_L2; // 68
    pub const WOTS_PAIRS: usize = WOTS_LEN / 2; // 34

    pub const FORS_K: usize = 15;
    pub const FORS_A: usize = 10;
    pub const FORS_T: usize = 1 << FORS_A; // 1024
    pub const FORS_MASK: u16 = (1u16 << FORS_A) - 1;

    pub const CKPT_COUNT: usize = HT_LAYERS; // 4: ckpts[0]=fors_root, ckpts[1..4]=ht_root[0..3]

    // Frozen interleaved wire offsets (`7,632 B`, every section 16-byte aligned).
    pub const WIRE_R_OFF: usize = 0; // 32 B
    pub const WIRE_CKPTS_OFF: usize = 32; // 64 B
    pub const WIRE_FORS_SK_OFF: usize = 96; // 240 B
    pub const WIRE_FORS_AUTH_OFF: usize = 336; // 2,400 B (wave-major [h=0..10][r=0..15])
    pub const WIRE_HT_WOTS_OFF: [usize; HT_LAYERS] = [2_736, 3_936, 5_136, 6_352];
    pub const WIRE_HT_AUTH_OFF: [usize; HT_LAYERS] = [3_824, 5_024, 6_224, 7_440];
    pub const WOTS_LAYER_LEN: usize = WOTS_LEN * N; // 1,088 B

    // Public-key (`P`) domain tags (0x1 reserved/unused; secret domains 0x0, 0x4, 0x8 live in `blincs`).
    pub const DOM_H_MSG_FIN: u64 = 0x2;
    pub const DOM_H_MSG_KEY: u64 = 0x3;
    pub const DOM_FORS_LEAF: u64 = 0x5;
    pub const DOM_FORS_NODE: u64 = 0x6;
    pub const DOM_FORS_ROOT: u64 = 0x7;
    pub const DOM_WOTS_CHAIN: u64 = 0x9;
    pub const DOM_WOTS_OTK: u64 = 0xA;
    pub const DOM_HT_NODE: u64 = 0xB;
    pub const DOM_HT_ROOT: u64 = 0xC;

    pub const PID_SHIFTED: u64 = (PID as u64) << 56;

    const _: () = {
        assert!(SIGNET_ID_LEN == 64);
        assert!(HYPER_BITS == 34);
        assert!(WOTS_LEN == 68 && WOTS_PAIRS == 34);
        assert!(FORS_K == 15 && FORS_A == 10 && FORS_T == 1024);
        assert!(WIRE_R_OFF + R_LEN == WIRE_CKPTS_OFF);
        assert!(WIRE_CKPTS_OFF + CKPT_COUNT * N == WIRE_FORS_SK_OFF);
        assert!(WIRE_FORS_SK_OFF + FORS_K * N == WIRE_FORS_AUTH_OFF);
        assert!(WIRE_FORS_AUTH_OFF + FORS_A * FORS_K * N == WIRE_HT_WOTS_OFF[0]);
        assert!(WIRE_HT_WOTS_OFF[0] + WOTS_LAYER_LEN == WIRE_HT_AUTH_OFF[0]);
        assert!(WIRE_HT_AUTH_OFF[0] + H_L0 * N == WIRE_HT_WOTS_OFF[1]);
        assert!(WIRE_HT_WOTS_OFF[1] + WOTS_LAYER_LEN == WIRE_HT_AUTH_OFF[1]);
        assert!(WIRE_HT_AUTH_OFF[1] + H_L1 * N == WIRE_HT_WOTS_OFF[2]);
        assert!(WIRE_HT_WOTS_OFF[2] + WOTS_LAYER_LEN == WIRE_HT_AUTH_OFF[2]);
        assert!(WIRE_HT_AUTH_OFF[2] + H_L2 * N == WIRE_HT_WOTS_OFF[3]);
        assert!(WIRE_HT_WOTS_OFF[3] + WOTS_LAYER_LEN == WIRE_HT_AUTH_OFF[3]);
        assert!(WIRE_HT_AUTH_OFF[3] + H_L3 * N == IMPRINT_LEN);
    };

    #[inline]
    pub const fn addr_simple(dom: u64) -> u64 {
        PID_SHIFTED | (dom << 52)
    }

    #[inline]
    pub const fn addr_fors(dom: u64, leaf: u64, r_or_lv: u8, idx_or_hid: u16) -> u64 {
        PID_SHIFTED | (dom << 52) | (leaf << 16) | ((r_or_lv as u64) << 12) | (idx_or_hid as u64)
    }

    #[inline]
    pub const fn addr_wots(dom: u64, layer: u8, gkp: u64, chain_or_pair: u8, step: u8) -> u64 {
        PID_SHIFTED | (dom << 52) | ((layer as u64) << 50) | (gkp << 12) | ((chain_or_pair as u64) << 4) | (step as u64)
    }

    #[inline]
    pub const fn addr_wots_otk(layer: u8, gkp: u64, lv: u8, grp: u8) -> u64 {
        PID_SHIFTED | (DOM_WOTS_OTK << 52) | ((layer as u64) << 50) | (gkp << 12) | ((lv as u64) << 8) | (grp as u64)
    }

    #[inline]
    pub const fn addr_ht_node(layer: u8, tree: u64, hid: u16) -> u64 {
        PID_SHIFTED | (DOM_HT_NODE << 52) | ((layer as u64) << 50) | (tree << 16) | (hid as u64)
    }

    #[inline]
    pub fn heap_id(h_max: usize, h: usize, u: usize) -> u16 {
        u16::try_from((1usize << (h_max - h)) + u).expect("heap_id fits u16")
    }

    #[inline]
    pub fn hash_c1_single(th: &TreeHasher, x: &[u8; N], addr: u64) -> [u8; N] {
        let mut buf = [0u8; 24];
        buf[..N].copy_from_slice(x);
        buf[N..24].copy_from_slice(&addr.to_le_bytes());
        let full = *th.compress_at(&buf, 0).as_bytes();
        let mut out = [0u8; N];
        out.copy_from_slice(&full[..N]);
        out
    }

    #[inline]
    pub fn hash_c2_single_n(th: &TreeHasher, left: &[u8; N], right: &[u8; N], addr: u64) -> [u8; N] {
        let mut buf = [0u8; 40];
        buf[..N].copy_from_slice(left);
        buf[N..32].copy_from_slice(right);
        buf[32..40].copy_from_slice(&addr.to_le_bytes());
        let full = *th.compress_at(&buf, 0).as_bytes();
        let mut out = [0u8; N];
        out.copy_from_slice(&full[..N]);
        out
    }

    #[inline]
    pub fn hash_c2_single_32(th: &TreeHasher, left: &[u8; N], right: &[u8; N], addr: u64) -> [u8; 32] {
        let mut buf = [0u8; 40];
        buf[..N].copy_from_slice(left);
        buf[N..32].copy_from_slice(right);
        buf[32..40].copy_from_slice(&addr.to_le_bytes());
        *th.compress_at(&buf, 0).as_bytes()
    }

    #[inline]
    pub fn derive_k_msg(pub_th: &TreeHasher, r: &[u8; R_LEN]) -> [u8; 32] {
        let mut buf = [0u8; 40];
        buf[..32].copy_from_slice(r);
        buf[32..40].copy_from_slice(&addr_simple(DOM_H_MSG_KEY).to_le_bytes());
        *pub_th.compress_at(&buf, 0).as_bytes()
    }

    #[inline]
    pub fn derive_digest_from_h1(pub_th: &TreeHasher, h1: &[u8; 32]) -> [u8; 32] {
        let mut buf = [0u8; 40];
        buf[..32].copy_from_slice(h1);
        buf[32..40].copy_from_slice(&addr_simple(DOM_H_MSG_FIN).to_le_bytes());
        *pub_th.compress_at(&buf, 0).as_bytes()
    }

    #[inline]
    pub fn hash_message_slice(k_msg: &[u8; 32], message: &[u8]) -> [u8; 32] {
        initialize();
        if message.len() <= 64 {
            *TreeHasher::new(Mode::Keyed(k_msg)).on_this_core().compress_at(message, 0).as_bytes()
        } else if message.len() <= 16_384 {
            *TreeHasher::new(Mode::Keyed(k_msg)).on_this_core().hash(message).as_bytes()
        } else {
            *TreeHasher::new(Mode::Keyed(k_msg)).hash(message).as_bytes()
        }
    }

    /// Unpack 34-bit global leaf index and 15 × 10-bit FORS leaf indices LSB-first from `digest`.
    #[inline]
    pub fn parse_digest(digest: &[u8; 32]) -> (u64, [u16; FORS_K]) {
        // bits[0..34]: leaf (34 bits).
        let w0 = u64::from_le_bytes([digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7]]);
        let leaf = w0 & ((1u64 << HYPER_BITS) - 1);
        // bits[34..184]: 15 × 10-bit indices = 150 bits = bytes[4..23].
        // Unpack bit-by-bit in 3 exact 50-bit chunks starting at bit 34, 84, 134.
        let mut fidx = [0u16; FORS_K];
        let mut bit_pos = HYPER_BITS;
        for slot in &mut fidx {
            let byte_off = bit_pos >> 3;
            let shift = bit_pos & 7;
            let chunk = u32::from(digest[byte_off]) | (u32::from(digest[byte_off + 1]) << 8) | (u32::from(digest[byte_off + 2]) << 16);
            *slot = u16::try_from((chunk >> shift) & u32::from(FORS_MASK)).expect("masked <= 1023");
            bit_pos += FORS_A;
        }
        (leaf, fidx)
    }

    /// Derive `(gkp, tree, leaf_idx)` for all 4 hypertree layers `[7, 7, 8, 12]` from `leaf`.
    #[inline]
    pub const fn ht_coords(leaf: u64) -> ([u64; HT_LAYERS], [u64; HT_LAYERS], [u16; HT_LAYERS]) {
        let gkp0 = leaf;
        let tree0 = gkp0 >> H_L0;
        let idx0 = (gkp0 & ((1u64 << H_L0) - 1)) as u16;

        let gkp1 = tree0;
        let tree1 = gkp1 >> H_L1;
        let idx1 = (gkp1 & ((1u64 << H_L1) - 1)) as u16;

        let gkp2 = tree1;
        let tree2 = gkp2 >> H_L2;
        let idx2 = (gkp2 & ((1u64 << H_L2) - 1)) as u16;

        let gkp3 = tree2;
        let idx3 = (gkp3 & ((1u64 << H_L3) - 1)) as u16;

        ([gkp0, gkp1, gkp2, gkp3], [tree0, tree1, tree2, 0], [idx0, idx1, idx2, idx3])
    }

    /// Compute all 68 base-4 WOTS+ digits (`64` message digits LSB-first + `4` checksum digits LSB-first).
    #[inline]
    pub fn wots_digits(msg: &[u8; N]) -> [u8; WOTS_LEN] {
        let mut digits = [0u8; WOTS_LEN];
        let mut csum: u32 = 0;
        for (byte_idx, &b) in msg.iter().enumerate() {
            let d0 = b & 3;
            let d1 = (b >> 2) & 3;
            let d2 = (b >> 4) & 3;
            let d3 = (b >> 6) & 3;
            digits[4 * byte_idx] = d0;
            digits[4 * byte_idx + 1] = d1;
            digits[4 * byte_idx + 2] = d2;
            digits[4 * byte_idx + 3] = d3;
            csum += u32::from(12 - d0 - d1 - d2 - d3);
        }
        digits[WOTS_L1] = u8::try_from(csum & 3).expect("masked <= 3");
        digits[WOTS_L1 + 1] = u8::try_from((csum >> 2) & 3).expect("masked <= 3");
        digits[WOTS_L1 + 2] = u8::try_from((csum >> 4) & 3).expect("masked <= 3");
        digits[WOTS_L1 + 3] = u8::try_from((csum >> 6) & 3).expect("masked <= 3");
        digits
    }

    /// Pack a `C_2` 40-byte input `left || right || addr_le64`.
    #[inline]
    pub fn pack_c2(dst: &mut [u8; 40], left: &[u8; N], right: &[u8; N], addr: u64) {
        dst[..N].copy_from_slice(left);
        dst[N..32].copy_from_slice(right);
        dst[32..40].copy_from_slice(&addr.to_le_bytes());
    }

    /// Pack a `C_2` 40-byte Merkle parent input ordering `(cur, sib)` by `is_right`.
    #[inline]
    pub fn pack_c2_ordered(dst: &mut [u8; 40], cur: &[u8; N], sib: &[u8; N], is_right: bool, addr: u64) {
        if !is_right {
            dst[..N].copy_from_slice(cur);
            dst[N..32].copy_from_slice(sib);
        } else {
            dst[..N].copy_from_slice(sib);
            dst[N..32].copy_from_slice(cur);
        }
        dst[32..40].copy_from_slice(&addr.to_le_bytes());
    }

    /// Canonical binary odd-lift fold (`0x7` FORS roots, 15 -> 8 -> 4 -> 2 -> 1).
    pub fn bin_fold_fors(pub_th: &TreeHasher, leaf: u64, roots: &[[u8; N]; FORS_K]) -> [u8; N] {
        let mut cur = *roots;
        let mut m = FORS_K;
        let mut lv = 0u8;
        let mut inp = [[0u8; 40]; 8];
        let mut out = [[0u8; N]; 8];
        while m > 1 {
            let pairs = m / 2;
            for grp in 0..pairs {
                pack_c2(&mut inp[grp], &cur[2 * grp], &cur[2 * grp + 1], addr_fors(DOM_FORS_ROOT, leaf, lv, u16::try_from(grp).expect("grp < 8")));
            }
            pub_th.hash_many_trunc16(&inp[..pairs], &mut out[..pairs]);
            cur[..pairs].copy_from_slice(&out[..pairs]);
            if (m & 1) != 0 {
                cur[pairs] = cur[m - 1];
            }
            m = pairs + (m & 1);
            lv += 1;
        }
        cur[0]
    }

    /// Canonical binary odd-lift fold (`0xA` WOTS+ chain ends, 68 -> 34 -> 17 -> 9 -> 5 -> 3 -> 2 -> 1).
    pub fn bin_fold_wots(pub_th: &TreeHasher, layer: u8, gkp: u64, ends: &[[u8; N]; WOTS_LEN]) -> [u8; N] {
        let mut cur = *ends;
        let mut m = WOTS_LEN;
        let mut lv = 0u8;
        let mut inp = [[0u8; 40]; 34];
        let mut out = [[0u8; N]; 34];
        while m > 1 {
            let pairs = m / 2;
            for grp in 0..pairs {
                pack_c2(&mut inp[grp], &cur[2 * grp], &cur[2 * grp + 1], addr_wots_otk(layer, gkp, lv, u8::try_from(grp).expect("grp < 34")));
            }
            pub_th.hash_many_trunc16(&inp[..pairs], &mut out[..pairs]);
            cur[..pairs].copy_from_slice(&out[..pairs]);
            if (m & 1) != 0 {
                cur[pairs] = cur[m - 1];
            }
            m = pairs + (m & 1);
            lv += 1;
        }
        cur[0]
    }
}

use __internal::*;

/// Error returned when a signature does not verify under a [`SignetId`] and message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidImprint;

impl fmt::Display for InvalidImprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid BLINCS imprint")
    }
}

impl Error for InvalidImprint {}

/// Single-pass message byte sink passed to [`SignetId::verify_with`] and
/// [`SignetId::verify_streaming`].
///
/// The underlying keyed-BLAKE3 hasher (`Mode::Keyed(&k_msg)`) is initialized internally before
/// the caller's closure runs and `k_msg` is never exposed. Feed raw message bytes via
/// [`VerifySink::update`] (or `std::io::Write` when the `std` feature is enabled).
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

    /// Feed a slice of message bytes into `H_msg(K_msg; M)`.
    ///
    /// If the cumulative byte count would exceed `u64::MAX`, the sink enters a sticky overflowed
    /// state and ignores subsequent writes.
    pub fn update(&mut self, bytes: &[u8]) {
        let _ = self.push(bytes);
    }

    #[cfg(test)]
    fn set_total_for_test(&mut self, total: u64) {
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

/// Error returned by [`SignetId::verify_with`] and [`SignetId::verify_streaming`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyError<E> {
    /// The signature failed cryptographic verification.
    InvalidImprint,
    /// The streamed message exceeded `u64::MAX` bytes.
    StreamTooLong,
    /// The caller's message producer or forward signature reader returned an error.
    Producer(E),
}

impl<E: fmt::Display> fmt::Display for VerifyError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidImprint => f.write_str("invalid BLINCS imprint"),
            Self::StreamTooLong => f.write_str("streamed message exceeds u64::MAX bytes"),
            Self::Producer(e) => write!(f, "signature/message producer failed: {e}"),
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

/// A 64-byte `BLINCS` (`PID = 0x67`) verifying key (`VK = P (32 B) || root32 (32 B)`).
#[derive(Clone, Copy)]
pub struct SignetId {
    bytes: [u8; SIGNET_ID_LEN],
}

impl SignetId {
    /// Construct a `SignetId` from its 64-byte wire encoding (`P || root32`).
    #[inline]
    pub const fn from_bytes(bytes: &[u8; SIGNET_ID_LEN]) -> Self {
        Self { bytes: *bytes }
    }

    /// View the exact 64-byte wire encoding (`P || root32`).
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; SIGNET_ID_LEN] {
        &self.bytes
    }

    #[inline]
    fn pk_seed(&self) -> &[u8; 32] {
        self.bytes[..32].try_into().expect("SIGNET_ID_LEN == 64")
    }

    #[inline]
    fn root32(&self) -> &[u8; 32] {
        self.bytes[32..64].try_into().expect("SIGNET_ID_LEN == 64")
    }

    /// Verify a 7,632-byte `BLINCS` (`PID = 0x67`) signature over an in-memory `message`.
    pub fn verify(&self, message: &[u8], imprint: &impl Borrow<[u8; IMPRINT_LEN]>) -> Result<(), InvalidImprint> {
        let sig = imprint.borrow();
        initialize();
        let pub_th = TreeHasher::new(Mode::Keyed(self.pk_seed())).on_this_core();
        let r: &[u8; R_LEN] = sig[WIRE_R_OFF..WIRE_R_OFF + R_LEN].try_into().expect("32 B");
        let k_msg = derive_k_msg(&pub_th, r);
        let h1 = hash_message_slice(&k_msg, message);
        let digest = derive_digest_from_h1(&pub_th, &h1);
        if verify_slice_body(&pub_th, self.root32(), &digest, sig) { Ok(()) } else { Err(InvalidImprint) }
    }

    /// Verify an untyped byte slice as a `BLINCS` (`PID = 0x67`) signature over `message`.
    pub fn verify_bytes(&self, message: &[u8], imprint: &[u8]) -> Result<(), InvalidImprint> {
        let sig: &[u8; IMPRINT_LEN] = imprint.try_into().map_err(|_| InvalidImprint)?;
        self.verify(message, sig)
    }

    /// Verify a 7,632-byte `BLINCS` signature against a single-pass streamed message producer.
    pub fn verify_with<E>(
        &self,
        imprint: &impl Borrow<[u8; IMPRINT_LEN]>,
        feed: impl for<'s> FnOnce(&mut VerifySink<'s>) -> Result<(), E>,
    ) -> Result<(), VerifyError<E>> {
        let sig = imprint.borrow();
        initialize();
        let pub_th = TreeHasher::new(Mode::Keyed(self.pk_seed())).on_this_core();
        let r: &[u8; R_LEN] = sig[WIRE_R_OFF..WIRE_R_OFF + R_LEN].try_into().expect("32 B");
        let k_msg = derive_k_msg(&pub_th, r);
        let h1 = stream_message_h1(&k_msg, feed)?;
        let digest = derive_digest_from_h1(&pub_th, &h1);
        if verify_slice_body(&pub_th, self.root32(), &digest, sig) { Ok(()) } else { Err(VerifyError::InvalidImprint) }
    }

    /// Single-pass forward-streaming verification consuming the `7,632 B` signature monotonically
    /// from byte `0` to `7,632` with `~0.7 KiB` working RAM and immediate per-layer rejection.
    ///
    /// `read_sig` must fill the entire passed slice with the next contiguous wire bytes on each
    /// call.
    pub fn verify_streaming<E>(
        &self,
        mut read_sig: impl FnMut(&mut [u8]) -> Result<(), E>,
        feed_message: impl for<'s> FnOnce(&mut VerifySink<'s>) -> Result<(), E>,
    ) -> Result<(), VerifyError<E>> {
        initialize();
        let pub_th = TreeHasher::new(Mode::Keyed(self.pk_seed())).on_this_core();

        // 1. Read R (32 B), stream message M -> h_1 -> digest, read ckpts[0..3] (64 B).
        let mut r = [0u8; R_LEN];
        read_sig(&mut r).map_err(VerifyError::Producer)?;
        let k_msg = derive_k_msg(&pub_th, &r);
        let h1 = stream_message_h1(&k_msg, feed_message)?;
        let digest = derive_digest_from_h1(&pub_th, &h1);
        let (leaf, fidx) = parse_digest(&digest);
        let (gkp, tree, leaf_idx) = ht_coords(leaf);

        let mut ckpts_raw = [0u8; CKPT_COUNT * N];
        read_sig(&mut ckpts_raw).map_err(VerifyError::Producer)?;
        let mut ckpts = [[0u8; N]; CKPT_COUNT];
        for (i, dst) in ckpts.iter_mut().enumerate() {
            dst.copy_from_slice(&ckpts_raw[i * N..(i + 1) * N]);
        }

        // 2. Stream fors_sk (240 B) and compute 15 FORS leaves in place.
        let mut fors_cur = [[0u8; N]; FORS_K];
        read_sig(fors_cur.as_flattened_mut()).map_err(VerifyError::Producer)?;
        for (r_idx, cur_node) in fors_cur.iter_mut().enumerate() {
            let r_u8 = u8::try_from(r_idx).expect("r < 15");
            *cur_node = hash_c1_single(&pub_th, cur_node, addr_fors(DOM_FORS_LEAF, leaf, r_u8, fidx[r_idx]));
        }

        // 3. Stream fors_auth wave-by-wave (10 × 240 B = 2,400 B), walking all 15 FORS trees.
        let mut sib_wave = [[0u8; N]; FORS_K];
        for h in 0..FORS_A {
            read_sig(sib_wave.as_flattened_mut()).map_err(VerifyError::Producer)?;
            for (r_idx, (cur_node, sib)) in fors_cur.iter_mut().zip(&sib_wave).enumerate() {
                let r_u8 = u8::try_from(r_idx).expect("r < 15");
                let pos = usize::from(fidx[r_idx]) >> h;
                let hid = heap_id(FORS_A, h + 1, pos >> 1);
                let mut inp = [0u8; 40];
                pack_c2_ordered(&mut inp, cur_node, sib, (pos & 1) != 0, addr_fors(DOM_FORS_NODE, leaf, r_u8, hid));
                let full = *pub_th.compress_at(&inp, 0).as_bytes();
                cur_node.copy_from_slice(&full[..N]);
            }
        }
        let comp_fors_root = bin_fold_fors(&pub_th, leaf, &fors_cur);
        if !ct_eq_16(&comp_fors_root, &ckpts[0]) {
            return Err(VerifyError::InvalidImprint);
        }

        // 4. Stream interleaved wots[l] || ht_auth[l] for l = 0..4 with early per-layer rejection.
        for l in 0..HT_LAYERS {
            let l_u8 = u8::try_from(l).expect("l < 4");
            let digits = wots_digits(&ckpts[l]);
            let mut wots_ends = [[0u8; N]; WOTS_LEN];
            for (c, (end_slot, &d)) in wots_ends.iter_mut().zip(&digits).enumerate() {
                let mut x = [0u8; N];
                read_sig(&mut x).map_err(VerifyError::Producer)?;
                let c_u8 = u8::try_from(c).expect("c < 68");
                for step in d..WOTS_STEPS {
                    x = hash_c1_single(&pub_th, &x, addr_wots(DOM_WOTS_CHAIN, l_u8, gkp[l], c_u8, step));
                }
                *end_slot = x;
            }
            let mut cur = bin_fold_wots(&pub_th, l_u8, gkp[l], &wots_ends);
            let hl = H_LAYERS[l];
            let mut pos = usize::from(leaf_idx[l]);
            for h in 0..hl {
                let mut sib = [0u8; N];
                read_sig(&mut sib).map_err(VerifyError::Producer)?;
                let is_right = (pos & 1) != 0;
                pos >>= 1;
                if l == HT_LAYERS - 1 && h + 1 == hl {
                    let mut inp = [0u8; 40];
                    pack_c2_ordered(&mut inp, &cur, &sib, is_right, addr_simple(DOM_HT_ROOT));
                    let comp_root32 = *pub_th.compress_at(&inp, 0).as_bytes();
                    if Hash::from_bytes(comp_root32) != *self.root32() {
                        return Err(VerifyError::InvalidImprint);
                    }
                } else {
                    let hid = heap_id(hl, h + 1, pos);
                    let mut inp = [0u8; 40];
                    pack_c2_ordered(&mut inp, &cur, &sib, is_right, addr_ht_node(l_u8, tree[l], hid));
                    let full = *pub_th.compress_at(&inp, 0).as_bytes();
                    cur.copy_from_slice(&full[..N]);
                }
            }
            if l < HT_LAYERS - 1 && !ct_eq_16(&cur, &ckpts[l + 1]) {
                return Err(VerifyError::InvalidImprint);
            }
        }

        Ok(())
    }

    /// Pre-hashed verification entry used by `blincs::Signet::imprint_with` for pre-release
    /// self-verification without re-streaming the message.
    #[doc(hidden)]
    pub fn __verify_prehashed_h1(&self, h1: &[u8; 32], sig: &[u8; IMPRINT_LEN]) -> bool {
        initialize();
        let pub_th = TreeHasher::new(Mode::Keyed(self.pk_seed())).on_this_core();
        let digest = derive_digest_from_h1(&pub_th, h1);
        verify_slice_body(&pub_th, self.root32(), &digest, sig)
    }
}

fn stream_message_h1<E>(k_msg: &[u8; 32], feed: impl for<'s> FnOnce(&mut VerifySink<'s>) -> Result<(), E>) -> Result<[u8; 32], VerifyError<E>> {
    let mut hasher = convenience::Hasher::new(Mode::Keyed(k_msg), None);
    let mut sink = VerifySink::new(&mut hasher);
    feed(&mut sink).map_err(VerifyError::Producer)?;
    if sink.overflowed {
        return Err(VerifyError::StreamTooLong);
    }
    Ok(*hasher.finalize().as_bytes())
}

#[inline]
fn verify_slice_body(pub_th: &TreeHasher, vk_root32: &[u8; 32], digest: &[u8; 32], sig: &[u8; IMPRINT_LEN]) -> bool {
    #[cfg(target_arch = "arm")]
    {
        verify_slice_low_stack(pub_th, vk_root32, digest, sig)
    }
    #[cfg(not(target_arch = "arm"))]
    {
        verify_slice_wide(pub_th, vk_root32, digest, sig)
    }
}

/// Wide-SIMD in-memory verification:
/// 1. Buckets ALL 4 WOTS+ layers (`272` chains) + `15` FORS leaves into 3 dense `C_1` SIMD calls
///    (`Packed<24>` for `k = 1` + FORS leaves, `chain24_addr8(steps = 2)` for `k = 2`,
///    `chain24_addr8(steps = 3)` for `k = 3`).
/// 2. Runs ALL `C_2` folds (`4 × 67` WOTS `BinFold`, `15 × 10` FORS auth, `14` FORS `BinFold`,
///    `33` HT auth `0xB` nodes) through a static unified `Packed<40>` wave scheduler (`151` down
///    to `5` lanes wide), finishing with the single `0xC` `32 B` top-root merge.
/// 3. Checks all 4 checkpoints and `root32` in constant time.
#[cfg(any(not(target_arch = "arm"), test))]
#[inline(never)]
fn verify_slice_wide(pub_th: &TreeHasher, vk_root32: &[u8; 32], digest: &[u8; 32], sig: &[u8; IMPRINT_LEN]) -> bool {
    let (leaf, fidx) = parse_digest(digest);
    let (gkp, tree, leaf_idx) = ht_coords(leaf);

    let mut ckpts = [[0u8; N]; CKPT_COUNT];
    for (i, dst) in ckpts.iter_mut().enumerate() {
        let off = WIRE_CKPTS_OFF + i * N;
        dst.copy_from_slice(&sig[off..off + N]);
    }

    // ---- Stage 1: Unified Bucketed C_1 across all 15 FORS leaves + 272 WOTS chains ----
    // Single shared 287-lane buffer (cuts stack memset nearly in half vs 3 separate 272-lane arrays):
    //   [0 .. 15 + n1)                 : 15 FORS leaves + k=1 WOTS chains (steps = 1)
    //   [15 + n1 .. 15 + n1 + n2)      : k=2 WOTS chains (steps = 2)
    //   [15 + n1 + n2 .. total_active) : k=3 WOTS chains (steps = 3)
    const MAX_C1: usize = FORS_K + HT_LAYERS * WOTS_LEN; // 287
    let mut wots_cur = [[[0u8; N]; WOTS_LEN]; HT_LAYERS];
    let mut digits_all = [[0u8; WOTS_LEN]; HT_LAYERS];
    let mut cnt = [0usize; 4];
    for l in 0..HT_LAYERS {
        digits_all[l] = wots_digits(&ckpts[l]);
        for &d in &digits_all[l] {
            cnt[usize::from(WOTS_STEPS - d)] += 1;
        }
    }
    let off1 = FORS_K;
    let off2 = off1 + cnt[1];
    let off3 = off2 + cnt[2];
    let total_c1 = off3 + cnt[3];

    let mut c_in = [[0u8; N]; MAX_C1];
    let mut c_addr = [0u64; MAX_C1];
    let mut c_dst = [0u16; MAX_C1];
    let mut c_out = [[0u8; N]; MAX_C1];

    for r_idx in 0..FORS_K {
        let off = WIRE_FORS_SK_OFF + r_idx * N;
        c_in[r_idx].copy_from_slice(&sig[off..off + N]);
        c_addr[r_idx] = addr_fors(DOM_FORS_LEAF, leaf, u8::try_from(r_idx).expect("r < 15"), fidx[r_idx]);
    }

    let mut cur1 = off1;
    let mut cur2 = off2;
    let mut cur3 = off3;
    for l in 0..HT_LAYERS {
        let l_u8 = u8::try_from(l).expect("l < 4");
        let wots_base = WIRE_HT_WOTS_OFF[l];
        for (c, &d) in digits_all[l].iter().enumerate() {
            let off = wots_base + c * N;
            let rem = WOTS_STEPS - d;
            if rem == 0 {
                wots_cur[l][c].copy_from_slice(&sig[off..off + N]);
                continue;
            }
            let pos = match rem {
                1 => {
                    let p = cur1;
                    cur1 += 1;
                    p
                }
                2 => {
                    let p = cur2;
                    cur2 += 1;
                    p
                }
                _ => {
                    let p = cur3;
                    cur3 += 1;
                    p
                }
            };
            c_in[pos].copy_from_slice(&sig[off..off + N]);
            c_addr[pos] = addr_wots(DOM_WOTS_CHAIN, l_u8, gkp[l], u8::try_from(c).expect("c < 68"), d);
            c_dst[pos] = u16::try_from((l << 8) | c).expect("tag fits u16");
        }
    }

    // 1. 15 FORS leaves + all k=1 WOTS chains in ONE dense chain24_addr8(steps = 1) call!
    pub_th.compress_chains_24_addr8_trunc16(&c_in[..off2], &c_addr[..off2], 1, &mut c_out[..off2]);
    // 2. All k=2 WOTS chains in ONE dense chain24_addr8(steps = 2) call!
    if cnt[2] > 0 {
        pub_th.compress_chains_24_addr8_trunc16(&c_in[off2..off3], &c_addr[off2..off3], 2, &mut c_out[off2..off3]);
    }
    // 3. All k=3 WOTS chains in ONE dense chain24_addr8(steps = 3) call!
    if cnt[3] > 0 {
        pub_th.compress_chains_24_addr8_trunc16(&c_in[off3..total_c1], &c_addr[off3..total_c1], 3, &mut c_out[off3..total_c1]);
    }

    let mut fors_cur = [[0u8; N]; FORS_K];
    fors_cur.copy_from_slice(&c_out[..FORS_K]);
    for pos in FORS_K..total_c1 {
        let tag = usize::from(c_dst[pos]);
        wots_cur[tag >> 8][tag & 0xFF] = c_out[pos];
    }

    // ---- Stage 2: Static Unified C_2 Wave Scheduler (Packed<40>) ----
    // Max wave width = 4*34 + 15 = 151 lanes; reuse `c_out[..wi]` as the wave output buffer
    // (avoiding a separate 2.4 KiB stack array).
    const MAX_WAVE: usize = 4 * 34 + FORS_K;
    let mut wave_in = [[0u8; 40]; MAX_WAVE];

    // Waves 0..=6: WOTS BinFold lv=0..=6 (68->34->17->9->5->3->2->1 across all 4 layers)
    //              + FORS auth h=0..=6 (15 lanes each).
    let mut wots_m = WOTS_LEN;
    for w in 0..7usize {
        let pairs = wots_m / 2;
        let lv_u8 = u8::try_from(w).expect("lv < 7");
        let mut wi = 0usize;

        for l in 0..HT_LAYERS {
            let l_u8 = u8::try_from(l).expect("l < 4");
            for grp in 0..pairs {
                pack_c2(
                    &mut wave_in[wi],
                    &wots_cur[l][2 * grp],
                    &wots_cur[l][2 * grp + 1],
                    addr_wots_otk(l_u8, gkp[l], lv_u8, u8::try_from(grp).expect("grp < 34")),
                );
                wi += 1;
            }
        }
        let fors_wave_off = WIRE_FORS_AUTH_OFF + w * FORS_K * N;
        for r_idx in 0..FORS_K {
            let off = fors_wave_off + r_idx * N;
            let sib: &[u8; N] = sig[off..off + N].try_into().expect("16 B");
            let pos = usize::from(fidx[r_idx]) >> w;
            let hid = heap_id(FORS_A, w + 1, pos >> 1);
            pack_c2_ordered(&mut wave_in[wi], &fors_cur[r_idx], sib, (pos & 1) != 0, addr_fors(DOM_FORS_NODE, leaf, u8::try_from(r_idx).expect("r < 15"), hid));
            wi += 1;
        }

        pub_th.hash_many_trunc16(&wave_in[..wi], &mut c_out[..wi]);

        let mut wo = 0usize;
        for row in &mut wots_cur {
            row[..pairs].copy_from_slice(&c_out[wo..wo + pairs]);
            wo += pairs;
            if (wots_m & 1) != 0 {
                row[pairs] = row[wots_m - 1];
            }
        }
        fors_cur.copy_from_slice(&c_out[wo..wo + FORS_K]);
        wots_m = pairs + (wots_m & 1);
    }

    // All 4 WOTS pubkeys are now in `wots_cur[0..4][0]`.
    let mut ht_cur = [wots_cur[0][0], wots_cur[1][0], wots_cur[2][0], wots_cur[3][0]];

    // Waves 7..=9: HT auth h=0..=2 (all 4 layers) + FORS auth h=7..=9 (15 lanes each) = 19 lanes.
    for step in 0..3usize {
        let fors_h = 7 + step;
        let mut wi = 0usize;
        for l in 0..HT_LAYERS {
            let off = WIRE_HT_AUTH_OFF[l] + step * N;
            let sib: &[u8; N] = sig[off..off + N].try_into().expect("16 B");
            let pos = usize::from(leaf_idx[l]) >> step;
            let hid = heap_id(H_LAYERS[l], step + 1, pos >> 1);
            pack_c2_ordered(&mut wave_in[wi], &ht_cur[l], sib, (pos & 1) != 0, addr_ht_node(u8::try_from(l).expect("l < 4"), tree[l], hid));
            wi += 1;
        }
        let fors_wave_off = WIRE_FORS_AUTH_OFF + fors_h * FORS_K * N;
        for r_idx in 0..FORS_K {
            let off = fors_wave_off + r_idx * N;
            let sib: &[u8; N] = sig[off..off + N].try_into().expect("16 B");
            let pos = usize::from(fidx[r_idx]) >> fors_h;
            let hid = heap_id(FORS_A, fors_h + 1, pos >> 1);
            pack_c2_ordered(&mut wave_in[wi], &fors_cur[r_idx], sib, (pos & 1) != 0, addr_fors(DOM_FORS_NODE, leaf, u8::try_from(r_idx).expect("r < 15"), hid));
            wi += 1;
        }
        pub_th.hash_many_trunc16(&wave_in[..wi], &mut c_out[..wi]);
        ht_cur.copy_from_slice(&c_out[..HT_LAYERS]);
        fors_cur.copy_from_slice(&c_out[HT_LAYERS..HT_LAYERS + FORS_K]);
    }

    // Waves 10..=13: HT auth h=3..=6 (all 4 layers) + FORS BinFold lv=0..=3 (15->8->4->2->1).
    let mut fors_m = FORS_K;
    for lv in 0..4usize {
        let ht_h = 3 + lv;
        let pairs = fors_m / 2;
        let lv_u8 = u8::try_from(lv).expect("lv < 4");
        let mut wi = 0usize;
        for l in 0..HT_LAYERS {
            let off = WIRE_HT_AUTH_OFF[l] + ht_h * N;
            let sib: &[u8; N] = sig[off..off + N].try_into().expect("16 B");
            let pos = usize::from(leaf_idx[l]) >> ht_h;
            let hid = heap_id(H_LAYERS[l], ht_h + 1, pos >> 1);
            pack_c2_ordered(&mut wave_in[wi], &ht_cur[l], sib, (pos & 1) != 0, addr_ht_node(u8::try_from(l).expect("l < 4"), tree[l], hid));
            wi += 1;
        }
        for grp in 0..pairs {
            pack_c2(&mut wave_in[wi], &fors_cur[2 * grp], &fors_cur[2 * grp + 1], addr_fors(DOM_FORS_ROOT, leaf, lv_u8, u16::try_from(grp).expect("grp < 8")));
            wi += 1;
        }
        pub_th.hash_many_trunc16(&wave_in[..wi], &mut c_out[..wi]);
        ht_cur.copy_from_slice(&c_out[..HT_LAYERS]);
        fors_cur[..pairs].copy_from_slice(&c_out[HT_LAYERS..HT_LAYERS + pairs]);
        if (fors_m & 1) != 0 {
            fors_cur[pairs] = fors_cur[fors_m - 1];
        }
        fors_m = pairs + (fors_m & 1);
    }

    // Now: fors_root = fors_cur[0], ht_root[0] = ht_cur[0], ht_root[1] = ht_cur[1].
    let comp_fors_root = fors_cur[0];
    let comp_ht0 = ht_cur[0];
    let comp_ht1 = ht_cur[1];

    // Wave 14 (2 lanes): HT layers 2 & 3 at h = 7 (completes ht_root[2]!).
    for (wi, l) in [2usize, 3].into_iter().enumerate() {
        let off = WIRE_HT_AUTH_OFF[l] + 7 * N;
        let sib: &[u8; N] = sig[off..off + N].try_into().expect("16 B");
        let pos = usize::from(leaf_idx[l]) >> 7;
        let hid = heap_id(H_LAYERS[l], 8, pos >> 1);
        pack_c2_ordered(&mut wave_in[wi], &ht_cur[l], sib, (pos & 1) != 0, addr_ht_node(u8::try_from(l).expect("l < 4"), tree[l], hid));
    }
    pub_th.hash_many_trunc16(&wave_in[..2], &mut c_out[..2]);
    let comp_ht2 = c_out[0];
    let mut cur_l3 = c_out[1];

    // Top 3 internal levels of layer 3 (`h = 8, 9, 10` -> heights 9, 10, 11 under domain 0xB).
    for h in 8..11usize {
        let off = WIRE_HT_AUTH_OFF[3] + h * N;
        let sib: &[u8; N] = sig[off..off + N].try_into().expect("16 B");
        let pos = usize::from(leaf_idx[3]) >> h;
        let hid = heap_id(H_L3, h + 1, pos >> 1);
        let mut inp = [0u8; 40];
        pack_c2_ordered(&mut inp, &cur_l3, sib, (pos & 1) != 0, addr_ht_node(3, 0, hid));
        let full = *pub_th.compress_at(&inp, 0).as_bytes();
        cur_l3.copy_from_slice(&full[..N]);
    }

    // Final top-tree root merge (`h = 11` -> height 12 under dedicated 0xC HT_ROOT outputting 32 B).
    let off = WIRE_HT_AUTH_OFF[3] + 11 * N;
    let sib: &[u8; N] = sig[off..off + N].try_into().expect("16 B");
    let pos = usize::from(leaf_idx[3]) >> 11;
    let mut final_inp = [0u8; 40];
    pack_c2_ordered(&mut final_inp, &cur_l3, sib, (pos & 1) != 0, addr_simple(DOM_HT_ROOT));
    let comp_root32 = *pub_th.compress_at(&final_inp, 0).as_bytes();

    let computed_ckpts = [comp_fors_root, comp_ht0, comp_ht1, comp_ht2];
    ct_eq_4_nodes_and_root32(&computed_ckpts, &ckpts, &comp_root32, vk_root32)
}

/// Low-stack (`~2.2 KiB`) in-memory verifier for 32-bit Arm Cortex-M33/M55 targets.
#[cfg(any(target_arch = "arm", test))]
#[inline(never)]
fn verify_slice_low_stack(pub_th: &TreeHasher, vk_root32: &[u8; 32], digest: &[u8; 32], sig: &[u8; IMPRINT_LEN]) -> bool {
    let (leaf, fidx) = parse_digest(digest);
    let (gkp, tree, leaf_idx) = ht_coords(leaf);

    let mut ckpts = [[0u8; N]; CKPT_COUNT];
    for (i, dst) in ckpts.iter_mut().enumerate() {
        let off = WIRE_CKPTS_OFF + i * N;
        dst.copy_from_slice(&sig[off..off + N]);
    }

    let mut fors_cur = [[0u8; N]; FORS_K];
    for (r_idx, cur_node) in fors_cur.iter_mut().enumerate() {
        let off = WIRE_FORS_SK_OFF + r_idx * N;
        let sk_leaf: &[u8; N] = sig[off..off + N].try_into().expect("16 B");
        *cur_node = hash_c1_single(pub_th, sk_leaf, addr_fors(DOM_FORS_LEAF, leaf, u8::try_from(r_idx).expect("r < 15"), fidx[r_idx]));
    }
    for h in 0..FORS_A {
        let wave_off = WIRE_FORS_AUTH_OFF + h * FORS_K * N;
        for (r_idx, cur_node) in fors_cur.iter_mut().enumerate() {
            let off = wave_off + r_idx * N;
            let sib: &[u8; N] = sig[off..off + N].try_into().expect("16 B");
            let pos = usize::from(fidx[r_idx]) >> h;
            let hid = heap_id(FORS_A, h + 1, pos >> 1);
            let mut inp = [0u8; 40];
            pack_c2_ordered(&mut inp, cur_node, sib, (pos & 1) != 0, addr_fors(DOM_FORS_NODE, leaf, u8::try_from(r_idx).expect("r < 15"), hid));
            let full = *pub_th.compress_at(&inp, 0).as_bytes();
            cur_node.copy_from_slice(&full[..N]);
        }
    }
    let comp_fors = bin_fold_fors(pub_th, leaf, &fors_cur);

    let mut comp_ht = [[0u8; N]; 3];
    let mut comp_root32 = [0u8; 32];
    for l in 0..HT_LAYERS {
        let l_u8 = u8::try_from(l).expect("l < 4");
        let digits = wots_digits(&ckpts[l]);
        let wots_base = WIRE_HT_WOTS_OFF[l];
        let mut wots_ends = [[0u8; N]; WOTS_LEN];
        for (c, (end_slot, &d)) in wots_ends.iter_mut().zip(&digits).enumerate() {
            let off = wots_base + c * N;
            let mut x = [0u8; N];
            x.copy_from_slice(&sig[off..off + N]);
            let c_u8 = u8::try_from(c).expect("c < 68");
            for step in d..WOTS_STEPS {
                x = hash_c1_single(pub_th, &x, addr_wots(DOM_WOTS_CHAIN, l_u8, gkp[l], c_u8, step));
            }
            *end_slot = x;
        }
        let mut cur = bin_fold_wots(pub_th, l_u8, gkp[l], &wots_ends);
        let hl = H_LAYERS[l];
        let auth_base = WIRE_HT_AUTH_OFF[l];
        let mut pos = usize::from(leaf_idx[l]);
        for h in 0..hl {
            let off = auth_base + h * N;
            let sib: &[u8; N] = sig[off..off + N].try_into().expect("16 B");
            let is_right = (pos & 1) != 0;
            pos >>= 1;
            if l == HT_LAYERS - 1 && h + 1 == hl {
                let mut inp = [0u8; 40];
                pack_c2_ordered(&mut inp, &cur, sib, is_right, addr_simple(DOM_HT_ROOT));
                comp_root32 = *pub_th.compress_at(&inp, 0).as_bytes();
            } else {
                let hid = heap_id(hl, h + 1, pos);
                let mut inp = [0u8; 40];
                pack_c2_ordered(&mut inp, &cur, sib, is_right, addr_ht_node(l_u8, tree[l], hid));
                let full = *pub_th.compress_at(&inp, 0).as_bytes();
                cur.copy_from_slice(&full[..N]);
            }
        }
        if l < 3 {
            comp_ht[l] = cur;
        }
    }

    let computed_ckpts = [comp_fors, comp_ht[0], comp_ht[1], comp_ht[2]];
    ct_eq_4_nodes_and_root32(&computed_ckpts, &ckpts, &comp_root32, vk_root32)
}

impl PartialEq for SignetId {
    fn eq(&self, other: &Self) -> bool {
        let a0: [u8; 32] = self.bytes[..32].try_into().expect("32 B");
        let b0: [u8; 32] = other.bytes[..32].try_into().expect("32 B");
        let a1: [u8; 32] = self.bytes[32..64].try_into().expect("32 B");
        let b1: [u8; 32] = other.bytes[32..64].try_into().expect("32 B");
        (Hash::from_bytes(a0) == b0) & (Hash::from_bytes(a1) == b1)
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
fn ct_eq_16(a: &[u8; N], b: &[u8; N]) -> bool {
    let mut x = [0u8; 32];
    let mut y = [0u8; 32];
    x[..N].copy_from_slice(a);
    y[..N].copy_from_slice(b);
    Hash::from_bytes(x) == y
}

/// Constant-time equality over four 16-byte checkpoints and the 32-byte top root via
/// `blake3-servil-core`'s branchless `Hash::eq` (three non-short-circuiting 32-byte comparisons).
#[inline]
fn ct_eq_4_nodes_and_root32(a: &[[u8; N]; 4], b: &[[u8; N]; 4], comp_root32: &[u8; 32], vk_root32: &[u8; 32]) -> bool {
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

    let eq2 = Hash::from_bytes(*comp_root32) == *vk_root32;
    eq0 & eq1 & eq2
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn low_stack_matches_wide_slice_verifier() {
        initialize();
        let pk_seed = [0x5Au8; 32];
        let pub_th = TreeHasher::new(Mode::Keyed(&pk_seed)).on_this_core();
        let digest = [0xA5u8; 32];
        let mut sig = [0u8; IMPRINT_LEN];
        for (i, b) in sig.iter_mut().enumerate() {
            *b = u8::try_from((i.wrapping_mul(37).wrapping_add(11)) & 0xFF).expect("byte");
        }
        let vk_root = [0x11u8; 32];
        assert_eq!(verify_slice_low_stack(&pub_th, &vk_root, &digest, &sig), verify_slice_wide(&pub_th, &vk_root, &digest, &sig));
    }

    #[test]
    fn verify_sink_overflow_returns_stream_too_long() {
        let id = SignetId::from_bytes(&[0x42u8; SIGNET_ID_LEN]);
        let dummy_sig = [0u8; IMPRINT_LEN];
        let res = id.verify_with(&dummy_sig, |sink| {
            sink.set_total_for_test(u64::MAX);
            sink.update(b"1");
            Ok::<(), ()>(())
        });
        assert_eq!(res, Err(VerifyError::StreamTooLong));
    }
}
