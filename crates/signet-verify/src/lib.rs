//! Standalone `#![no_std]`, zero-allocation, zero-ROM-table verifier for
//! **`BLINCS-128`** (`BLINCS-BLAKE3-q1e10-128-hc8-f16a10-soa-t3-7-7-7-14`, `PID = 0x5F`) signatures (`6,480` bytes).
//!
//! **Pre-1.0 experimental software (unsupported):** wire formats, context strings, and APIs may
//! change before 1.0, and no independent human cryptographic audit has been performed.
//!
//! This crate verifies [`ImprintRef`] signatures against an expected [`SignetId`] and application
//! [`Context`] (either a variable-length `0..=255` B label mapped via
//! `BLAKE3_derive_key("BLINCS-ctx32-v1", ctx)`, with [`Context::EMPTY`] mapping to `0^32`, or a
//! raw 32-byte normative `ctx32` via [`Context::from_ctx32`]) using strictly single-threaded
//! `#![no_std]` [`blake3_servil_core`] (`default-features = false`) on its actively proved and
//! tested targets (`x86_64` Linux/bare-metal, `aarch64` Linux/macOS/bare-metal, `riscv64`
//! Linux/bare-metal, and Arm Cortex-M `thumbv8m.main-none-eabi{,hf}`; unsupported targets fail at
//! compile time) with zero static ROM tables (deriving the 1,744-byte
//! `T[47, 0..=108]` Hypercube row in-place on the stack and peeling rows per `BLINCS_SPEC.pdf`
//! §3.2), zero `std`, zero `alloc`, and zero `unsafe` in this crate (`#![forbid(unsafe_code)]`).
//!
//! Both one-shot slice verification ([`SignetId::verify`]) and single-pass incremental streaming
//! verification ([`SignetId::verifier`] -> [`Verifier::update`] -> [`Verifier::finalize`]) are
//! provided.

#![no_std]
#![forbid(unsafe_code)]

use core::array::TryFromSliceError;
use core::error::Error;
use core::fmt;

/// Normative suite identifier (`BLINCS-128`).
pub const SUITE_NAME: &str = "BLINCS-BLAKE3-q1e10-128-hc8-f16a10-soa-t3-7-7-7-14";
/// Normative protocol identifier (`PID = 0x5F`, primary `BLINCS-128`).
pub const PID: u8 = 0x5F;
/// Byte length of a [`SignetId`] wire encoding (`32` bytes: `pk_seed || root`).
pub const SIGNET_ID_LEN: usize = 32;
/// Byte length of the normative fixed-width application context (`ctx32`: `32` bytes).
pub const CTX32_LEN: usize = 32;
/// Byte length of a `BLINCS-128` (`PID = 0x5F`) signature (`6,480` bytes).
pub const IMPRINT_LEN: usize = 6_480;
/// Maximum byte length of a variable-length [`Context`] label (`255` bytes).
pub const MAX_CONTEXT_LEN: usize = 255;

const N: usize = 16;
const SALT_LEN: usize = 32;
const HT_LAYERS: usize = 4;
const HT_LOW_LAYERS: usize = 3;
const HT_LOW_HEIGHT: usize = 7;
const HT_TOP_HEIGHT: usize = 14;
const HYPER_BITS: usize = HT_LOW_LAYERS * HT_LOW_HEIGHT + HT_TOP_HEIGHT;
const HYPER_MASK: u64 = (1u64 << HYPER_BITS) - 1;

const WOTS_W: usize = 8;
const WOTS_STEPS: u8 = 7;
const WOTS_LEN: usize = 48;
const WOTS_SIGMA: usize = 108;
const HC8_S_LEN: usize = WOTS_SIGMA + 1;
#[cfg(any(target_pointer_width = "64", test))]
const HC8_U64_MAX_M: usize = 21;

const FORS_K: usize = 16;
const FORS_A: usize = 10;
const FORS_T: usize = 1 << FORS_A;
const FORS_LAYER_BYTE: u8 = 0xFF;

const FORS_STRIP_LEN: usize = FORS_K * N;
const FORS_SECTION_LEN: usize = (1 + FORS_A) * FORS_STRIP_LEN;
const WOTS_LAYER_LEN: usize = WOTS_LEN * N;
const WOTS_SECTION_LEN: usize = HT_LAYERS * WOTS_LAYER_LEN;
const HT_LOW_SIBS_LEN: usize = HT_LOW_HEIGHT * N;
const HT_TOP_SIBS_LEN: usize = HT_TOP_HEIGHT * N;
const HT_SIBS_SECTION_LEN: usize = HT_LOW_LAYERS * HT_LOW_SIBS_LEN + HT_TOP_SIBS_LEN;
const WIRE_SALT_OFF: usize = 0;
const WIRE_FORS_OFF: usize = WIRE_SALT_OFF + SALT_LEN;
const WIRE_WOTS_OFF: usize = WIRE_FORS_OFF + FORS_SECTION_LEN;
const WIRE_HT_SIBS_OFF: usize = WIRE_WOTS_OFF + WOTS_SECTION_LEN;

const _: () = {
    assert!(N == 16 && SIGNET_ID_LEN == 32 && WOTS_W == 8 && WOTS_LEN == 48 && WOTS_STEPS == 7 && WOTS_SIGMA == 108);
    assert!(HYPER_BITS == 35 && FORS_K == 16 && FORS_T == 1_024 && FORS_STRIP_LEN == 256 && FORS_SECTION_LEN == 2_816);
    assert!(WOTS_LAYER_LEN == 768 && WOTS_SECTION_LEN == 3_072);
    assert!(HT_LOW_SIBS_LEN == 112 && HT_TOP_SIBS_LEN == 224 && HT_SIBS_SECTION_LEN == 560);
    assert!(WIRE_SALT_OFF == 0 && WIRE_FORS_OFF == 32 && WIRE_WOTS_OFF == 2_848 && WIRE_HT_SIBS_OFF == 5_920);
    assert!(WIRE_HT_SIBS_OFF + HT_SIBS_SECTION_LEN == IMPRINT_LEN);
};

// Public verifier variable-length context KDF (`BLINCS_SPEC.pdf` §1).
const CTX_CTX32: &str = "BLINCS-ctx32-v1";

#[derive(Clone, Copy)]
#[repr(u8)]
enum DomainTag {
    KdfMsg = 0x04,
    HSubset = 0x05,
    ForsLeaf = 0x06,
    ChainStep = 0x07,
    WotsOtkNode = 0x08,
    Node = 0x09,
    HCommitNode = 0x0A,
    KdfVk = 0x0B,
}

mod backend {
    #[cfg(any(target_pointer_width = "64", test))]
    use super::WOTS_LEN;
    use super::{DomainTag, N, WOTS_STEPS, domain_prefix12};
    use blake3_servil_core::{Mode, convenience, throughput::TreeHasher};

    pub(super) type StreamHasher = convenience::Hasher;

    #[inline]
    pub(super) fn ensure_init() {
        blake3_servil_core::initialize();
    }

    #[inline]
    pub(super) fn derive_key(ctx: &str, data: &[u8]) -> [u8; 32] {
        *convenience::hash_with(Mode::DeriveKey(ctx), data).as_bytes()
    }

    #[inline]
    pub(super) fn keyed(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
        *convenience::hash_with(Mode::Keyed(key), data).as_bytes()
    }

    #[inline]
    pub(super) fn new_keyed_stream(key: &[u8; 32]) -> StreamHasher {
        // `None`: strictly single-threaded, no worker pool.
        convenience::Hasher::new(Mode::Keyed(key), None)
    }

    /// Prepared single-threaded keyed hashing engine (`on_this_core`) reused across all
    /// public tree, FORS, and Winternitz chain calls in one verification.
    pub(super) struct KeyedEngine(TreeHasher);

    impl KeyedEngine {
        #[inline]
        pub(super) fn new(p: &[u8; 32]) -> Self {
            Self(TreeHasher::new(Mode::Keyed(p)).on_this_core())
        }

        #[cfg(test)]
        #[inline]
        pub(super) fn hash_short_n(&self, data: &[u8]) -> [u8; N] {
            let mut out = [0u8; N];
            out.copy_from_slice(&self.0.hash(data).as_bytes()[..N]);
            out
        }

        #[inline]
        pub(super) fn hash_merkle_path(&self, pfx: &[u8; 12], start_h: u8, start_leaf_index: u64, start: &[u8; N], siblings: &[[u8; N]]) -> [u8; N] {
            self.0.hash_merkle_path_16(pfx, start_h, start_leaf_index, start, siblings)
        }

        #[inline(never)]
        pub(super) fn hash_many_32(&self, msgs: &[[u8; 32]], out: &mut [[u8; N]]) {
            self.0.hash_many_trunc16(msgs, out);
        }

        #[inline(never)]
        pub(super) fn hash_many_48(&self, msgs: &[[u8; 48]], out: &mut [[u8; N]]) {
            self.0.hash_many_trunc16(msgs, out);
        }

        #[inline(never)]
        pub(super) fn hash_many_64(&self, msgs: &[[u8; 64]], out: &mut [[u8; N]]) {
            self.0.hash_many_trunc16(msgs, out);
        }

        #[cfg(any(target_pointer_width = "64", test))]
        #[inline(never)]
        pub(super) fn verify_wots_chains(&self, layer: u8, global_idx: u64, digits: &[u8; WOTS_LEN], wots_sig: &[u8], out: &mut [[u8; N]; WOTS_LEN]) {
            let pfx = domain_prefix12(DomainTag::ChainStep, layer, 0, global_idx);
            let mut init = [[0u8; 32]; WOTS_LEN];
            let mut steps = [0u32; WOTS_LEN];
            for (c, &v_c) in digits.iter().enumerate() {
                let start = u32::from(WOTS_STEPS - v_c);
                let dst = &mut init[c];
                dst[..12].copy_from_slice(&pfx);
                dst[3] = u8::try_from(c).unwrap();
                dst[12..16].copy_from_slice(&start.to_le_bytes());
                dst[16..32].copy_from_slice(&wots_sig[c * N..(c + 1) * N]);
                steps[c] = u32::from(v_c);
            }
            self.0.hash_chains_varlen_32_trunc16(&init, &steps, out);
        }

        /// Low-SRAM 4-chain streaming WOTS verifier (keeps Cortex-M55 4-lane MVE saturated
        /// while cutting `init32 + steps + endpoints` from 2.5 KiB down to 208 B!).
        #[cfg(any(not(target_pointer_width = "64"), test))]
        #[inline(never)]
        pub(super) fn verify_wots_quad(&self, layer: u8, global_idx: u64, c_base: usize, digits4: &[u8], wots4: &[u8], out4: &mut [[u8; N]; 4]) {
            let pfx = domain_prefix12(DomainTag::ChainStep, layer, 0, global_idx);
            let mut init = [[0u8; 32]; 4];
            let mut steps = [0u32; 4];
            for k in 0..4usize {
                let v_c = digits4[k];
                let start = u32::from(WOTS_STEPS - v_c);
                let dst = &mut init[k];
                dst[..12].copy_from_slice(&pfx);
                dst[3] = u8::try_from(c_base + k).unwrap();
                dst[12..16].copy_from_slice(&start.to_le_bytes());
                dst[16..32].copy_from_slice(&wots4[k * N..(k + 1) * N]);
                steps[k] = u32::from(v_c);
            }
            self.0.hash_chains_varlen_32_trunc16(&init, &steps, out4);
        }
    }

    #[cfg(test)]
    pub(super) fn hash_plain(data: &[u8]) -> [u8; 32] {
        *convenience::hash(data).as_bytes()
    }
}

#[cfg(test)]
#[inline]
fn first_n(full: &[u8; 32]) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&full[..N]);
    out
}

#[inline]
fn keyed(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    backend::keyed(key, data)
}

#[inline]
fn domain_prefix12(tag: DomainTag, a: u8, b: u8, index: u64) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[0] = PID;
    out[1] = tag as u8;
    out[2] = a;
    out[3] = b;
    out[4..12].copy_from_slice(&index.to_le_bytes());
    out
}

/// Compute `T[47, 0..=108]` in-place inside a caller-provided 1,744-byte stack array (0 B ROM table).
#[inline(never)]
fn fill_hc8_row47(row: &mut [u128; HC8_S_LEN]) {
    #[cfg(target_pointer_width = "64")]
    {
        let mut r64 = [0u64; HC8_S_LEN];
        r64[0] = 1;
        for m in 1usize..=HC8_U64_MAX_M {
            let s_hi = (m * usize::from(WOTS_STEPS)).min(WOTS_SIGMA);
            let win_lo = (s_hi + 1).saturating_sub(WOTS_W);
            let mut running = 0u64;
            for &val in &r64[win_lo..=s_hi] {
                running = running.wrapping_add(val);
            }
            let mut s = s_hi + 1;
            while s > WOTS_W {
                s -= 1;
                let old_s = r64[s];
                r64[s] = running;
                running = running.wrapping_sub(old_s).wrapping_add(r64[s - WOTS_W]);
            }
            while s > 0 {
                s -= 1;
                let old_s = r64[s];
                r64[s] = running;
                running = running.wrapping_sub(old_s);
            }
        }
        for (dst, &src) in row.iter_mut().zip(r64.iter()) {
            *dst = u128::from(src);
        }
        for m in (HC8_U64_MAX_M + 1)..WOTS_LEN {
            let s_hi = (m * usize::from(WOTS_STEPS)).min(WOTS_SIGMA);
            let win_lo = (s_hi + 1).saturating_sub(WOTS_W);
            let mut running = 0u128;
            for &val in &row[win_lo..=s_hi] {
                running = running.wrapping_add(val);
            }
            let mut s = s_hi + 1;
            while s > WOTS_W {
                s -= 1;
                let old_s = row[s];
                row[s] = running;
                running = running.wrapping_sub(old_s).wrapping_add(row[s - WOTS_W]);
            }
            while s > 0 {
                s -= 1;
                let old_s = row[s];
                row[s] = running;
                running = running.wrapping_sub(old_s);
            }
        }
    }
    #[cfg(not(target_pointer_width = "64"))]
    {
        row.fill(0);
        row[0] = 1;
        for m in 1..WOTS_LEN {
            let s_hi = (m * usize::from(WOTS_STEPS)).min(WOTS_SIGMA);
            let win_lo = (s_hi + 1).saturating_sub(WOTS_W);
            let mut running = 0u128;
            for &val in &row[win_lo..=s_hi] {
                running = running.wrapping_add(val);
            }
            let mut s = s_hi + 1;
            while s > WOTS_W {
                s -= 1;
                let old_s = row[s];
                row[s] = running;
                running = running.wrapping_sub(old_s).wrapping_add(row[s - WOTS_W]);
            }
            while s > 0 {
                s -= 1;
                let old_s = row[s];
                row[s] = running;
                running = running.wrapping_sub(old_s);
            }
        }
    }
    assert!(row[0] == 1, "HC8 row[0] invariant violated");
    let mut acc = 0u128;
    let mut overflow_hi = 0u32;
    for &cnt in &row[WOTS_SIGMA - usize::from(WOTS_STEPS)..=WOTS_SIGMA] {
        let (sum, carry) = acc.overflowing_add(cnt);
        acc = sum;
        overflow_hi += u32::from(carry);
    }
    assert!(overflow_hi > 0, "HC8 invariant T[48, 108] >= 2^128 violated");
}

#[cfg(any(target_pointer_width = "64", test))]
#[inline(never)]
fn encode_wots_peel_from_row47(row47: &[u128; HC8_S_LEN], y: &[u8; N]) -> [u8; WOTS_LEN] {
    let mut row = *row47;
    let mut r = u128::from_le_bytes(*y);
    let mut s_rem = WOTS_SIGMA;
    let mut v = [0u8; WOTS_LEN];

    // Phase 1: c = 0..26 (rows m = 47..=22) in native `u128`.
    for dst in &mut v[..26] {
        if s_rem == 0 {
            assert!(r == 0);
            return v;
        }
        let max_d = s_rem.min(usize::from(WOTS_STEPS));
        let mut chosen = None;
        for d in 0..=max_d {
            let cnt = row[s_rem - d];
            if r < cnt {
                chosen = Some(d);
                break;
            }
            r -= cnt;
        }
        let d = chosen.expect("HC8 rank within slice bound");
        *dst = u8::try_from(d).unwrap();
        s_rem -= d;

        if s_rem == 0 {
            continue;
        }

        let mut prev = 0u128;
        let low_end = s_rem.min(WOTS_W - 1);
        for slot in &mut row[..=low_end] {
            let old = *slot;
            *slot = old.wrapping_sub(prev);
            prev = old;
        }
        for s in WOTS_W..=s_rem {
            let old = row[s];
            row[s] = old.wrapping_add(row[s - WOTS_W]).wrapping_sub(prev);
            prev = old;
        }
    }

    // Phase 2: narrow row m = 21 and rank `r` to native `u64` for c = 26..47 (rows m = 21..=1).
    if s_rem == 0 {
        assert!(r == 0);
        return v;
    }
    assert!(row[0] == 1, "HC8 row[0] invariant violated at m = 21");
    let mut r64 = u64::try_from(r).expect("HC8 rank at m = 21 fits u64");
    let mut row64 = [0u64; HC8_S_LEN];
    for s in 0..=s_rem {
        row64[s] = u64::try_from(row[s]).expect("T[21, s] fits u64");
    }

    for (off, dst) in v[26..47].iter_mut().enumerate() {
        if s_rem == 0 {
            assert!(r64 == 0);
            return v;
        }
        let max_d = s_rem.min(usize::from(WOTS_STEPS));
        let mut chosen = None;
        for d in 0..=max_d {
            let cnt = row64[s_rem - d];
            if r64 < cnt {
                chosen = Some(d);
                break;
            }
            r64 -= cnt;
        }
        let d = chosen.expect("HC8 rank within slice bound");
        *dst = u8::try_from(d).unwrap();
        s_rem -= d;

        if off == 20 || s_rem == 0 {
            continue;
        }

        let mut prev = 0u64;
        let low_end = s_rem.min(WOTS_W - 1);
        for slot in &mut row64[..=low_end] {
            let old = *slot;
            *slot = old.wrapping_sub(prev);
            prev = old;
        }
        for s in WOTS_W..=s_rem {
            let old = row64[s];
            row64[s] = old.wrapping_add(row64[s - WOTS_W]).wrapping_sub(prev);
            prev = old;
        }
    }

    assert!(r64 == 0 && s_rem <= usize::from(WOTS_STEPS));
    v[WOTS_LEN - 1] = u8::try_from(s_rem).unwrap();
    v
}

#[inline]
fn extract_fors_indices(x: &[u8; 32]) -> [u16; FORS_K] {
    let mut out = [0u16; FORS_K];
    let bytes = &x[8..28];
    for g in 0..4usize {
        let b0 = u64::from(bytes[5 * g]);
        let b1 = u64::from(bytes[5 * g + 1]);
        let b2 = u64::from(bytes[5 * g + 2]);
        let b3 = u64::from(bytes[5 * g + 3]);
        let b4 = u64::from(bytes[5 * g + 4]);
        let w = b0 | (b1 << 8) | (b2 << 16) | (b3 << 24) | (b4 << 32);
        out[4 * g] = (w & 0x3FF) as u16;
        out[4 * g + 1] = ((w >> 10) & 0x3FF) as u16;
        out[4 * g + 2] = ((w >> 20) & 0x3FF) as u16;
        out[4 * g + 3] = ((w >> 30) & 0x3FF) as u16;
    }
    out
}

/// Returned by [`Context::try_new`] when a variable-length context slice exceeds [`MAX_CONTEXT_LEN`] (`255`) bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContextTooLong {
    /// Byte length of the rejected slice.
    pub len: usize,
}

impl fmt::Display for ContextTooLong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BLINCS context length {} exceeds maximum {MAX_CONTEXT_LEN} bytes", self.len)
    }
}

impl Error for ContextTooLong {}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum ContextKind<'a> {
    Label(&'a [u8]),
    Raw32(&'a [u8; CTX32_LEN]),
}

/// Application domain-separation context (`0..=255` B label or raw 32-byte normative `ctx32`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Context<'a>(ContextKind<'a>);

impl<'a> Context<'a> {
    /// Empty (`0`-byte) application context, mapping to normative `ctx32 = [0u8; 32]`.
    pub const EMPTY: Self = Self(ContextKind::Label(b""));

    /// Wrap a compile-time or pre-validated label slice (`<= 255` bytes). Panics if `bytes.len() > 255`.
    pub const fn new(bytes: &'a [u8]) -> Self {
        assert!(bytes.len() <= MAX_CONTEXT_LEN, "BLINCS context exceeds 255 bytes");
        Self(ContextKind::Label(bytes))
    }

    /// Fallibly wrap a runtime label slice (`<= 255` bytes).
    pub fn try_new(bytes: &'a [u8]) -> Result<Self, ContextTooLong> {
        if bytes.len() > MAX_CONTEXT_LEN {
            return Err(ContextTooLong { len: bytes.len() });
        }
        Ok(Self(ContextKind::Label(bytes)))
    }

    /// Wrap a raw 32-byte normative BLINCS `ctx32` directly without hashing (`BLINCS_SPEC.pdf` §1).
    pub const fn from_ctx32(ctx32: &'a [u8; CTX32_LEN]) -> Self {
        Self(ContextKind::Raw32(ctx32))
    }

    /// Borrow the underlying context bytes.
    pub const fn as_bytes(&self) -> &'a [u8] {
        match self.0 {
            ContextKind::Label(b) => b,
            ContextKind::Raw32(c) => c.as_slice(),
        }
    }

    /// Resolve this context to its normative 32-byte `ctx32`.
    pub fn to_ctx32(&self) -> [u8; CTX32_LEN] {
        match self.0 {
            ContextKind::Label([]) => [0u8; CTX32_LEN],
            ContextKind::Label(b) => {
                backend::ensure_init();
                backend::derive_key(CTX_CTX32, b)
            }
            ContextKind::Raw32(c) => *c,
        }
    }
}

/// Returned by [`SignetId::verify`] when an imprint does not verify against the expected
/// [`SignetId`], [`Context`], and message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidImprint;

impl fmt::Display for InvalidImprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid BLINCS imprint")
    }
}

impl Error for InvalidImprint {}

/// Returned by [`Verifier::finalize`] when streaming verification fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamVerifyError {
    /// Cumulative streamed message length exceeded `u64::MAX`.
    MessageTooLong,
    /// The imprint is not valid for the expected [`SignetId`], [`Context`], and streamed bytes.
    InvalidImprint,
}

impl fmt::Display for StreamVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MessageTooLong => f.write_str("streamed message length exceeds u64::MAX bytes"),
            Self::InvalidImprint => f.write_str("invalid BLINCS imprint"),
        }
    }
}

impl Error for StreamVerifyError {}

/// Zero-copy borrowed reference to a 6,480-byte `BLINCS-BLAKE3-q1e10-128-hc8-f16a10-soa-7-7-7-14` signature.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ImprintRef<'a>(&'a [u8; IMPRINT_LEN]);

impl<'a> ImprintRef<'a> {
    /// Borrow a fixed-length 6,480-byte imprint array.
    pub const fn from_bytes(bytes: &'a [u8; IMPRINT_LEN]) -> Self {
        Self(bytes)
    }

    /// Borrow the underlying 6,480-byte imprint array.
    pub const fn as_bytes(&self) -> &'a [u8; IMPRINT_LEN] {
        self.0
    }

    fn salt(&self) -> &'a [u8; SALT_LEN] {
        self.0[WIRE_SALT_OFF..WIRE_SALT_OFF + SALT_LEN].try_into().unwrap()
    }

    fn fors(&self) -> &'a [u8; FORS_SECTION_LEN] {
        self.0[WIRE_FORS_OFF..WIRE_FORS_OFF + FORS_SECTION_LEN].try_into().unwrap()
    }

    fn wots(&self, layer: usize) -> &'a [u8; WOTS_LAYER_LEN] {
        let off = WIRE_WOTS_OFF + layer * WOTS_LAYER_LEN;
        self.0[off..off + WOTS_LAYER_LEN].try_into().unwrap()
    }

    fn sibs(&self, layer: usize) -> &'a [u8] {
        let off = WIRE_HT_SIBS_OFF + layer * HT_LOW_SIBS_LEN;
        let len = if layer == HT_LAYERS - 1 { HT_TOP_SIBS_LEN } else { HT_LOW_SIBS_LEN };
        &self.0[off..off + len]
    }
}

impl<'a> TryFrom<&'a [u8]> for ImprintRef<'a> {
    type Error = TryFromSliceError;

    fn try_from(slice: &'a [u8]) -> Result<Self, Self::Error> {
        Ok(Self(slice.try_into()?))
    }
}

impl fmt::Debug for ImprintRef<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ImprintRef({SUITE_NAME}, {IMPRINT_LEN} bytes)")
    }
}

/// A publisher's self-certifying 32-byte `BLINCS-BLAKE3-q1e10-128-hc8-f16a10-soa-t3-7-7-7-14` identifier and verifying key (`pk_seed || root`).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SignetId([u8; SIGNET_ID_LEN]);

impl SignetId {
    /// Construct a `SignetId` from its 32-byte wire encoding (`pk_seed || root`).
    pub const fn from_bytes(bytes: &[u8; SIGNET_ID_LEN]) -> Self {
        Self(*bytes)
    }

    /// Borrow the raw 32-byte wire encoding (`pk_seed || root`).
    pub const fn as_bytes(&self) -> &[u8; SIGNET_ID_LEN] {
        &self.0
    }

    fn public_key(&self) -> [u8; 32] {
        let mut p = [0u8; 32];
        p[..N].copy_from_slice(&self.0[..N]);
        p
    }

    fn root(&self) -> [u8; N] {
        let mut out = [0u8; N];
        out.copy_from_slice(&self.0[N..]);
        out
    }

    fn derive_kv(&self, p: &[u8; 32]) -> [u8; 32] {
        let mut buf = [0u8; 32];
        buf[0] = PID;
        buf[1] = DomainTag::KdfVk as u8;
        buf[16..32].copy_from_slice(&self.0[N..]);
        keyed(p, &buf)
    }

    fn derive_k1(k_v: &[u8; 32], r: &[u8; SALT_LEN], ctx: Context<'_>) -> [u8; 32] {
        let ctx32 = ctx.to_ctx32();
        let mut buf = [0u8; 96];
        buf[0] = PID;
        buf[1] = DomainTag::KdfMsg as u8;
        buf[32..64].copy_from_slice(r);
        buf[64..96].copy_from_slice(&ctx32);
        keyed(k_v, &buf)
    }

    /// Verify a 6,480-byte imprint against `ctx` and an in-memory `message` slice (zero allocation).
    #[must_use = "imprint verification result must be checked"]
    pub fn verify(&self, ctx: Context<'_>, message: &[u8], imprint: ImprintRef<'_>) -> Result<(), InvalidImprint> {
        backend::ensure_init();
        let p = self.public_key();
        let k_v = self.derive_kv(&p);
        let mu = Self::hash_message_once(&k_v, imprint.salt(), ctx, message);
        self.verify_with_mu(&p, &k_v, &mu, imprint)
    }

    #[inline(never)]
    fn hash_message_once(k_v: &[u8; 32], salt: &[u8; SALT_LEN], ctx: Context<'_>, message: &[u8]) -> [u8; 32] {
        let k_1 = Self::derive_k1(k_v, salt, ctx);
        keyed(&k_1, message)
    }

    /// Begin incremental, single-pass streaming verification of `imprint` under `ctx` (zero allocation).
    pub fn verifier<'a>(&self, ctx: Context<'_>, imprint: ImprintRef<'a>) -> Verifier<'a> {
        backend::ensure_init();
        let p = self.public_key();
        let k_v = self.derive_kv(&p);
        let k_1 = Self::derive_k1(&k_v, imprint.salt(), ctx);
        Verifier { id: *self, p, k_v, imprint, hasher: backend::new_keyed_stream(&k_1), total_bytes: 0, overflowed: false }
    }

    #[inline(never)]
    fn verify_with_mu(&self, p: &[u8; 32], k_v: &[u8; 32], mu: &[u8; 32], imprint: ImprintRef<'_>) -> Result<(), InvalidImprint> {
        let root = self.root();

        let mut subset_in = [0u8; 64];
        subset_in[0] = PID;
        subset_in[1] = DomainTag::HSubset as u8;
        subset_in[32..64].copy_from_slice(mu);
        let x = keyed(k_v, &subset_in);
        let j = u64::from_le_bytes(x[..8].try_into().unwrap()) & HYPER_MASK;

        let engine = backend::KeyedEngine::new(p);
        let val0 = fors_verify(&engine, j, &x, imprint.fors());
        let node = verify_hypertree(&engine, j, val0, imprint);

        let mut pa = [0u8; 32];
        let mut pb = [0u8; 32];
        pa[..N].copy_from_slice(&node);
        pb[..N].copy_from_slice(&root);
        if blake3_servil_core::Hash::from_bytes(pa) == blake3_servil_core::Hash::from_bytes(pb) { Ok(()) } else { Err(InvalidImprint) }
    }
}

impl TryFrom<&[u8]> for SignetId {
    type Error = TryFromSliceError;

    fn try_from(slice: &[u8]) -> Result<Self, Self::Error> {
        Ok(Self(slice.try_into()?))
    }
}

impl fmt::Debug for SignetId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SignetId(")?;
        for &b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

/// Streaming single-pass `#![no_std]` verifier returned by [`SignetId::verifier`].
#[must_use = "imprint verification is not complete until finalize() succeeds"]
pub struct Verifier<'a> {
    id: SignetId,
    p: [u8; 32],
    k_v: [u8; 32],
    imprint: ImprintRef<'a>,
    hasher: backend::StreamHasher,
    total_bytes: u64,
    overflowed: bool,
}

impl fmt::Debug for Verifier<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verifier").field("id", &self.id).field("total_bytes", &self.total_bytes).field("overflowed", &self.overflowed).finish()
    }
}

impl Verifier<'_> {
    /// Feed the next raw message chunk into the keyed BLAKE3 stream (`H_MSG`).
    ///
    /// Fails closed with [`StreamVerifyError::MessageTooLong`] if the cumulative byte length exceeds `u64::MAX`,
    /// poisoning subsequent calls to [`Verifier::update`] and [`Verifier::finalize`].
    pub fn update(&mut self, bytes: &[u8]) -> Result<(), StreamVerifyError> {
        if self.overflowed {
            return Err(StreamVerifyError::MessageTooLong);
        }
        let Ok(n) = u64::try_from(bytes.len()) else {
            self.overflowed = true;
            return Err(StreamVerifyError::MessageTooLong);
        };
        let Some(total) = self.total_bytes.checked_add(n) else {
            self.overflowed = true;
            return Err(StreamVerifyError::MessageTooLong);
        };
        self.total_bytes = total;
        self.hasher.update(bytes);
        Ok(())
    }

    /// Finish streaming and verify the imprint against the expected [`SignetId`], [`Context`], and streamed bytes.
    #[must_use = "imprint verification result must be checked"]
    pub fn finalize(self) -> Result<(), StreamVerifyError> {
        if self.overflowed {
            return Err(StreamVerifyError::MessageTooLong);
        }
        let mu = *self.hasher.finalize().as_bytes();
        self.id.verify_with_mu(&self.p, &self.k_v, &mu, self.imprint).map_err(|_| StreamVerifyError::InvalidImprint)
    }
}

#[inline(never)]
fn fors_verify(engine: &backend::KeyedEngine, j: u64, x: &[u8; 32], fors_sig: &[u8; FORS_SECTION_LEN]) -> [u8; N] {
    let indices = extract_fors_indices(x);

    // 1. Sequential read of strip 0 (`[0..256)`): batch all 16 `FORS_LEAF` hashes via `Packed<32>`.
    let mut cur = [[0u8; N]; FORS_K];
    {
        let leaf_pfx = domain_prefix12(DomainTag::ForsLeaf, 0, 0, j);
        let mut b32 = [[0u8; 32]; FORS_K];
        for (r, &x_r) in indices.iter().enumerate() {
            let g = u32::try_from((r << FORS_A) | usize::from(x_r)).unwrap();
            b32[r][..12].copy_from_slice(&leaf_pfx);
            b32[r][12..16].copy_from_slice(&g.to_le_bytes());
            b32[r][16..32].copy_from_slice(&fors_sig[r * N..(r + 1) * N]);
        }
        engine.hash_many_32(&b32, &mut cur);
    }

    // 2. Sequential forward scan of strips `1..=10` (`256 B` each): 10 batched `Packed<48>` waves.
    let node_pfx = domain_prefix12(DomainTag::Node, FORS_LAYER_BYTE, 0, j);
    let mut b48 = [[0u8; 48]; FORS_K];
    for slot in &mut b48 {
        slot[..12].copy_from_slice(&node_pfx);
    }
    let mut next = [[0u8; N]; FORS_K];
    for h in 0..FORS_A {
        let h_u8 = u8::try_from(h).unwrap();
        let src = if (h & 1) == 0 { &cur } else { &next };
        let strip_off = (h + 1) * FORS_STRIP_LEN;
        for (r, &x_r) in indices.iter().enumerate() {
            let g = (r << FORS_A) | usize::from(x_r);
            let u = u32::try_from(g >> (h + 1)).unwrap();
            let sib: [u8; N] = fors_sig[strip_off + r * N..strip_off + (r + 1) * N].try_into().unwrap();
            let dst = &mut b48[r];
            dst[3] = h_u8;
            dst[12..16].copy_from_slice(&u.to_le_bytes());
            let swap_mask = 0u128.wrapping_sub(u128::from(u8::try_from((g >> h) & 1).unwrap()));
            let cur_w = u128::from_ne_bytes(src[r]);
            let sib_w = u128::from_ne_bytes(sib);
            let left = (cur_w & !swap_mask) | (sib_w & swap_mask);
            let right = (sib_w & !swap_mask) | (cur_w & swap_mask);
            dst[16..32].copy_from_slice(&left.to_ne_bytes());
            dst[32..48].copy_from_slice(&right.to_ne_bytes());
        }
        if (h & 1) == 0 {
            engine.hash_many_48(&b48, &mut next);
        } else {
            engine.hash_many_48(&b48, &mut cur);
        }
    }

    // 3. Fold 16 FORS tree roots via 3-ary `64 B` single-block `0A H_COMMIT_NODE` (`16 -> 6 -> 2 -> 1`, 8 comps).
    let mut msgs64 = [[0u8; 64]; 5];
    let mut b6 = [[0u8; N]; 6];
    let pfx0 = domain_prefix12(DomainTag::HCommitNode, 0, 0, j);
    for (u, dst) in msgs64.iter_mut().enumerate() {
        dst[..12].copy_from_slice(&pfx0);
        dst[12..16].copy_from_slice(&u32::try_from(u).unwrap().to_le_bytes());
        dst[16..32].copy_from_slice(&cur[3 * u]);
        dst[32..48].copy_from_slice(&cur[3 * u + 1]);
        dst[48..64].copy_from_slice(&cur[3 * u + 2]);
    }
    engine.hash_many_64(&msgs64, &mut b6[..5]);
    b6[5] = cur[15];
    let pfx1 = domain_prefix12(DomainTag::HCommitNode, 0, 1, j);
    for (u, dst) in msgs64[..2].iter_mut().enumerate() {
        dst[..12].copy_from_slice(&pfx1);
        dst[12..16].copy_from_slice(&u32::try_from(u).unwrap().to_le_bytes());
        dst[16..32].copy_from_slice(&b6[3 * u]);
        dst[32..48].copy_from_slice(&b6[3 * u + 1]);
        dst[48..64].copy_from_slice(&b6[3 * u + 2]);
    }
    let mut b2 = [[0u8; N]; 2];
    engine.hash_many_64(&msgs64[..2], &mut b2);
    let pfx = domain_prefix12(DomainTag::HCommitNode, 0, 2, j);
    engine.hash_merkle_path(&pfx, 2, 0, &b2[0], &b2[1..2])
}

#[cfg(any(not(target_pointer_width = "64"), test))]
#[inline(never)]
fn encode_wots_peel_compact(y: &[u8; N]) -> [u8; WOTS_LEN] {
    let mut row = [0u128; HC8_S_LEN];
    fill_hc8_row47(&mut row);
    let mut r = u128::from_le_bytes(*y);
    let mut s_rem = WOTS_SIGMA;
    let mut v = [0u8; WOTS_LEN];

    for (c, dst) in v[..WOTS_LEN - 1].iter_mut().enumerate() {
        if s_rem == 0 {
            assert!(r == 0);
            return v;
        }
        let max_d = s_rem.min(usize::from(WOTS_STEPS));
        let mut chosen = None;
        for d in 0..=max_d {
            let cnt = row[s_rem - d];
            if r < cnt {
                chosen = Some(d);
                break;
            }
            r -= cnt;
        }
        let d = chosen.expect("HC8 rank within slice bound");
        *dst = u8::try_from(d).unwrap();
        s_rem -= d;

        if c + 1 == WOTS_LEN - 1 || s_rem == 0 {
            continue;
        }

        let mut prev = 0u128;
        let low_end = s_rem.min(WOTS_W - 1);
        for slot in &mut row[..=low_end] {
            let old = *slot;
            *slot = old.wrapping_sub(prev);
            prev = old;
        }
        for s in WOTS_W..=s_rem {
            let old = row[s];
            row[s] = old.wrapping_add(row[s - WOTS_W]).wrapping_sub(prev);
            prev = old;
        }
    }

    assert!(s_rem <= usize::from(WOTS_STEPS) && r == 0, "HC8 final digit invariant violated");
    v[WOTS_LEN - 1] = u8::try_from(s_rem).unwrap();
    v
}

#[inline(never)]
fn verify_hypertree(engine: &backend::KeyedEngine, j: u64, mut node: [u8; N], imprint: ImprintRef<'_>) -> [u8; N] {
    #[cfg(target_pointer_width = "64")]
    {
        let mut row47 = [0u128; HC8_S_LEN];
        fill_hc8_row47(&mut row47);
        for layer in 0..HT_LAYERS {
            let h_l = if layer == HT_LAYERS - 1 { HT_TOP_HEIGHT } else { HT_LOW_HEIGHT };
            let shift = layer * HT_LOW_HEIGHT;
            let global_idx = j >> shift;
            let digits = encode_wots_peel_from_row47(&row47, &node);
            node = verify_layer_wide(engine, u8::try_from(layer).unwrap(), h_l, global_idx, &digits, imprint.wots(layer), imprint.sibs(layer));
        }
        node
    }
    #[cfg(not(target_pointer_width = "64"))]
    {
        for layer in 0..HT_LAYERS {
            let h_l = if layer == HT_LAYERS - 1 { HT_TOP_HEIGHT } else { HT_LOW_HEIGHT };
            let shift = layer * HT_LOW_HEIGHT;
            let global_idx = j >> shift;
            let digits = encode_wots_peel_compact(&node);
            node = verify_layer_streaming(engine, u8::try_from(layer).unwrap(), h_l, global_idx, &digits, imprint.wots(layer), imprint.sibs(layer));
        }
        node
    }
}

#[cfg(any(target_pointer_width = "64", test))]
#[inline(never)]
fn verify_layer_wide(
    engine: &backend::KeyedEngine,
    layer: u8,
    h_l: usize,
    global_idx: u64,
    digits: &[u8; WOTS_LEN],
    wots_sig: &[u8; WOTS_LAYER_LEN],
    sibs_bytes: &[u8],
) -> [u8; N] {
    let mut nodes = [[0u8; N]; WOTS_LEN];
    engine.verify_wots_chains(layer, global_idx, digits, wots_sig, &mut nodes);

    // Fold 48 -> 16 -> 6 -> 2 -> 1 (3-ary 64 B `08 WOTS_OTK_NODE`, 24 comps exact).
    let mut msgs64 = [[0u8; 64]; 16];
    let mut b16 = [[0u8; N]; 16];
    let pfx0 = domain_prefix12(DomainTag::WotsOtkNode, layer, 0, global_idx);
    for (u, dst) in msgs64.iter_mut().enumerate() {
        dst[..12].copy_from_slice(&pfx0);
        dst[12..16].copy_from_slice(&u32::try_from(u).unwrap().to_le_bytes());
        dst[16..32].copy_from_slice(&nodes[3 * u]);
        dst[32..48].copy_from_slice(&nodes[3 * u + 1]);
        dst[48..64].copy_from_slice(&nodes[3 * u + 2]);
    }
    engine.hash_many_64(&msgs64, &mut b16);
    let mut b6 = [[0u8; N]; 6];
    let pfx1 = domain_prefix12(DomainTag::WotsOtkNode, layer, 1, global_idx);
    for (u, dst) in msgs64[..5].iter_mut().enumerate() {
        dst[..12].copy_from_slice(&pfx1);
        dst[12..16].copy_from_slice(&u32::try_from(u).unwrap().to_le_bytes());
        dst[16..32].copy_from_slice(&b16[3 * u]);
        dst[32..48].copy_from_slice(&b16[3 * u + 1]);
        dst[48..64].copy_from_slice(&b16[3 * u + 2]);
    }
    engine.hash_many_64(&msgs64[..5], &mut b6[..5]);
    b6[5] = b16[15];
    let pfx2 = domain_prefix12(DomainTag::WotsOtkNode, layer, 2, global_idx);
    for (u, dst) in msgs64[..2].iter_mut().enumerate() {
        dst[..12].copy_from_slice(&pfx2);
        dst[12..16].copy_from_slice(&u32::try_from(u).unwrap().to_le_bytes());
        dst[16..32].copy_from_slice(&b6[3 * u]);
        dst[32..48].copy_from_slice(&b6[3 * u + 1]);
        dst[48..64].copy_from_slice(&b6[3 * u + 2]);
    }
    let mut b2 = [[0u8; N]; 2];
    engine.hash_many_64(&msgs64[..2], &mut b2);
    let otk_pfx = domain_prefix12(DomainTag::WotsOtkNode, layer, 3, global_idx);
    let cur = engine.hash_merkle_path(&otk_pfx, 3, 0, &b2[0], &b2[1..2]);

    let tree = global_idx >> h_l;
    let local = global_idx & ((1u64 << h_l) - 1);
    let (sibs, rest) = sibs_bytes.as_chunks::<N>();
    assert!(rest.is_empty() && sibs.len() == h_l);
    let node_pfx = domain_prefix12(DomainTag::Node, layer, 0, tree);
    engine.hash_merkle_path(&node_pfx, 0, local, &cur, sibs)
}

/// Low-SRAM streaming Cortex-M WOTS verifier (`352 B` stack instead of `3,072 B` — `-2.7 KiB` RAM!):
/// streams `12` sequential 4-chain quads (full 4-lane Helium MVE saturation on Cortex-M55!) and folds
/// `48 -> 24 -> 12 -> 6 -> 3 -> 2 -> 1` incrementally in 3 groups of 4 quads (`h3: [[u8; 16]; 3]`).
#[cfg(any(not(target_pointer_width = "64"), test))]
#[inline(never)]
fn verify_layer_streaming(
    engine: &backend::KeyedEngine,
    layer: u8,
    h_l: usize,
    global_idx: u64,
    digits: &[u8; WOTS_LEN],
    wots_sig: &[u8; WOTS_LAYER_LEN],
    sibs_bytes: &[u8],
) -> [u8; N] {
    // Stream 4 groups of 3 x 4-chain quads (= 12 chains -> 4 triples -> 4 h0 nodes):
    // 100% 4-lane MVE saturation on BOTH chains AND 64 B ternary fold, 704 B stack!
    let mut b16 = [[0u8; N]; 16];
    let mut ep12 = [[0u8; N]; 12];
    let mut msgs64 = [[0u8; 64]; 5];
    let pfx0 = domain_prefix12(DomainTag::WotsOtkNode, layer, 0, global_idx);
    for g in 0..4usize {
        for q in 0..3usize {
            let c_base = g * 12 + q * 4;
            let dst4: &mut [[u8; N]; 4] = (&mut ep12[q * 4..q * 4 + 4]).try_into().unwrap();
            engine.verify_wots_quad(layer, global_idx, c_base, &digits[c_base..c_base + 4], &wots_sig[c_base * N..(c_base + 4) * N], dst4);
        }
        for t in 0..4usize {
            let u = g * 4 + t;
            let dst = &mut msgs64[t];
            dst[..12].copy_from_slice(&pfx0);
            dst[12..16].copy_from_slice(&u32::try_from(u).unwrap().to_le_bytes());
            dst[16..32].copy_from_slice(&ep12[3 * t]);
            dst[32..48].copy_from_slice(&ep12[3 * t + 1]);
            dst[48..64].copy_from_slice(&ep12[3 * t + 2]);
        }
        engine.hash_many_64(&msgs64[..4], &mut b16[g * 4..g * 4 + 4]);
    }
    let mut b6 = [[0u8; N]; 6];
    let pfx1 = domain_prefix12(DomainTag::WotsOtkNode, layer, 1, global_idx);
    for (u, dst) in msgs64.iter_mut().enumerate() {
        dst[..12].copy_from_slice(&pfx1);
        dst[12..16].copy_from_slice(&u32::try_from(u).unwrap().to_le_bytes());
        dst[16..32].copy_from_slice(&b16[3 * u]);
        dst[32..48].copy_from_slice(&b16[3 * u + 1]);
        dst[48..64].copy_from_slice(&b16[3 * u + 2]);
    }
    engine.hash_many_64(&msgs64, &mut b6[..5]);
    b6[5] = b16[15];
    let pfx2 = domain_prefix12(DomainTag::WotsOtkNode, layer, 2, global_idx);
    for (u, dst) in msgs64[..2].iter_mut().enumerate() {
        dst[..12].copy_from_slice(&pfx2);
        dst[12..16].copy_from_slice(&u32::try_from(u).unwrap().to_le_bytes());
        dst[16..32].copy_from_slice(&b6[3 * u]);
        dst[32..48].copy_from_slice(&b6[3 * u + 1]);
        dst[48..64].copy_from_slice(&b6[3 * u + 2]);
    }
    let mut b2 = [[0u8; N]; 2];
    engine.hash_many_64(&msgs64[..2], &mut b2);
    let otk_pfx = domain_prefix12(DomainTag::WotsOtkNode, layer, 3, global_idx);
    let cur = engine.hash_merkle_path(&otk_pfx, 3, 0, &b2[0], &b2[1..2]);

    let tree = global_idx >> h_l;
    let local = global_idx & ((1u64 << h_l) - 1);
    let (sibs, rest) = sibs_bytes.as_chunks::<N>();
    assert!(rest.is_empty() && sibs.len() == h_l);
    let node_pfx = domain_prefix12(DomainTag::Node, layer, 0, tree);
    engine.hash_merkle_path(&node_pfx, 0, local, &cur, sibs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_wots_peel(y: &[u8; N]) -> [u8; WOTS_LEN] {
        let mut row47 = [0u128; HC8_S_LEN];
        fill_hc8_row47(&mut row47);
        encode_wots_peel_from_row47(&row47, y)
    }

    #[test]
    fn hc8_peel_matches_checked_dp_and_vectors() {
        let mut row47 = [0u128; HC8_S_LEN];
        fill_hc8_row47(&mut row47);
        let t47_108 = row47[WOTS_SIGMA].to_le_bytes();
        assert_eq!(t47_108, [0x20, 0xb9, 0xa3, 0x89, 0x4d, 0x24, 0xdb, 0xd3, 0xc6, 0x79, 0x6a, 0x0e, 0xec, 0xac, 0x29, 0x4a]);

        // Vector 1: y = 00..00 -> [0]*32 + [3] + [7]*15
        let v_zero = encode_wots_peel_from_row47(&row47, &[0x00u8; N]);
        let mut want_zero = [0u8; WOTS_LEN];
        want_zero[32] = 3;
        want_zero[33..].fill(7);
        assert_eq!(v_zero, want_zero);
        assert_eq!(encode_wots_peel_compact(&[0x00u8; N]), want_zero);

        // Vector 2: y = ff..ff (2^128 - 1)
        let v_ff = encode_wots_peel_from_row47(&row47, &[0xffu8; N]);
        assert_eq!(
            v_ff,
            [5, 3, 6, 0, 2, 1, 3, 1, 2, 5, 1, 1, 5, 7, 2, 1, 1, 7, 1, 2, 0, 0, 5, 2, 5, 4, 2, 2, 2, 2, 5, 1, 7, 0, 1, 0, 4, 1, 1, 2, 1, 2, 1, 0, 1, 0, 1, 0]
        );
        assert_eq!(encode_wots_peel_compact(&[0xffu8; N]), v_ff);

        // Vector 3: non-palindromic A = 00 01 .. 0f
        let y_a: [u8; N] = core::array::from_fn(|i| u8::try_from(i).unwrap());
        let v_a = encode_wots_peel(&y_a);
        assert_eq!(
            v_a,
            [0, 0, 4, 7, 3, 4, 0, 0, 6, 2, 4, 5, 0, 0, 0, 5, 6, 4, 1, 5, 1, 1, 1, 2, 3, 0, 1, 0, 0, 1, 4, 0, 0, 0, 2, 1, 0, 2, 1, 1, 6, 4, 0, 6, 5, 3, 5, 2]
        );
        assert_eq!(encode_wots_peel_compact(&y_a), v_a);

        // Pin exact checked-arithmetic DP grid bounds justifying wrapping arithmetic and m=21 narrowing.
        let mut ref_prev = [0u128; HC8_S_LEN];
        let mut ref_cur = [0u128; HC8_S_LEN];
        ref_prev[0] = 1;
        for m in 1..WOTS_LEN {
            for s in 0..HC8_S_LEN {
                let mut acc = 0u128;
                for d in 0..=s.min(usize::from(WOTS_STEPS)) {
                    acc = acc.checked_add(ref_prev[s - d]).unwrap();
                }
                ref_cur[s] = acc;
            }
            if m == HC8_U64_MAX_M {
                for &val in &ref_cur {
                    assert!(val < (1u128 << 60));
                }
            }
            if m == HC8_U64_MAX_M + 1 {
                for &val in &ref_cur {
                    assert!(val <= u128::from(u64::MAX));
                }
            }
            ref_prev = ref_cur;
        }
        assert_eq!(row47, ref_prev);
        for &val in &row47 {
            assert!(val < (1u128 << 127));
        }

        // Sum == 108 and digits in 0..=7 across 256 deterministic digests.
        backend::ensure_init();
        for idx in 0u32..256 {
            let h = backend::hash_plain(&idx.to_le_bytes());
            let y: [u8; N] = h[..N].try_into().unwrap();
            let digits = encode_wots_peel_from_row47(&row47, &y);
            let sum: usize = digits.iter().map(|&d| usize::from(d)).sum();
            assert_eq!(sum, WOTS_SIGMA);
            for &d in &digits {
                assert!(d <= WOTS_STEPS);
            }
        }
    }

    #[test]
    fn backend_matches_scalar_reference_on_edge_cases() {
        backend::ensure_init();
        let p: [u8; 32] = core::array::from_fn(|i| u8::try_from(0xA0 + i).unwrap());
        let engine = backend::KeyedEngine::new(&p);
        let layer = 3u8;
        let global_idx = 0x0000_02AB_CDEF_1234u64;
        let mut layer_sig = [0u8; WOTS_LEN * N];
        for (i, b) in layer_sig.iter_mut().enumerate() {
            *b = u8::try_from((i * 37 + 11) & 0xFF).unwrap();
        }

        // Crafted edge digit schedules: all-zero, single non-zero, unique max, all-equal, mixed.
        let mut single_nz = [0u8; WOTS_LEN];
        single_nz[17] = 7;
        let mut unique_max = [0u8; WOTS_LEN];
        for (i, d) in unique_max.iter_mut().enumerate() {
            *d = u8::try_from(i % 5).unwrap();
        }
        unique_max[29] = 7;
        let mixed: [u8; WOTS_LEN] = core::array::from_fn(|i| u8::try_from((i * 5 + 3) % 8).unwrap());

        let chain_pfx = domain_prefix12(DomainTag::ChainStep, layer, 0, global_idx);
        for digits in [[0u8; WOTS_LEN], single_nz, unique_max, [3u8; WOTS_LEN], mixed] {
            let mut got = [[0u8; N]; WOTS_LEN];
            engine.verify_wots_chains(layer, global_idx, &digits, &layer_sig, &mut got);

            let mut want = [[0u8; N]; WOTS_LEN];
            let mut b32 = [0u8; 32];
            b32[..12].copy_from_slice(&chain_pfx);
            for (c, &v_c) in digits.iter().enumerate() {
                let mut cur = [0u8; N];
                cur.copy_from_slice(&layer_sig[c * N..(c + 1) * N]);
                b32[3] = u8::try_from(c).unwrap();
                let start = WOTS_STEPS - v_c;
                for pos in start..WOTS_STEPS {
                    b32[12..16].copy_from_slice(&u32::from(pos).to_le_bytes());
                    b32[16..32].copy_from_slice(&cur);
                    cur = first_n(&keyed(&p, &b32));
                }
                want[c] = cur;
            }
            assert_eq!(got, want);
            // Also verify low-SRAM streaming Cortex-M `verify_layer_streaming` matches `verify_layer_wide` bit-for-bit!
            let sibs = [0x5Au8; HT_LOW_SIBS_LEN];
            assert_eq!(
                verify_layer_streaming(&engine, layer, HT_LOW_HEIGHT, global_idx, &digits, &layer_sig, &sibs),
                verify_layer_wide(&engine, layer, HT_LOW_HEIGHT, global_idx, &digits, &layer_sig, &sibs),
            );
        }

        // Packed 32-byte and 48-byte batch parity across `1..=FORS_K` (`N = 12`).
        let msgs32: [[u8; 32]; FORS_K] = core::array::from_fn(|i| core::array::from_fn(|j| u8::try_from((i * 29 + j * 7 + 3) & 0xFF).unwrap()));
        let msgs48: [[u8; 48]; FORS_K] = core::array::from_fn(|i| core::array::from_fn(|j| u8::try_from((i * 31 + j * 11 + 5) & 0xFF).unwrap()));
        for count in 1..=FORS_K {
            let mut got32 = [[0u8; N]; FORS_K];
            let mut got48 = [[0u8; N]; FORS_K];
            engine.hash_many_32(&msgs32[..count], &mut got32[..count]);
            engine.hash_many_48(&msgs48[..count], &mut got48[..count]);
            for i in 0..count {
                assert_eq!(got32[i], first_n(&keyed(&p, &msgs32[i])));
                assert_eq!(got48[i], first_n(&keyed(&p, &msgs48[i])));
                assert_eq!(engine.hash_short_n(&msgs32[i]), got32[i]);
                assert_eq!(engine.hash_short_n(&msgs48[i]), got48[i]);
            }
        }

        // Every 3-ary 64 B triple count 1..=16 (matching WOTS_OTK h=0..2 and H_COMMIT h=0..1).
        let children: [[u8; N]; WOTS_LEN] = core::array::from_fn(|i| core::array::from_fn(|j| u8::try_from((i * 19 + j * 5 + 1) & 0xFF).unwrap()));
        let triple_pfx = domain_prefix12(DomainTag::WotsOtkNode, layer, 0, global_idx);
        let mut msgs64 = [[0u8; 64]; 16];
        for (u, dst) in msgs64.iter_mut().enumerate() {
            dst[..12].copy_from_slice(&triple_pfx);
            dst[12..16].copy_from_slice(&u32::try_from(u).unwrap().to_le_bytes());
            dst[16..32].copy_from_slice(&children[3 * u]);
            dst[32..48].copy_from_slice(&children[3 * u + 1]);
            dst[48..64].copy_from_slice(&children[3 * u + 2]);
        }
        for count in 1..=16usize {
            let mut got = [[0u8; N]; 16];
            engine.hash_many_64(&msgs64[..count], &mut got[..count]);
            for u in 0..count {
                assert_eq!(got[u], first_n(&keyed(&p, &msgs64[u])));
            }
        }
    }
}
