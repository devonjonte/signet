//! Standalone `#![no_std]`, zero-allocation, zero-table verifier for
//! **`BLINCS-BLAKE3-q40-7-7-7-7-14`** (`PID = 0x56`) signatures (`5,760` bytes).
//!
//! **Pre-1.0 experimental software (unsupported):** wire formats, context strings, and APIs may
//! change before 1.0, and no independent human cryptographic audit has been performed.
//!
//! This crate verifies [`ImprintRef`] signatures against an expected [`SignetId`] and application
//! [`Context`] (either a variable-length `0..=255` B label mapped via
//! `BLAKE3_derive_key("BLINCS-ctx32-v1", ctx)`, with [`Context::EMPTY`] mapping to `0^32`, or a
//! raw 32-byte normative `ctx32` via [`Context::from_ctx32`]) using pure-Rust BLAKE3 (`blake3`
//! with `default-features = false`, `features = ["pure"]`), zero static coding lookup tables,
//! zero `std`, zero `alloc`, and zero `unsafe`.
//!
//! Both one-shot slice verification ([`SignetId::verify`]) and single-pass incremental streaming
//! verification ([`SignetId::verifier`] -> [`Verifier::update`] -> [`Verifier::finalize`]) are
//! provided.

#![no_std]
#![forbid(unsafe_code)]

use core::array::TryFromSliceError;
use core::error::Error;
use core::fmt;

/// Permanent suite identifier (`BLINCS_SPEC.pdf`, `PID = 0x56`, `2^40` budget).
pub const SUITE_NAME: &str = "BLINCS-BLAKE3-q40-7-7-7-7-14";
/// Single-byte protocol identifier (`PID = 0x56`).
pub const PID: u8 = 0x56;
/// Byte length of a [`SignetId`] wire encoding (`32` bytes: `pk_seed || root`).
pub const SIGNET_ID_LEN: usize = 32;
/// Byte length of the normative fixed-width application context (`ctx32`: `32` bytes).
pub const CTX32_LEN: usize = 32;
/// Byte length of a `BLINCS-BLAKE3-q40-7-7-7-7-14` signature (`5,760` bytes).
pub const IMPRINT_LEN: usize = 5_760;
/// Maximum byte length of a variable-length [`Context`] label (`255` bytes).
pub const MAX_CONTEXT_LEN: usize = 255;

const N: usize = 16;
const SALT_LEN: usize = 32;
const HT_LAYERS: usize = 5;
const HT_LOW_LAYERS: usize = 4;
const HT_LOW_HEIGHT: usize = 7;
const HT_TOP_HEIGHT: usize = 14;
const HYPER_BITS: usize = HT_LOW_LAYERS * HT_LOW_HEIGHT + HT_TOP_HEIGHT;
const HYPER_MASK: u64 = (1u64 << HYPER_BITS) - 1;

const WOTS_STEPS: u8 = 63;
const WOTS_LEN1: usize = 22;
const WOTS_LEN: usize = 24;

const FORS_K: usize = 15;
const FORS_A: usize = 12;
const FORS_T: usize = 1 << FORS_A;
const FORS_LAYER_BYTE: u8 = 0xFF;

const FORS_RECORD_LEN: usize = N + FORS_A * N;
const FORS_SECTION_LEN: usize = FORS_K * FORS_RECORD_LEN;
const HT_LOW_LAYER_LEN: usize = (WOTS_LEN + HT_LOW_HEIGHT) * N;
const HT_TOP_LAYER_LEN: usize = (WOTS_LEN + HT_TOP_HEIGHT) * N;
const WIRE_KJ_OFF: usize = SALT_LEN;
const WIRE_FORS_OFF: usize = WIRE_KJ_OFF + N;
const WIRE_HT_OFF: usize = WIRE_FORS_OFF + FORS_SECTION_LEN;
const WIRE_HT_TOP_OFF: usize = WIRE_HT_OFF + HT_LOW_LAYERS * HT_LOW_LAYER_LEN;

const _: () = {
    assert!(HYPER_BITS == 42 && FORS_T == 4_096 && FORS_RECORD_LEN == 208 && FORS_SECTION_LEN == 3_120);
    assert!(HT_LOW_LAYER_LEN == 496 && HT_TOP_LAYER_LEN == 608);
    assert!(WIRE_KJ_OFF == 32 && WIRE_FORS_OFF == 48 && WIRE_HT_OFF == 3_168 && WIRE_HT_TOP_OFF == 5_152);
    assert!(WIRE_HT_TOP_OFF + HT_TOP_LAYER_LEN == IMPRINT_LEN);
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
}

#[inline]
fn first_n(full: &[u8; 32]) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&full[..N]);
    out
}

#[inline]
fn keyed(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    *blake3::keyed_hash(key, data).as_bytes()
}

#[inline]
fn keyed_n(key: &[u8; 32], data: &[u8]) -> [u8; N] {
    first_n(&keyed(key, data))
}

#[inline]
fn domain_header(tag: DomainTag, a: u8, b: u8, index: u64, word: u32) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0] = PID;
    out[1] = tag as u8;
    out[2] = a;
    out[3] = b;
    out[4..12].copy_from_slice(&index.to_le_bytes());
    out[12..16].copy_from_slice(&word.to_le_bytes());
    out
}

#[inline]
fn encode_wots(y: &[u8; N]) -> [u8; WOTS_LEN] {
    let val = u128::from_le_bytes(*y);
    let mut v = [0u8; WOTS_LEN];
    let mut checksum = 0u32;
    for (c, slot) in v[..WOTS_LEN1].iter_mut().enumerate() {
        let digit = u8::try_from((val >> (6 * c)) & 63).unwrap();
        *slot = digit;
        checksum += u32::from(WOTS_STEPS - digit);
    }
    v[22] = u8::try_from(checksum & 63).unwrap();
    v[23] = u8::try_from(checksum >> 6).unwrap();
    v
}

#[inline]
fn extract_fors_indices(x: &[u8; 32]) -> [u16; FORS_K] {
    let mut out = [0u16; FORS_K];
    for pair in 0..7 {
        let base = pair * 3;
        let b0 = u16::from(x[base]);
        let b1 = u16::from(x[base + 1]);
        let b2 = u16::from(x[base + 2]);
        out[2 * pair] = b0 | ((b1 & 0x0F) << 8);
        out[2 * pair + 1] = (b1 >> 4) | (b2 << 4);
    }
    out[14] = u16::from(x[21]) | ((u16::from(x[22]) & 0x0F) << 8);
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
            ContextKind::Label(b) => blake3::derive_key(CTX_CTX32, b),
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

/// Zero-copy borrowed reference to a 5,760-byte `BLINCS-BLAKE3-q40-7-7-7-7-14` signature.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ImprintRef<'a>(&'a [u8; IMPRINT_LEN]);

impl<'a> ImprintRef<'a> {
    /// Borrow a fixed-length 5,760-byte imprint array.
    pub const fn from_bytes(bytes: &'a [u8; IMPRINT_LEN]) -> Self {
        Self(bytes)
    }

    /// Borrow the underlying 5,760-byte imprint array.
    pub const fn as_bytes(&self) -> &'a [u8; IMPRINT_LEN] {
        self.0
    }

    fn salt(&self) -> &'a [u8; SALT_LEN] {
        self.0[..SALT_LEN].try_into().unwrap()
    }

    fn subset_key(&self) -> &'a [u8; N] {
        self.0[WIRE_KJ_OFF..WIRE_KJ_OFF + N].try_into().unwrap()
    }

    fn fors(&self) -> &'a [u8; FORS_SECTION_LEN] {
        self.0[WIRE_FORS_OFF..WIRE_FORS_OFF + FORS_SECTION_LEN].try_into().unwrap()
    }

    fn layer(&self, layer: usize) -> &'a [u8] {
        let off = WIRE_HT_OFF + layer * HT_LOW_LAYER_LEN;
        let len = if layer == HT_LAYERS - 1 { HT_TOP_LAYER_LEN } else { HT_LOW_LAYER_LEN };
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

/// A publisher's self-certifying 32-byte `BLINCS-BLAKE3-q40-7-7-7-7-14` identifier and verifying key (`pk_seed || root`).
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

    fn derive_k1(&self, r: &[u8; SALT_LEN], ctx: Context<'_>) -> [u8; 32] {
        let ctx32 = ctx.to_ctx32();
        let mut buf = [0u8; 96];
        buf[0] = PID;
        buf[1] = DomainTag::KdfMsg as u8;
        buf[32..64].copy_from_slice(r);
        buf[64..96].copy_from_slice(&ctx32);
        keyed(&self.0, &buf)
    }

    /// Verify a 5,760-byte imprint against `ctx` and an in-memory `message` slice (zero allocation).
    #[must_use = "imprint verification result must be checked"]
    pub fn verify(&self, ctx: Context<'_>, message: &[u8], imprint: ImprintRef<'_>) -> Result<(), InvalidImprint> {
        let mut v = self.verifier(ctx, imprint);
        v.update(message).map_err(|_| InvalidImprint)?;
        v.finalize().map_err(|_| InvalidImprint)
    }

    /// Begin incremental, single-pass streaming verification of `imprint` under `ctx` (zero allocation).
    pub fn verifier<'a>(&self, ctx: Context<'_>, imprint: ImprintRef<'a>) -> Verifier<'a> {
        let k_1 = self.derive_k1(imprint.salt(), ctx);
        Verifier { id: *self, imprint, hasher: blake3::Hasher::new_keyed(&k_1), total_bytes: 0, overflowed: false }
    }

    fn verify_with_mu(&self, mu: &[u8; 32], imprint: ImprintRef<'_>) -> Result<(), InvalidImprint> {
        let p = self.public_key();
        let root = self.root();
        let j = u64::from_le_bytes(mu[..8].try_into().unwrap()) & HYPER_MASK;
        let k_j = imprint.subset_key();

        let mut subset_in = [0u8; 60];
        subset_in[0] = PID;
        subset_in[1] = DomainTag::HSubset as u8;
        subset_in[4..12].copy_from_slice(&j.to_le_bytes());
        subset_in[12..28].copy_from_slice(k_j);
        subset_in[28..60].copy_from_slice(mu);
        let x = keyed(&self.0, &subset_in);

        let mut node = fors_verify(&p, j, k_j, &x, imprint.fors());
        for layer in 0..HT_LAYERS {
            let h_l = if layer == HT_LAYERS - 1 { HT_TOP_HEIGHT } else { HT_LOW_HEIGHT };
            let shift = layer * HT_LOW_HEIGHT;
            let global_idx = j >> shift;
            node = verify_layer(&p, u8::try_from(layer).unwrap(), h_l, global_idx, &node, imprint.layer(layer));
        }

        if constant_time_eq::constant_time_eq_16(&node, &root) { Ok(()) } else { Err(InvalidImprint) }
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
    imprint: ImprintRef<'a>,
    hasher: blake3::Hasher,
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
        self.id.verify_with_mu(&mu, self.imprint).map_err(|_| StreamVerifyError::InvalidImprint)
    }
}

fn fors_verify(p: &[u8; 32], j: u64, k_j: &[u8; N], x: &[u8; 32], fors_sig: &[u8; FORS_SECTION_LEN]) -> [u8; N] {
    let indices = extract_fors_indices(x);
    let mut commit = [[0u8; N]; 1 + FORS_K];
    commit[0] = *k_j;

    let mut b32 = [0u8; 32];
    let mut b48 = [0u8; 48];
    for (r, &x_r) in indices.iter().enumerate() {
        let g = r * FORS_T + usize::from(x_r);
        let rec_off = r * FORS_RECORD_LEN;
        b32[..16].copy_from_slice(&domain_header(DomainTag::ForsLeaf, 0, 0, j, u32::try_from(g).unwrap()));
        b32[16..32].copy_from_slice(&fors_sig[rec_off..rec_off + N]);
        let mut cur = keyed_n(p, &b32);

        for h in 0..FORS_A {
            let sib_off = rec_off + N + h * N;
            let sib = &fors_sig[sib_off..sib_off + N];
            let u = u32::try_from(g >> (h + 1)).unwrap();
            b48[..16].copy_from_slice(&domain_header(DomainTag::Node, FORS_LAYER_BYTE, u8::try_from(h).unwrap(), j, u));
            if ((g >> h) & 1) == 0 {
                b48[16..32].copy_from_slice(&cur);
                b48[32..48].copy_from_slice(sib);
            } else {
                b48[16..32].copy_from_slice(sib);
                b48[32..48].copy_from_slice(&cur);
            }
            cur = keyed_n(p, &b48);
        }
        commit[1 + r] = cur;
    }

    let mut width = 1 + FORS_K;
    for h in 0..4u8 {
        let parents = width / 2;
        for u in 0..parents {
            b48[..16].copy_from_slice(&domain_header(DomainTag::HCommitNode, 0, h, j, u32::try_from(u).unwrap()));
            b48[16..32].copy_from_slice(&commit[2 * u]);
            b48[32..48].copy_from_slice(&commit[2 * u + 1]);
            commit[u] = keyed_n(p, &b48);
        }
        width = parents;
    }
    commit[0]
}

fn verify_layer(p: &[u8; 32], layer: u8, h_l: usize, global_idx: u64, val: &[u8; N], layer_sig: &[u8]) -> [u8; N] {
    let digits = encode_wots(val);
    let mut b32 = [0u8; 32];
    let mut nodes = [[0u8; N]; WOTS_LEN];

    for (c, &v_c) in digits.iter().enumerate() {
        let mut cur = [0u8; N];
        cur.copy_from_slice(&layer_sig[c * N..(c + 1) * N]);
        let start = WOTS_STEPS - v_c;
        for pos in start..WOTS_STEPS {
            b32[..16].copy_from_slice(&domain_header(DomainTag::ChainStep, layer, u8::try_from(c).unwrap(), global_idx, u32::from(pos)));
            b32[16..32].copy_from_slice(&cur);
            cur = keyed_n(p, &b32);
        }
        nodes[c] = cur;
    }

    // Fold 24 -> 12 -> 6 -> 3 -> (1 + promote) -> 1 via `08 WOTS_OTK_NODE`.
    let mut b48 = [0u8; 48];
    let mut width = WOTS_LEN;
    for h in 0..3u8 {
        let parents = width / 2;
        for u in 0..parents {
            b48[..16].copy_from_slice(&domain_header(DomainTag::WotsOtkNode, layer, h, global_idx, u32::try_from(u).unwrap()));
            b48[16..32].copy_from_slice(&nodes[2 * u]);
            b48[32..48].copy_from_slice(&nodes[2 * u + 1]);
            nodes[u] = keyed_n(p, &b48);
        }
        width = parents;
    }
    // h = 3: pair (0, 1) -> d0, promote node 2 unchanged.
    b48[..16].copy_from_slice(&domain_header(DomainTag::WotsOtkNode, layer, 3, global_idx, 0));
    b48[16..32].copy_from_slice(&nodes[0]);
    b48[32..48].copy_from_slice(&nodes[1]);
    let d0 = keyed_n(p, &b48);
    // h = 4: pair (d0, promoted node 2) -> WOTS public key.
    b48[..16].copy_from_slice(&domain_header(DomainTag::WotsOtkNode, layer, 4, global_idx, 0));
    b48[16..32].copy_from_slice(&d0);
    b48[32..48].copy_from_slice(&nodes[2]);
    let mut cur = keyed_n(p, &b48);

    // Climb h_l Merkle levels via `09 NODE`.
    let tree = global_idx >> h_l;
    let local = usize::try_from(global_idx & ((1u64 << h_l) - 1)).unwrap();
    let sibs = &layer_sig[WOTS_LEN * N..];
    for h in 0..h_l {
        let sib = &sibs[h * N..(h + 1) * N];
        let u = u32::try_from(local >> (h + 1)).unwrap();
        b48[..16].copy_from_slice(&domain_header(DomainTag::Node, layer, u8::try_from(h).unwrap(), tree, u));
        if ((local >> h) & 1) == 0 {
            b48[16..32].copy_from_slice(&cur);
            b48[32..48].copy_from_slice(sib);
        } else {
            b48[16..32].copy_from_slice(sib);
            b48[32..48].copy_from_slice(&cur);
        }
        cur = keyed_n(p, &b48);
    }
    cur
}
