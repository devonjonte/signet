//! Encoding and bit-extraction primitives for `BLINCS-BLAKE3-q40-160-hc16-7-7-7-7-14` (`PID = 0x59`):
//! - Deterministic Hypercube constant-sum Winternitz unranking (`HC16`: `w = 16, len = 44, Sigma = 219`,
//!   `BLINCS144_SPEC.pdf` (`PID = 0x59`) §3.2) using a tiered `U160` / `u128` / `u64` DP table initialized once
//!   on the heap (`~158 KiB`, zero binary ROM bloat, `< 8 KiB` one-time build stack, `< 1 KiB` query
//!   stack, zero `u128` division).
//! - LSB-first 12-bit FORS index extraction (`k = 17, a = 12`, `BLINCS144_SPEC.pdf` §3.1).

use std::sync::OnceLock;

use crate::params::{FORS_A, FORS_K, N, WOTS_LEN, WOTS_SIGMA, WOTS_STEPS, WOTS_W};

const S_LEN: usize = WOTS_SIGMA + 1;
// Exact precision tiers verified from T[m, s] bit widths (`BLINCS144_SPEC.pdf` §3.2):
// - m in 1..=16:  max T[16, s] < 2^60 < 2^64   -> native `u64`
// - m in 17..=32: max T[32, s] < 2^123 < 2^128 -> native `u128` (and max T[17, s] < 2^63 < 2^64)
// - m in 33..=43: max T[43, s] < 2^158 < 2^160 -> `U160`        (and max T[33, s] < 2^126 < 2^128)
const U64_MIN_M: usize = 1;
const U64_MAX_M: usize = 16;
const U128_MIN_M: usize = 17;
const U128_MAX_M: usize = 32;
const U160_MIN_M: usize = 33;
const U160_MAX_M: usize = WOTS_LEN - 1;

const _: () = {
    assert!(N == 20 && WOTS_W == 16 && WOTS_STEPS == 15 && WOTS_LEN == 44 && WOTS_SIGMA == 219);
    assert!(U160_MAX_M == 43 && S_LEN == 220);
    assert!(FORS_K == 17 && FORS_A == 12 && FORS_K * FORS_A == 204);
};

/// Exact unsigned 160-bit integer (`lo + hi * 2^128`) for `HC16` table rows `m = 33..=43`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct U160 {
    lo: u128,
    hi: u32,
}

impl U160 {
    const ZERO: Self = Self { lo: 0, hi: 0 };
    const ONE: Self = Self { lo: 1, hi: 0 };

    #[inline]
    fn from_le_bytes(b: &[u8; N]) -> Self {
        let lo = u128::from_le_bytes(b[..16].try_into().unwrap());
        let hi = u32::from_le_bytes(b[16..20].try_into().unwrap());
        Self { lo, hi }
    }

    #[cfg(test)]
    #[inline]
    fn to_le_bytes(self) -> [u8; N] {
        let mut out = [0u8; N];
        out[..16].copy_from_slice(&self.lo.to_le_bytes());
        out[16..20].copy_from_slice(&self.hi.to_le_bytes());
        out
    }

    #[inline]
    fn lt(self, rhs: Self) -> bool {
        self.hi < rhs.hi || (self.hi == rhs.hi && self.lo < rhs.lo)
    }

    #[inline]
    fn add_exact(self, rhs: Self) -> Self {
        let (lo, carry) = self.lo.overflowing_add(rhs.lo);
        let (hi1, c1) = self.hi.overflowing_add(rhs.hi);
        let (hi, c2) = hi1.overflowing_add(u32::from(carry));
        assert!(!c1 && !c2, "U160 addition overflow");
        Self { lo, hi }
    }

    #[inline]
    fn overflowing_add(self, rhs: Self) -> (Self, bool) {
        let (lo, carry) = self.lo.overflowing_add(rhs.lo);
        let (hi1, c1) = self.hi.overflowing_add(rhs.hi);
        let (hi, c2) = hi1.overflowing_add(u32::from(carry));
        (Self { lo, hi }, c1 || c2)
    }

    #[inline]
    fn sub_exact(self, rhs: Self) -> Self {
        let (lo, borrow) = self.lo.overflowing_sub(rhs.lo);
        let (hi1, b1) = self.hi.overflowing_sub(rhs.hi);
        let (hi, b2) = hi1.overflowing_sub(u32::from(borrow));
        assert!(!b1 && !b2, "U160 subtraction underflow");
        Self { lo, hi }
    }
}

struct Hc16Table {
    /// Rows `m = 1..=16` (`idx = m - 1`).
    rows_u64: Box<[[u64; S_LEN]]>,
    /// Rows `m = 17..=32` (`idx = m - 17`).
    rows_u128: Box<[[u128; S_LEN]]>,
    /// Rows `m = 33..=43` (`idx = m - 33`).
    rows_u160: Box<[[U160; S_LEN]]>,
}

impl Hc16Table {
    fn build() -> Self {
        let mut rows_u64 = vec![[0u64; S_LEN]; U64_MAX_M - U64_MIN_M + 1].into_boxed_slice();
        let mut rows_u128 = vec![[0u128; S_LEN]; U128_MAX_M - U128_MIN_M + 1].into_boxed_slice();
        let mut rows_u160 = vec![[U160::ZERO; S_LEN]; U160_MAX_M - U160_MIN_M + 1].into_boxed_slice();

        // Heap-allocated 2-row scratch (`~7 KiB` each) keeps runtime query stack `< 1 KiB`.
        let mut prev = vec![U160::ZERO; S_LEN];
        let mut cur = vec![U160::ZERO; S_LEN];
        prev[0] = U160::ONE;

        for m in 1..=U160_MAX_M {
            let mut running = U160::ZERO;
            for s in 0..S_LEN {
                running = running.add_exact(prev[s]);
                if s >= WOTS_W {
                    running = running.sub_exact(prev[s - WOTS_W]);
                }
                cur[s] = running;
            }
            if m <= U64_MAX_M {
                let dst = &mut rows_u64[m - U64_MIN_M];
                for s in 0..S_LEN {
                    assert!(cur[s].hi == 0 && cur[s].lo <= u128::from(u64::MAX));
                    dst[s] = u64::try_from(cur[s].lo).unwrap();
                }
            } else if m <= U128_MAX_M {
                let dst = &mut rows_u128[m - U128_MIN_M];
                for s in 0..S_LEN {
                    assert_eq!(cur[s].hi, 0);
                    dst[s] = cur[s].lo;
                }
            } else {
                rows_u160[m - U160_MIN_M].copy_from_slice(&cur);
            }
            core::mem::swap(&mut prev, &mut cur);
        }

        // Enforce the normative bijection invariant `T[44, 219] = sum_{d=0..15} T[43, 219 - d] >= 2^160`
        // (carry out of 160 bits guarantees every 20-byte target `y in [0, 2^160)` unranks without panic).
        let row43 = &rows_u160[U160_MAX_M - U160_MIN_M];
        let mut acc = U160::ZERO;
        let mut overflow_hi = 0u32;
        for &cnt in &row43[WOTS_SIGMA - usize::from(WOTS_STEPS)..=WOTS_SIGMA] {
            let (sum, carry) = acc.overflowing_add(cnt);
            acc = sum;
            overflow_hi += u32::from(carry);
        }
        assert!(overflow_hi > 0, "HC16 invariant T[44, 219] >= 2^160 violated");

        // Confirm `T[33, s] < 2^128` and `T[17, s] < 2^64` so tier narrowing is unconditionally lossless.
        for s in 0..S_LEN {
            assert_eq!(rows_u160[0][s].hi, 0);
            assert!(rows_u128[0][s] <= u128::from(u64::MAX));
        }

        Self { rows_u64, rows_u128, rows_u160 }
    }
}

static HC16_TABLE: OnceLock<Hc16Table> = OnceLock::new();

#[inline]
fn hc16_table() -> &'static Hc16Table {
    HC16_TABLE.get_or_init(Hc16Table::build)
}

#[inline]
pub(crate) fn ensure_hc16_table() {
    let _ = hc16_table();
}

/// Deterministically and injectively unrank a 20-byte little-endian target `y` into the Hypercube
/// constant-sum slice `S_{44, 16, 219}` (`v_c in 0..=15`, `sum v_c == 219`, `BLINCS144_SPEC.pdf` §3.2).
///
/// Signing releases `z_{15 - v_c}`; verification advances each chain by `v_c` steps from `15 - v_c`
/// (exact constant `219` steps per layer, `1,095` steps across 5 layers).
pub(crate) fn encode_wots(y: &[u8; N]) -> [u8; WOTS_LEN] {
    let table = hc16_table();
    let mut v = [0u8; WOTS_LEN];
    let mut s_rem = WOTS_SIGMA;

    // Phase 1: c = 0..=10 (m = 43..=33) in exact 160-bit arithmetic.
    let mut r160 = U160::from_le_bytes(y);
    for (c, dst) in v[..11].iter_mut().enumerate() {
        let m = U160_MAX_M - c;
        let row = &table.rows_u160[m - U160_MIN_M];
        let max_d = s_rem.min(usize::from(WOTS_STEPS));
        let mut chosen = None;
        for (d, &cnt) in row[s_rem - max_d..=s_rem].iter().rev().enumerate() {
            if r160.lt(cnt) {
                chosen = Some(d);
                break;
            }
            r160 = r160.sub_exact(cnt);
        }
        let d = chosen.expect("HC16 rank within slice bound");
        *dst = u8::try_from(d).unwrap();
        s_rem -= d;
    }
    assert_eq!(r160.hi, 0);

    // Phase 2: c = 11..=26 (m = 32..=17) in native `u128`.
    let mut r128 = r160.lo;
    for (off, dst) in v[11..27].iter_mut().enumerate() {
        if s_rem == 0 {
            assert_eq!(r128, 0);
            return v;
        }
        let m = U160_MAX_M - (11 + off);
        let row = &table.rows_u128[m - U128_MIN_M];
        let max_d = s_rem.min(usize::from(WOTS_STEPS));
        let mut chosen = None;
        for (d, &cnt) in row[s_rem - max_d..=s_rem].iter().rev().enumerate() {
            if r128 < cnt {
                chosen = Some(d);
                break;
            }
            r128 -= cnt;
        }
        let d = chosen.expect("HC16 rank within slice bound");
        *dst = u8::try_from(d).unwrap();
        s_rem -= d;
    }
    let mut r64 = u64::try_from(r128).unwrap();

    // Phase 3: c = 27..=42 (m = 16..=1) in native `u64`.
    for (off, dst) in v[27..43].iter_mut().enumerate() {
        if s_rem == 0 {
            assert_eq!(r64, 0);
            return v;
        }
        let m = U160_MAX_M - (27 + off);
        let row = &table.rows_u64[m - U64_MIN_M];
        let max_d = s_rem.min(usize::from(WOTS_STEPS));
        let mut chosen = None;
        for (d, &cnt) in row[s_rem - max_d..=s_rem].iter().rev().enumerate() {
            if r64 < cnt {
                chosen = Some(d);
                break;
            }
            r64 -= cnt;
        }
        let d = chosen.expect("HC16 rank within slice bound");
        *dst = u8::try_from(d).unwrap();
        s_rem -= d;
    }

    // Final digit c = 43 (m = 0): remainder is uniquely determined.
    assert!(r64 == 0 && s_rem <= usize::from(WOTS_STEPS));
    v[WOTS_LEN - 1] = u8::try_from(s_rem).unwrap();
    v
}

#[cfg(test)]
pub(crate) fn hc16_row43_bytes() -> Vec<u8> {
    let row = &hc16_table().rows_u160[U160_MAX_M - U160_MIN_M];
    let mut out = Vec::with_capacity(S_LEN * N);
    for &val in row {
        out.extend_from_slice(&val.to_le_bytes());
    }
    out
}

/// Extract `k = 17` 12-bit FORS leaf indices `(x_0, ..., x_16)` in `[0, 4096)` from the first
/// `204` LSB-first bits (`25.5` bytes; top 52 bits unused) of `x = H_SUBSET(...)`.
#[inline]
pub(crate) fn extract_fors_indices(x: &[u8; 32]) -> [u16; FORS_K] {
    let mut out = [0u16; FORS_K];
    // Every pair of 12-bit indices occupies 3 bytes (24 bits): 17 indices = 8 pairs (24 B) + 1 odd (1.5 B).
    for pair in 0..8usize {
        let base = pair * 3;
        let b0 = u16::from(x[base]);
        let b1 = u16::from(x[base + 1]);
        let b2 = u16::from(x[base + 2]);
        out[2 * pair] = b0 | ((b1 & 0x0F) << 8);
        out[2 * pair + 1] = (b1 >> 4) | (b2 << 4);
    }
    out[16] = u16::from(x[24]) | ((u16::from(x[25]) & 0x0F) << 8);
    out
}
