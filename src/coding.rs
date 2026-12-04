//! Encoding and bit-extraction primitives for `BLINCS-BLAKE3-q40-128-hc16-7-7-7-7-14` (`PID = 0x58`):
//! - Deterministic Hypercube constant-sum Winternitz unranking (`HC16`: `w = 16, len = 36, Sigma = 169`,
//!   `BLINCS_SPEC.pdf` §3.2) using a 2-tier native `u128` / `u64` DP table initialized once on the
//!   heap (`~73.4 KiB`, zero binary ROM bloat, `< 1 KiB` query stack, zero division).
//! - LSB-first 12-bit FORS index extraction (`k = 15, a = 12`, `BLINCS_SPEC.pdf` §3.1).

use std::sync::OnceLock;

use crate::params::{FORS_A, FORS_K, N, WOTS_LEN, WOTS_SIGMA, WOTS_STEPS, WOTS_W};

const S_LEN: usize = WOTS_SIGMA + 1;
// Exact precision tiers verified from T[m, s] bit widths (`BLINCS_SPEC.pdf` §3.2):
// - m in 1..=16:  max T[16, s] < 2^60 < 2^64   -> native `u64`
// - m in 17..=35: max T[35, s] < 2^126 < 2^128 -> native `u128` (and max T[17, s] < 2^63 < 2^64)
const U64_MIN_M: usize = 1;
const U64_MAX_M: usize = 16;
const U128_MIN_M: usize = 17;
const U128_MAX_M: usize = WOTS_LEN - 1;

const _: () = {
    assert!(N == 16 && WOTS_W == 16 && WOTS_STEPS == 15 && WOTS_LEN == 36 && WOTS_SIGMA == 169);
    assert!(U128_MAX_M == 35 && S_LEN == 170);
    assert!(FORS_K == 15 && FORS_A == 12 && FORS_K * FORS_A == 180);
};

struct Hc16Table {
    /// Rows `m = 1..=16` (`idx = m - 1`).
    rows_u64: Box<[[u64; S_LEN]]>,
    /// Rows `m = 17..=35` (`idx = m - 17`).
    rows_u128: Box<[[u128; S_LEN]]>,
}

impl Hc16Table {
    fn build() -> Self {
        let mut rows_u64 = vec![[0u64; S_LEN]; U64_MAX_M - U64_MIN_M + 1].into_boxed_slice();
        let mut rows_u128 = vec![[0u128; S_LEN]; U128_MAX_M - U128_MIN_M + 1].into_boxed_slice();

        // Heap-allocated 2-row scratch (`2.7 KiB` each) keeps runtime query stack `< 1 KiB`.
        let mut prev = vec![0u128; S_LEN];
        let mut cur = vec![0u128; S_LEN];
        prev[0] = 1;

        for m in 1..=U128_MAX_M {
            let mut running = 0u128;
            for s in 0..S_LEN {
                running = running.checked_add(prev[s]).expect("HC16 u128 overflow");
                if s >= WOTS_W {
                    running = running.checked_sub(prev[s - WOTS_W]).expect("HC16 u128 underflow");
                }
                cur[s] = running;
            }
            if m <= U64_MAX_M {
                let dst = &mut rows_u64[m - U64_MIN_M];
                for s in 0..S_LEN {
                    dst[s] = u64::try_from(cur[s]).expect("T[m<=16, s] fits u64");
                }
            } else {
                rows_u128[m - U128_MIN_M].copy_from_slice(&cur);
            }
            core::mem::swap(&mut prev, &mut cur);
        }

        // Enforce the normative bijection invariant `T[36, 169] = sum_{d=0..15} T[35, 169 - d] >= 2^128`
        // (carry out of 128 bits guarantees every 16-byte target `y in [0, 2^128)` unranks without panic).
        let row35 = &rows_u128[U128_MAX_M - U128_MIN_M];
        let mut acc = 0u128;
        let mut overflow_hi = 0u32;
        for &cnt in &row35[WOTS_SIGMA - usize::from(WOTS_STEPS)..=WOTS_SIGMA] {
            let (sum, carry) = acc.overflowing_add(cnt);
            acc = sum;
            overflow_hi += u32::from(carry);
        }
        assert!(overflow_hi > 0, "HC16 invariant T[36, 169] >= 2^128 violated");

        // Confirm `T[17, s] < 2^64` so tier narrowing from Phase 1 (`u128`) to Phase 2 (`u64`) is lossless.
        for s in 0..S_LEN {
            assert!(rows_u128[0][s] <= u128::from(u64::MAX));
        }

        Self { rows_u64, rows_u128 }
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

/// Deterministically and injectively unrank a 16-byte little-endian target `y` into the Hypercube
/// constant-sum slice `S_{36, 16, 169}` (`v_c in 0..=15`, `sum v_c == 169`, `BLINCS_SPEC.pdf` §3.2).
///
/// Signing releases `z_{15 - v_c}`; verification advances each chain by `v_c` steps from `15 - v_c`
/// (exact constant `169` steps per layer, `845` steps across 5 layers).
pub(crate) fn encode_wots(y: &[u8; N]) -> [u8; WOTS_LEN] {
    let table = hc16_table();
    let mut v = [0u8; WOTS_LEN];
    let mut s_rem = WOTS_SIGMA;

    // Phase 1: c = 0..=18 (m = 35..=17) in native `u128`.
    let mut r128 = u128::from_le_bytes(*y);
    for (c, dst) in v[..19].iter_mut().enumerate() {
        if s_rem == 0 {
            assert_eq!(r128, 0);
            return v;
        }
        let m = U128_MAX_M - c;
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

    // Phase 2: c = 19..=34 (m = 16..=1) in native `u64`.
    for (off, dst) in v[19..35].iter_mut().enumerate() {
        if s_rem == 0 {
            assert_eq!(r64, 0);
            return v;
        }
        let m = U128_MAX_M - (19 + off);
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

    // Final digit c = 35 (m = 0): remainder is uniquely determined.
    assert!(r64 == 0 && s_rem <= usize::from(WOTS_STEPS));
    v[WOTS_LEN - 1] = u8::try_from(s_rem).unwrap();
    v
}

#[cfg(test)]
pub(crate) fn hc16_row35_bytes() -> Vec<u8> {
    let row = &hc16_table().rows_u128[U128_MAX_M - U128_MIN_M];
    let mut out = Vec::with_capacity(S_LEN * N);
    for &val in row {
        out.extend_from_slice(&val.to_le_bytes());
    }
    out
}

/// Extract `k = 15` 12-bit FORS leaf indices `(x_0, ..., x_14)` in `[0, 4096)` from the first
/// `180` LSB-first bits (`22.5` bytes; top 76 bits unused) of `x = H_SUBSET(...)`.
#[inline]
pub(crate) fn extract_fors_indices(x: &[u8; 32]) -> [u16; FORS_K] {
    let mut out = [0u16; FORS_K];
    // Every pair of 12-bit indices occupies 3 bytes (24 bits): 15 indices = 7 pairs (21 B) + 1 odd (1.5 B).
    for pair in 0..7usize {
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
