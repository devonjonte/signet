//! Encoding and bit-extraction primitives for `BLINCS-128-q10A`
//! (`BLINCS-BLAKE3-q1e10-128-hc8-f16a10-soa-7-7-7-14`, tentative `PID = 0x5F`):
//! - Deterministic Hypercube constant-sum Winternitz unranking (`HC8`: `w = 8, len = 48, Sigma = 108`)
//!   using a forward-access-order reachable-band 3-tier `u128` / `u64` / `u32` prefix-sum DP table
//!   (`~44.3 KiB`, zero binary ROM bloat, `< 1 KiB` query stack, zero division) with branchless
//!   `2 x 4` parallel prefix-sum search per digit (4 compares/digit).
//! - LSB-first 10-bit FORS index extraction from `X[8..28]` (`k = 16, a = 10`, `160` bits = `20` bytes exact).

#[cfg(feature = "std")]
use std::sync::OnceLock;

use crate::params::{FORS_A, FORS_K, N, WOTS_LEN, WOTS_SIGMA, WOTS_STEPS, WOTS_W};

const S_LEN: usize = WOTS_SIGMA + 1;
const MAX_STEP: usize = WOTS_STEPS as usize;
#[cfg(feature = "std")]
const U32_MIN_M: usize = 1;
#[cfg(feature = "std")]
const U32_MAX_M: usize = 10;
#[cfg(feature = "std")]
const U64_MIN_M: usize = 11;
const U64_MAX_M: usize = 21;
#[cfg(feature = "std")]
const U128_MIN_M: usize = 22;
#[cfg(feature = "std")]
const U128_MAX_M: usize = WOTS_LEN - 2;
#[cfg(feature = "std")]
const ROW47_MAX_D: usize = 5;

const _: () = {
    assert!(N == 16 && WOTS_W == 8 && MAX_STEP == 7 && WOTS_LEN == 48 && WOTS_SIGMA == 108);
    assert!(S_LEN == 109 && U64_MAX_M == 21);
    assert!(FORS_K == 16 && FORS_A == 10 && FORS_K * FORS_A == 160);
};

#[cfg(feature = "std")]
#[derive(Clone, Copy)]
struct Band {
    off: u16,
    s_lo: u16,
}

#[cfg(feature = "std")]
#[inline]
const fn u128_row_storage(m: usize) -> (usize, usize, usize) {
    // At row `m` (`22..=46`), `c = 47 - m` prior digits have been chosen (`v[0] <= 5`, `v[1..c] <= 7`),
    // so `s_rem >= s_lo_reach = max(0, 108 - (5 + 7 * (c - 1))) = max(0, 108 - (7 * c - 2))`.
    let c = (WOTS_LEN - 1) - m;
    let s_lo_reach = WOTS_SIGMA.saturating_sub(MAX_STEP * c - (MAX_STEP - ROW47_MAX_D));
    let store_lo = s_lo_reach.saturating_sub(WOTS_W);
    let pad = WOTS_W.saturating_sub(s_lo_reach);
    let max_sum = MAX_STEP * m;
    let s_hi = if max_sum < WOTS_SIGMA { max_sum } else { WOTS_SIGMA };
    (store_lo, s_hi, pad)
}

#[cfg(feature = "std")]
struct Hc8Table {
    /// Exclusive cumulative prior counts at `c = 0` (`m = 47, s_rem = 108`):
    /// `row47_prev[d] = sum_{0 <= k < d} T[47, 108 - k]` for `d in 0..=5` (`row47_prev[0] = 0`).
    row47_prev: [u128; ROW47_MAX_D + 1],
    /// Forward-access-order reachable-band inclusive prefix sums for rows `m = 46` down to `22`
    /// (`2,115 * 16 B = ~33.05 KiB`), indexed by `off = U128_MAX_M - m`.
    psum_u128: Box<[u128]>,
    bands_u128: [Band; U128_MAX_M - U128_MIN_M + 1],
    /// Forward-access-order inclusive prefix sums for rows `m = 21` down to `11`
    /// (`1,202 * 8 B = ~9.39 KiB`), indexed by `off = U64_MAX_M - m`.
    psum_u64: Box<[u64]>,
    bands_u64: [Band; U64_MAX_M - U64_MIN_M + 1],
    /// Forward-access-order inclusive prefix sums for rows `m = 10` down to `1`
    /// (`475 * 4 B = ~1.86 KiB`, 16 entries per 64 B cache line!), indexed by `off = U32_MAX_M - m`.
    psum_u32: Box<[u32]>,
    bands_u32: [Band; U32_MAX_M - U32_MIN_M + 1],
    #[cfg(test)]
    row47_full: Box<[u128; S_LEN]>,
}

#[cfg(feature = "std")]
impl Hc8Table {
    fn build() -> Self {
        let mut psum_u128 = Vec::with_capacity(2_115);
        let mut bands_u128 = [Band { off: 0, s_lo: 0 }; U128_MAX_M - U128_MIN_M + 1];
        let mut psum_u64 = Vec::with_capacity(1_202);
        let mut bands_u64 = [Band { off: 0, s_lo: 0 }; U64_MAX_M - U64_MIN_M + 1];
        let mut psum_u32 = Vec::with_capacity(475);
        let mut bands_u32 = [Band { off: 0, s_lo: 0 }; U32_MAX_M - U32_MIN_M + 1];
        let mut row47_prev = [0u128; ROW47_MAX_D + 1];

        let mut rows: Vec<Vec<u128>> = Vec::with_capacity(WOTS_LEN);
        let mut row0 = vec![0u128; S_LEN];
        row0[0] = 1;
        rows.push(row0);
        for m in 1..WOTS_LEN {
            let prev = &rows[m - 1];
            let mut cur = vec![0u128; S_LEN];
            let mut running = 0u128;
            for s in 0..S_LEN {
                running = running.checked_add(prev[s]).expect("HC8 u128 overflow");
                if s >= WOTS_W {
                    running = running.checked_sub(prev[s - WOTS_W]).expect("HC8 u128 underflow");
                }
                cur[s] = running;
            }
            rows.push(cur);
        }

        // Row m = 47 (c = 0, fixed s_rem = 108): verify sum_{d=0..=5} T[47, 108 - d] >= 2^128.
        let row47 = &rows[WOTS_LEN - 1];
        let mut acc47 = 0u128;
        for (d, slot) in row47_prev.iter_mut().enumerate() {
            *slot = acc47;
            if d < ROW47_MAX_D {
                acc47 = acc47.checked_add(row47[WOTS_SIGMA - d]).expect("row47_prev fits u128");
            }
        }
        let (_, carry_d5) = acc47.overflowing_add(row47[WOTS_SIGMA - ROW47_MAX_D]);
        assert!(carry_d5, "HC8 invariant sum_{{d=0..=5}} T[47, 108 - d] >= 2^128 violated");

        // Phase 1 rows in forward access order: m = 46 down to 22 (`u128`).
        for (off, band_slot) in bands_u128.iter_mut().enumerate() {
            let m = U128_MAX_M - off;
            let cur = &rows[m];
            let (store_lo, s_hi, pad) = u128_row_storage(m);
            psum_u128.resize(psum_u128.len() + pad, 0u128);
            *band_slot = Band { off: u16::try_from(psum_u128.len()).unwrap(), s_lo: u16::try_from(store_lo).unwrap() };
            let mut acc = 0u128;
            for &val in &cur[store_lo..=s_hi] {
                if m == U128_MIN_M {
                    assert!(val <= u128::from(u64::MAX), "T[22, s] fits u64");
                }
                acc = acc.checked_add(val).expect("P[m<=46, s] fits u128");
                psum_u128.push(acc);
            }
        }

        // Phase 2 rows in forward access order: m = 21 down to 11 (`u64`).
        for (off, band_slot) in bands_u64.iter_mut().enumerate() {
            let m = U64_MAX_M - off;
            let cur = &rows[m];
            let s_hi = (MAX_STEP * m).min(WOTS_SIGMA);
            psum_u64.extend_from_slice(&[0u64; WOTS_W]);
            *band_slot = Band { off: u16::try_from(psum_u64.len()).unwrap(), s_lo: 0 };
            let mut acc = 0u64;
            for &val in &cur[..=s_hi] {
                if m == U64_MIN_M {
                    assert!(val <= u128::from(u32::MAX), "T[11, s] fits u32");
                }
                acc = acc.checked_add(u64::try_from(val).expect("T[m<=21, s] fits u64")).expect("P[m<=21, s] fits u64");
                psum_u64.push(acc);
            }
        }

        // Phase 3 rows in forward access order: m = 10 down to 1 (`u32`).
        for (off, band_slot) in bands_u32.iter_mut().enumerate() {
            let m = U32_MAX_M - off;
            let cur = &rows[m];
            let s_hi = (MAX_STEP * m).min(WOTS_SIGMA);
            psum_u32.extend_from_slice(&[0u32; WOTS_W]);
            *band_slot = Band { off: u16::try_from(psum_u32.len()).unwrap(), s_lo: 0 };
            let mut acc = 0u32;
            for &val in &cur[..=s_hi] {
                acc = acc.checked_add(u32::try_from(val).expect("T[m<=10, s] fits u32")).expect("P[m<=10, s] fits u32");
                psum_u32.push(acc);
            }
        }

        #[cfg(test)]
        let row47_full = Box::new(<[u128; S_LEN]>::try_from(row47.as_slice()).unwrap());

        Self {
            row47_prev,
            psum_u128: psum_u128.into_boxed_slice(),
            bands_u128,
            psum_u64: psum_u64.into_boxed_slice(),
            bands_u64,
            psum_u32: psum_u32.into_boxed_slice(),
            bands_u32,
            #[cfg(test)]
            row47_full,
        }
    }
}

#[cfg(feature = "std")]
static HC8_TABLE: OnceLock<Hc8Table> = OnceLock::new();

#[cfg(feature = "std")]
#[inline]
fn hc8_table() -> &'static Hc8Table {
    HC8_TABLE.get_or_init(Hc8Table::build)
}

#[inline]
pub(crate) fn ensure_hc8_table() {
    #[cfg(feature = "std")]
    {
        let _ = hc8_table();
    }
}

/// Zero-ROM `#![no_std]` HC8 unranking (`1,744 B` DP row + `872 B` u64 bootstrap = `~2.6 KiB` stack, zero heap).
#[inline(never)]
pub(crate) fn encode_wots_compact(y: &[u8; N]) -> [u8; WOTS_LEN] {
    let mut row = [0u128; S_LEN];
    {
        let mut r64 = [0u64; S_LEN];
        r64[0] = 1;
        for m in 1..=U64_MAX_M {
            let s_hi = (m * MAX_STEP).min(WOTS_SIGMA);
            let win_lo = (s_hi + 1).saturating_sub(WOTS_W);
            let mut running = 0u64;
            for &val in &r64[win_lo..=s_hi] {
                running = running.checked_add(val).expect("HC8 u64 overflow");
            }
            let mut s = s_hi + 1;
            while s > WOTS_W {
                s -= 1;
                let old_s = r64[s];
                r64[s] = running;
                running = running.checked_sub(old_s).expect("HC8 u64 underflow").checked_add(r64[s - WOTS_W]).expect("HC8 u64 overflow");
            }
            while s > 0 {
                s -= 1;
                let old_s = r64[s];
                r64[s] = running;
                running = running.checked_sub(old_s).expect("HC8 u64 underflow");
            }
        }
        for (dst, &src) in row.iter_mut().zip(&r64) {
            *dst = u128::from(src);
        }
    }
    for m in (U64_MAX_M + 1)..WOTS_LEN {
        let s_hi = (m * MAX_STEP).min(WOTS_SIGMA);
        let win_lo = (s_hi + 1).saturating_sub(WOTS_W);
        let mut running = 0u128;
        for &val in &row[win_lo..=s_hi] {
            running = running.checked_add(val).expect("HC8 u128 overflow");
        }
        let mut s = s_hi + 1;
        while s > WOTS_W {
            s -= 1;
            let old_s = row[s];
            row[s] = running;
            running = running.checked_sub(old_s).expect("HC8 u128 underflow").checked_add(row[s - WOTS_W]).expect("HC8 u128 overflow");
        }
        while s > 0 {
            s -= 1;
            let old_s = row[s];
            row[s] = running;
            running = running.checked_sub(old_s).expect("HC8 u128 underflow");
        }
    }

    let mut digits = [0u8; WOTS_LEN];
    let mut rem = u128::from_le_bytes(*y);
    let mut s_rem = WOTS_SIGMA;

    for (c, dst) in digits.iter_mut().enumerate().take(WOTS_LEN - 1) {
        if s_rem == 0 {
            assert!(rem == 0);
            return digits;
        }
        let m = WOTS_LEN - 1 - c;
        let max_d = MAX_STEP.min(s_rem);
        let mut chosen = None;
        for d in 0..=max_d {
            let cnt = row[s_rem - d];
            if rem < cnt {
                chosen = Some(d);
                break;
            }
            rem -= cnt;
        }
        let d = chosen.expect("HC8 rank within slice bound");
        *dst = u8::try_from(d).unwrap();
        s_rem -= d;
        if m > 1 && s_rem > 0 {
            let mut old_prev = 0u128;
            let low_end = s_rem.min(WOTS_W - 1);
            for slot in &mut row[..=low_end] {
                let cur_m = *slot;
                *slot = cur_m.checked_sub(old_prev).expect("HC8 peel underflow");
                old_prev = cur_m;
            }
            for s in WOTS_W..=s_rem {
                let cur_m = row[s];
                row[s] = cur_m.checked_add(row[s - WOTS_W]).expect("HC8 peel overflow").checked_sub(old_prev).expect("HC8 peel underflow");
                old_prev = cur_m;
            }
        }
    }
    assert!(rem == 0 && s_rem <= MAX_STEP);
    digits[WOTS_LEN - 1] = u8::try_from(s_rem).unwrap();
    digits
}

#[cfg(not(feature = "std"))]
#[inline]
pub(crate) fn encode_wots(y: &[u8; N]) -> [u8; WOTS_LEN] {
    encode_wots_compact(y)
}

/// Deterministically and injectively unrank a 16-byte little-endian target `y` into the Hypercube
/// constant-sum slice `S_{48, 8, 108}` (`v_c in 0..=7`, `sum v_c == 108`) using branchless `2 x 4`
/// forward-streaming prefix-sum lookup (`4` compares/digit).
#[cfg(feature = "std")]
pub(crate) fn encode_wots(y: &[u8; N]) -> [u8; WOTS_LEN] {
    const DIGITS: [u8; WOTS_W] = [0, 1, 2, 3, 4, 5, 6, 7];
    let table = hc8_table();
    let mut v = [0u8; WOTS_LEN];
    let mut r128 = u128::from_le_bytes(*y);

    // Phase 0: c = 0 (m = 47, fixed s_rem = 108): largest d in 0..=5 with row47_prev[d] <= r128.
    let d0 = usize::from(table.row47_prev[1] <= r128)
        + usize::from(table.row47_prev[2] <= r128)
        + usize::from(table.row47_prev[3] <= r128)
        + usize::from(table.row47_prev[4] <= r128)
        + usize::from(table.row47_prev[5] <= r128);
    r128 -= table.row47_prev[d0];
    v[0] = DIGITS[d0];
    let mut s_rem = WOTS_SIGMA - d0;

    // Phase 1: c = 1..=25 (m = 46..=22) in native `u128` via forward-streaming 2x4 search.
    // For m >= 22, `7 * m >= 154 > 108`, so `d_min == 0` unconditionally.
    for (off, dst) in v[1..26].iter_mut().enumerate() {
        if s_rem == 0 {
            assert_eq!(r128, 0);
            return v;
        }
        let band = table.bands_u128[off];
        let hi_idx = usize::from(band.off) + (s_rem - usize::from(band.s_lo));
        let win = &table.psum_u128[hi_idx - WOTS_W..=hi_idx];
        let target = win[WOTS_W] - r128;

        let base = usize::from(win[4] < target) * 4;
        let pos = base + usize::from(win[base + 1] < target) + usize::from(win[base + 2] < target) + usize::from(win[base + 3] < target);
        let j = pos + 1;
        let d = WOTS_W - j;
        r128 = win[j] - target;
        *dst = DIGITS[d];
        s_rem -= d;
    }
    let mut r64 = u64::try_from(r128).unwrap();

    // Phase 2: c = 26..=36 (m = 21..=11) in native `u64` via forward-streaming 2x4 search.
    for (off, dst) in v[26..37].iter_mut().enumerate() {
        if s_rem == 0 {
            assert_eq!(r64, 0);
            return v;
        }
        let m = U64_MAX_M - off;
        let band = table.bands_u64[off];
        let d_min = s_rem.saturating_sub(MAX_STEP * m);
        let hi_idx = usize::from(band.off) + (s_rem - d_min);
        let win = &table.psum_u64[hi_idx - WOTS_W..=hi_idx];
        let target = win[WOTS_W] - r64;

        let base = usize::from(win[4] < target) * 4;
        let pos = base + usize::from(win[base + 1] < target) + usize::from(win[base + 2] < target) + usize::from(win[base + 3] < target);
        let j = pos + 1;
        let d = d_min + (WOTS_W - j);
        r64 = win[j] - target;
        *dst = DIGITS[d];
        s_rem -= d;
    }
    let mut r32 = u32::try_from(r64).unwrap();

    // Phase 3: c = 37..=46 (m = 10..=1) in native `u32` (1.86 KiB L1D-hot table, 16 entries/cache line!).
    for (off, dst) in v[37..47].iter_mut().enumerate() {
        if s_rem == 0 {
            assert_eq!(r32, 0);
            return v;
        }
        let m = U32_MAX_M - off;
        let band = table.bands_u32[off];
        let d_min = s_rem.saturating_sub(MAX_STEP * m);
        let hi_idx = usize::from(band.off) + (s_rem - d_min);
        let win = &table.psum_u32[hi_idx - WOTS_W..=hi_idx];
        let target = win[WOTS_W] - r32;

        let base = usize::from(win[4] < target) * 4;
        let pos = base + usize::from(win[base + 1] < target) + usize::from(win[base + 2] < target) + usize::from(win[base + 3] < target);
        let j = pos + 1;
        let d = d_min + (WOTS_W - j);
        r32 = win[j] - target;
        *dst = DIGITS[d];
        s_rem -= d;
    }

    assert!(r32 == 0 && s_rem <= MAX_STEP);
    v[WOTS_LEN - 1] = DIGITS[s_rem];
    v
}

/// Extract `k = 16` LSB-first 10-bit FORS leaf indices (`0..1024`) from `X[8..28]` (`20` bytes = `4 * 5` bytes).
#[inline]
pub(crate) fn extract_fors_indices(x: &[u8; 32]) -> [u16; FORS_K] {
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

#[cfg(all(test, feature = "std"))]
pub(crate) fn hc8_row47_bytes() -> Vec<u8> {
    let mut out = Vec::with_capacity(S_LEN * N);
    for &val in &hc8_table().row47_full {
        out.extend_from_slice(&val.to_le_bytes());
    }
    out
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;

    #[test]
    fn hc8_table_and_compact_match_full_dp_reference() {
        let table = hc8_table();
        let mut full = vec![vec![0u128; S_LEN]; WOTS_LEN];
        full[0][0] = 1;
        for m in 1..WOTS_LEN {
            for s in 0..S_LEN {
                let mut acc = 0u128;
                for d in 0..=MAX_STEP.min(s) {
                    acc += full[m - 1][s - d];
                }
                full[m][s] = acc;
            }
        }
        assert_eq!(table.row47_full.as_slice(), full[WOTS_LEN - 1].as_slice());

        let encode_ref = |y: &[u8; N]| -> [u8; WOTS_LEN] {
            let mut out = [0u8; WOTS_LEN];
            let mut r = u128::from_le_bytes(*y);
            let mut s_rem = WOTS_SIGMA;
            for (c, dst) in out.iter_mut().enumerate().take(WOTS_LEN - 1) {
                let m = WOTS_LEN - 1 - c;
                let mut d = 0usize;
                while d <= s_rem.min(MAX_STEP) {
                    let cnt = full[m][s_rem - d];
                    if r < cnt {
                        break;
                    }
                    r -= cnt;
                    d += 1;
                }
                *dst = u8::try_from(d).unwrap();
                s_rem -= d;
            }
            out[WOTS_LEN - 1] = u8::try_from(s_rem).unwrap();
            out
        };

        for sample in [
            [0u8; N],
            [0xFFu8; N],
            [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80],
            [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
            [0xAA; N],
            [0x55; N],
        ] {
            let want = encode_ref(&sample);
            assert_eq!(encode_wots(&sample), want);
            assert_eq!(encode_wots_compact(&sample), want);
            let sum: usize = want.iter().map(|&d| usize::from(d)).sum();
            assert_eq!(sum, WOTS_SIGMA);
            assert!(want.iter().all(|&d| d <= WOTS_STEPS));
        }
    }
}
