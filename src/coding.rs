//! Encoding and bit-extraction primitives for `BLINCS-BLAKE3-q40-128-hc16-7-7-7-7-14` (`PID = 0x58`):
//! - Deterministic Hypercube constant-sum Winternitz unranking (`HC16`: `w = 16, len = 36, Sigma = 169`,
//!   `BLINCS_SPEC.pdf` §3.2) using a compact reachable-band 2-tier `u128` / `u64` DP table initialized
//!   once on the heap (`~52 KiB`, zero binary ROM bloat, `< 1 KiB` query stack, zero division).
//! - LSB-first 12-bit FORS index extraction (`k = 15, a = 12`, `BLINCS_SPEC.pdf` §3.1).

use std::sync::OnceLock;

use crate::params::{FORS_A, FORS_K, N, WOTS_LEN, WOTS_SIGMA, WOTS_STEPS, WOTS_W};

const S_LEN: usize = WOTS_SIGMA + 1;
const MAX_STEP: usize = WOTS_STEPS as usize;
// Exact precision tiers verified from T[m, s] bit widths (`BLINCS_SPEC.pdf` §3.2):
// - m in 1..=16:  max T[16, s] < 2^60 < 2^64   -> native `u64` (and T[17, s] < 2^64 narrows r128 -> r64)
// - m in 17..=35: max T[35, s] < 2^126 < 2^128 -> native `u128`
const U64_MIN_M: usize = 1;
const U64_MAX_M: usize = 16;
const U128_MIN_M: usize = 17;
const U128_MAX_M: usize = WOTS_LEN - 1;

const _: () = {
    assert!(N == 16 && WOTS_W == 16 && MAX_STEP == 15 && WOTS_LEN == 36 && WOTS_SIGMA == 169);
    assert!(U128_MAX_M == 35 && S_LEN == 170);
    assert!(FORS_K == 15 && FORS_A == 12 && FORS_K * FORS_A == 180);
};

#[derive(Clone, Copy)]
struct Band {
    off: u16,
    s_lo: u16,
}

#[inline]
const fn row_band(m: usize) -> (usize, usize) {
    let s_lo = WOTS_SIGMA.saturating_sub(MAX_STEP * (WOTS_LEN - m));
    let max_sum = MAX_STEP * m;
    let s_hi = if max_sum < WOTS_SIGMA { max_sum } else { WOTS_SIGMA };
    (s_lo, s_hi)
}

struct Hc16Table {
    /// Compact reachable-band entries for rows `m = 1..=16` (`1,851 * 8 B = ~14.5 KiB`).
    data_u64: Box<[u64]>,
    bands_u64: [Band; U64_MAX_M - U64_MIN_M + 1],
    /// Compact reachable-band entries for rows `m = 17..=35` (`2,361 * 16 B = ~36.9 KiB`).
    data_u128: Box<[u128]>,
    bands_u128: [Band; U128_MAX_M - U128_MIN_M + 1],
    #[cfg(test)]
    row35_full: Box<[u128; S_LEN]>,
}

impl Hc16Table {
    fn build() -> Self {
        let mut data_u64 = Vec::with_capacity(1_851);
        let mut bands_u64 = [Band { off: 0, s_lo: 0 }; U64_MAX_M - U64_MIN_M + 1];
        let mut data_u128 = Vec::with_capacity(2_361);
        let mut bands_u128 = [Band { off: 0, s_lo: 0 }; U128_MAX_M - U128_MIN_M + 1];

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
            let (s_lo, s_hi) = row_band(m);
            if m <= U64_MAX_M {
                bands_u64[m - U64_MIN_M] = Band { off: u16::try_from(data_u64.len()).unwrap(), s_lo: u16::try_from(s_lo).unwrap() };
                for &val in &cur[s_lo..=s_hi] {
                    data_u64.push(u64::try_from(val).expect("T[m<=16, s] fits u64"));
                }
            } else {
                bands_u128[m - U128_MIN_M] = Band { off: u16::try_from(data_u128.len()).unwrap(), s_lo: u16::try_from(s_lo).unwrap() };
                data_u128.extend_from_slice(&cur[s_lo..=s_hi]);
            }
            if m == U128_MIN_M {
                for &val in &cur[s_lo..=s_hi] {
                    assert!(val <= u128::from(u64::MAX), "T[17, s] fits u64");
                }
            }
            if m == U128_MAX_M {
                // Enforce the normative bijection invariant `T[36, 169] = sum_{d=0..15} T[35, 169 - d] >= 2^128`
                // (carry out of 128 bits guarantees every 16-byte target `y in [0, 2^128)` unranks without panic).
                let mut acc = 0u128;
                let mut overflow_hi = 0u32;
                for &cnt in &cur[WOTS_SIGMA - MAX_STEP..=WOTS_SIGMA] {
                    let (sum, carry) = acc.overflowing_add(cnt);
                    acc = sum;
                    overflow_hi += u32::from(carry);
                }
                assert!(overflow_hi > 0, "HC16 invariant T[36, 169] >= 2^128 violated");
            }
            core::mem::swap(&mut prev, &mut cur);
        }

        // `prev` now holds row `m = 35` after final swap.
        #[cfg(test)]
        let row35_full = Box::new(<[u128; S_LEN]>::try_from(prev.as_slice()).unwrap());

        Self {
            data_u64: data_u64.into_boxed_slice(),
            bands_u64,
            data_u128: data_u128.into_boxed_slice(),
            bands_u128,
            #[cfg(test)]
            row35_full,
        }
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
        let band = table.bands_u128[m - U128_MIN_M];
        let max_d = u8::try_from(s_rem.min(MAX_STEP)).unwrap();
        let base = usize::from(band.off) + (s_rem - usize::from(band.s_lo));
        let mut d = 0u8;
        loop {
            assert!(d <= max_d, "HC16 rank within slice bound");
            let cnt = table.data_u128[base - usize::from(d)];
            if r128 < cnt {
                break;
            }
            r128 -= cnt;
            d += 1;
        }
        *dst = d;
        s_rem -= usize::from(d);
    }
    let mut r64 = u64::try_from(r128).unwrap();

    // Phase 2: c = 19..=34 (m = 16..=1) in native `u64`.
    for (off, dst) in v[19..35].iter_mut().enumerate() {
        if s_rem == 0 {
            assert_eq!(r64, 0);
            return v;
        }
        let m = U64_MAX_M - off;
        let band = table.bands_u64[m - U64_MIN_M];
        let max_d = u8::try_from(s_rem.min(MAX_STEP)).unwrap();
        let d_min = u8::try_from(s_rem.saturating_sub(MAX_STEP * m)).unwrap();
        let s_start = s_rem - usize::from(d_min);
        let base = usize::from(band.off) + (s_start - usize::from(band.s_lo));
        let mut d = d_min;
        loop {
            assert!(d <= max_d, "HC16 rank within slice bound");
            let cnt = table.data_u64[base - usize::from(d - d_min)];
            if r64 < cnt {
                break;
            }
            r64 -= cnt;
            d += 1;
        }
        *dst = d;
        s_rem -= usize::from(d);
    }

    // Final digit c = 35 (m = 0): remainder is uniquely determined.
    assert!(r64 == 0 && s_rem <= MAX_STEP);
    v[WOTS_LEN - 1] = u8::try_from(s_rem).unwrap();
    v
}

#[cfg(test)]
pub(crate) fn hc16_row35_bytes() -> Vec<u8> {
    let row = hc16_table().row35_full.as_slice();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_band_table_and_encode_wots_match_full_dp_reference() {
        let table = hc16_table();
        let mut full = vec![vec![0u128; S_LEN]; WOTS_LEN];
        full[0][0] = 1;
        for m in 1..=U128_MAX_M {
            for s in 0..S_LEN {
                let mut acc = 0u128;
                for d in 0..=MAX_STEP.min(s) {
                    acc += full[m - 1][s - d];
                }
                full[m][s] = acc;
            }
            let (s_lo, s_hi) = row_band(m);
            if m <= U64_MAX_M {
                let b = table.bands_u64[m - U64_MIN_M];
                assert_eq!(usize::from(b.s_lo), s_lo);
                for (off, &want) in full[m][s_lo..=s_hi].iter().enumerate() {
                    assert_eq!(u128::from(table.data_u64[usize::from(b.off) + off]), want);
                }
            } else {
                let b = table.bands_u128[m - U128_MIN_M];
                assert_eq!(usize::from(b.s_lo), s_lo);
                for (off, &want) in full[m][s_lo..=s_hi].iter().enumerate() {
                    assert_eq!(table.data_u128[usize::from(b.off) + off], want);
                }
            }
        }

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
            assert_eq!(r, 0);
            out[WOTS_LEN - 1] = u8::try_from(s_rem).unwrap();
            out
        };

        let mut targets = vec![[0u8; N], [0xFFu8; N], [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]];
        for k in 0u64..64 {
            let lo = k.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let hi = (k ^ 0x5555).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            let mut t = [0u8; N];
            t[..8].copy_from_slice(&lo.to_le_bytes());
            t[8..].copy_from_slice(&hi.to_le_bytes());
            targets.push(t);
        }
        for y in &targets {
            let got = encode_wots(y);
            let want = encode_ref(y);
            assert_eq!(got, want);
            assert_eq!(got.iter().map(|&d| usize::from(d)).sum::<usize>(), WOTS_SIGMA);
        }
    }

    #[test]
    fn domain_prefix12_matches_domain_header_for_all_tags() {
        use crate::params::{DomainTag, domain_header, domain_prefix12};
        for tag in [DomainTag::Node, DomainTag::WotsOtkNode, DomainTag::ChainStep, DomainTag::HCommitNode, DomainTag::ForsLeaf] {
            for (layer, aux, idx, u) in [(0u8, 0u8, 0u64, 0u32), (3, 11, 0x1234_5678_9abc_def0, 42), (0xFF, 15, u64::MAX, u32::MAX)] {
                let hdr = domain_header(tag, layer, aux, idx, u);
                let mut pfx = domain_prefix12(tag, layer, 0, idx);
                pfx[3] = aux;
                assert_eq!(&hdr[..12], &pfx[..]);
                assert_eq!(&hdr[12..16], &u.to_le_bytes());
            }
        }
    }
}
