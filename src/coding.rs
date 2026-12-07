//! Zero-table `WOTS+C` (`w = 4, L = 64, σ = 68`) and `H_SUBSET` (`gf = 14`) codecs
//! for `BLINCS-128` (`PID = 0x60`).
//!
//! Both grinding functions mandate selecting the **normative smallest valid counter >= 0**
//! (even when scanning in wide SIMD batches) to preserve upper-layer WOTS safety and
//! deterministic reproducibility across implementations.

use crate::engine::HashEngine;
use crate::params::{
    CTR_W_LIMIT, FORS_K, FORS_MASK, GRIND_F_MASK, HYPER_MASK, N, WOTS_LEN, WOTS_SIGMA, t_h_subset, t_h_wots,
};

/// Decoded `H_SUBSET` challenge: 31-bit hypertree/FORS index `j` and `k = 16` 9-bit FORS leaf indices.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SubsetChallenge {
    pub(crate) j: u32,
    pub(crate) fors_idx: [u16; FORS_K],
}

/// Branchless exact sum of all 64 base-4 (2-bit) digits in a 16-byte `H_WOTS` digest:
/// for every 2-bit digit `d = 2*b1 + b0`, `popcnt(d) + popcnt(d & 2) == d`.
#[inline]
pub(crate) fn wots_digit_sum(hash16: &[u8; N]) -> u16 {
    let lo = u64::from_le_bytes([
        hash16[0], hash16[1], hash16[2], hash16[3], hash16[4], hash16[5], hash16[6], hash16[7],
    ]);
    let hi = u64::from_le_bytes([
        hash16[8], hash16[9], hash16[10], hash16[11], hash16[12], hash16[13], hash16[14], hash16[15],
    ]);
    let sum = lo.count_ones()
        + hi.count_ones()
        + (lo & 0xAAAA_AAAA_AAAA_AAAA).count_ones()
        + (hi & 0xAAAA_AAAA_AAAA_AAAA).count_ones();
    u16::try_from(sum).expect("sum of 64 base-4 digits <= 192")
}

/// Unpack 64 base-4 digits (`0..=3`) from a 16-byte `H_WOTS` digest and return `(digits, sum)`.
#[inline]
pub(crate) fn decode_wots_digits(hash16: &[u8; N]) -> ([u8; WOTS_LEN], u16) {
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

/// Parse `H_SUBSET` output (`32 B`) if the 14-bit grinding predicate `le16(x0[4..6]) & 0x3FFF == 0` holds.
#[inline]
pub(crate) fn parse_subset(x0: &[u8; 32]) -> Option<SubsetChallenge> {
    let gf = u16::from_le_bytes([x0[4], x0[5]]) & GRIND_F_MASK;
    if gf != 0 {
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
    Some(SubsetChallenge { j, fors_idx })
}

/// Find the **normative smallest** `ctr_f >= 0` satisfying `H_SUBSET`'s 14-bit grinding predicate.
pub(crate) fn find_subset_counter(kv_engine: &HashEngine, mu: &[u8; 32]) -> (u32, SubsetChallenge) {
    #[cfg(feature = "std")]
    {
        // Zero-store early-exit wide SIMD search: `le16(x0[4..6]) & 0x3FFF == 0`
        // is exact on `(w0 & 0) == 0 && (w1 & GRIND_F_MASK) == 0`.
        const CHUNK: u64 = 1 << 20;
        let mut base: u64 = 0;
        while base <= u64::from(u32::MAX) {
            let rem = (u64::from(u32::MAX) - base) + 1;
            let take = u32::try_from(rem.min(CHUNK)).expect("take <= 2^20");
            let base_u32 = u32::try_from(base).expect("base <= u32::MAX");
            if let Some(off) = kv_engine.find_counter_range_at(mu, t_h_subset(base_u32), take, 0, u32::from(GRIND_F_MASK)) {
                let ctr_f = base_u32 + off;
                let digest = kv_engine.compress_at(mu, t_h_subset(ctr_f));
                let ch = parse_subset(&digest).expect("find_counter_range_at matched GRIND_F_MASK");
                return (ctr_f, ch);
            }
            base += u64::from(take);
        }
        unreachable!("H_SUBSET grinding exhausted all 2^32 counters")
    }

    #[cfg(not(feature = "std"))]
    {
        const BATCH: usize = 16;
        let mut out = [[0u8; 32]; BATCH];
        let mut base: u64 = 0;
        while base <= u64::from(u32::MAX) {
            let rem = (u64::from(u32::MAX) - base) + 1;
            let take = usize::try_from(rem.min(BATCH as u64)).expect("take <= BATCH");
            let base_u32 = u32::try_from(base).expect("base <= u32::MAX");
            kv_engine.compress_counter_range(mu, t_h_subset(base_u32), &mut out[..take]);
            for (i, digest) in out[..take].iter().enumerate() {
                if let Some(ch) = parse_subset(digest) {
                    let ctr_f = base_u32 + u32::try_from(i).expect("i < BATCH");
                    return (ctr_f, ch);
                }
            }
            base += take as u64;
        }
        unreachable!("H_SUBSET grinding exhausted all 2^32 counters")
    }
}

/// Find the **normative smallest** `ctr_w < 2^21` whose `H_WOTS` digest sums to `WOTS_SIGMA = 68`.
pub(crate) fn find_wots_counter(pub_engine: &HashEngine, layer: u8, gi: u32, val: &[u8; N]) -> (u32, [u8; WOTS_LEN]) {
    // 144 = lcm(18, 16, 8, 4): exact 8x18 on SME2 hybrid, 4x32+1x16 on AVX-512, 18x8 on AVX2 (2.25 KiB L1D-hot).
    #[cfg(feature = "std")]
    const BATCH_U32: u32 = 144;
    #[cfg(not(feature = "std"))]
    const BATCH_U32: u32 = 16;
    const BATCH: usize = BATCH_U32 as usize;

    let mut out = [[0u8; N]; BATCH];
    let mut base: u32 = 0;
    while base < CTR_W_LIMIT {
        let take = usize::try_from((CTR_W_LIMIT - base).min(BATCH_U32)).expect("take <= BATCH");
        pub_engine.compress_counter_range_n(val, t_h_wots(layer, gi, base), &mut out[..take]);
        for (i, digest) in out[..take].iter().enumerate() {
            if wots_digit_sum(digest) == WOTS_SIGMA {
                let ctr_w = base + u32::try_from(i).expect("i < BATCH");
                let (digits, sum) = decode_wots_digits(digest);
                assert_eq!(sum, WOTS_SIGMA);
                return (ctr_w, digits);
            }
        }
        base += u32::try_from(take).expect("take <= BATCH");
    }
    unreachable!("WOTS+C grinding exhausted all 2^21 canonical counters")
}
