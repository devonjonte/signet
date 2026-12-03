//! Zero-table encoding and bit-extraction primitives for `BLINCS-BLAKE3-q40-7-7-7-7-14`:
//! - Base-64 Winternitz encoding (`w = 64, len1 = 22, len2 = 2, len = 24`, `BLINCS_SPEC.pdf` §3.2).
//! - LSB-first 12-bit FORS index extraction (`k = 15, a = 12`, `BLINCS_SPEC.pdf` §3.1).

use crate::params::{FORS_A, FORS_K, N, WOTS_LEN, WOTS_LEN1, WOTS_STEPS};

const _: () = {
    assert!(N == 16 && WOTS_LEN1 == 22 && WOTS_LEN == 24 && WOTS_STEPS == 63);
    assert!(FORS_K == 15 && FORS_A == 12 && FORS_K * FORS_A == 180);
};

/// Encode a 16-byte target `y` as 24 base-64 Winternitz digits `(v_0, ..., v_23)` (`BLINCS_SPEC.pdf` §3.2):
/// - `v_0..v_21`: consecutive 6-bit LSB-first chunks of little-endian 128-bit `Y` (`v_21 in 0..=3`),
/// - `s = sum_{c=0..=21} (63 - v_c) in [60, 1386]`,
/// - `v_22 = s mod 64`, `v_23 = floor(s / 64) in [0, 21]`.
///
/// Signing releases `z_{63 - v_c}`; verification advances each chain by `v_c` steps from `63 - v_c`.
#[inline]
pub(crate) fn encode_wots(y: &[u8; N]) -> [u8; WOTS_LEN] {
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

/// Extract `k = 15` 12-bit FORS leaf indices `(x_0, ..., x_14)` in `[0, 4096)` from the first
/// `180` LSB-first bits (`23` bytes, top 4 bits of byte 22 unused) of `x = H_SUBSET(...)`.
#[inline]
pub(crate) fn extract_fors_indices(x: &[u8; 32]) -> [u16; FORS_K] {
    let mut out = [0u16; FORS_K];
    // Every pair of 12-bit indices occupies 3 bytes exactly (24 bits): 15 indices = 7 pairs + 1 odd.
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
