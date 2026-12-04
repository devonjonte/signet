//! Zero-table encoding and bit-extraction primitives for `BLINCS-BLAKE3-q40-160-w32-7-7-7-7-14`:
//! - Base-32 Winternitz encoding (`w = 32, len1 = 32, len2 = 2, len = 34`, `BLINCS144_SPEC.pdf` §3.2).
//! - LSB-first 12-bit FORS index extraction (`k = 17, a = 12`, `BLINCS144_SPEC.pdf` §3.1).

use crate::params::{FORS_A, FORS_K, N, WOTS_LEN, WOTS_LEN1, WOTS_STEPS};

const _: () = {
    assert!(N == 20 && WOTS_LEN1 == 32 && WOTS_LEN == 34 && WOTS_STEPS == 31);
    assert!(FORS_K == 17 && FORS_A == 12 && FORS_K * FORS_A == 204);
};

/// Encode a 20-byte target `y` as 34 base-32 Winternitz digits `(v_0, ..., v_33)` (`BLINCS144_SPEC.pdf` §3.2):
/// - `v_0..v_31`: consecutive 5-bit LSB-first chunks of little-endian 160-bit `Y` (`32 * 5 = 160` bits exact),
/// - `s = sum_{c=0..=31} (31 - v_c) in [0, 992]`,
/// - `v_32 = s mod 32`, `v_33 = floor(s / 32) in [0, 31]`.
///
/// Signing releases `z_{31 - v_c}`; verification advances each chain by `v_c` steps from `31 - v_c`.
#[inline]
pub(crate) fn encode_wots(y: &[u8; N]) -> [u8; WOTS_LEN] {
    let mut v = [0u8; WOTS_LEN];
    let mut checksum = 0u32;
    // Every 5 bytes (40 bits) yields 8 exact 5-bit digits: 4 chunks * 5 bytes = 20 bytes = 32 digits.
    for chunk_idx in 0..4usize {
        let base = chunk_idx * 5;
        let word = u64::from_le_bytes([y[base], y[base + 1], y[base + 2], y[base + 3], y[base + 4], 0, 0, 0]);
        for j in 0..8usize {
            let digit = u8::try_from((word >> (5 * j)) & 31).unwrap();
            v[chunk_idx * 8 + j] = digit;
            checksum += u32::from(WOTS_STEPS - digit);
        }
    }
    v[32] = u8::try_from(checksum & 31).unwrap();
    v[33] = u8::try_from(checksum >> 5).unwrap();
    v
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
