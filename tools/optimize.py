#!/usr/bin/env python3
"""Exact parameter, wire-layout, HC16 constant-sum slice, and compression-count checker for
BLINCS-128-0x58 (BLINCS-BLAKE3-q40-128-hc16-7-7-7-7-14, PID = 0x58) (`BLINCS_SPEC.pdf` §§1–4).

Usage:
    python3 tools/optimize.py --check
"""

import argparse
import math
import sys

N = 16
SALT_LEN = 32
FORS_K = 15
FORS_A = 12
FORS_T = 1 << FORS_A
HT_HEIGHTS = (7, 7, 7, 7, 14)
WOTS_W = 16
WOTS_STEPS = 15
WOTS_LEN = 36
WOTS_PAIRS = 18
WOTS_SIGMA = 169


def c_msg(m):
    """Exact BLAKE3 compression count for an m-byte raw message (`BLINCS_SPEC.pdf` §2)."""
    if m == 0:
        return 1
    return math.ceil(m / 64) + math.ceil(m / 1024) - 1


def hc16_slice_size(length, base, sigma):
    t = [0] * (sigma + 1)
    t[0] = 1
    for _ in range(length):
        running = 0
        nxt = [0] * (sigma + 1)
        for s in range(sigma + 1):
            running += t[s]
            if s >= base:
                running -= t[s - base]
            nxt[s] = running
        t = nxt
    return t[sigma]


def run_check():
    # 1. Exact wire layout (`BLINCS_SPEC.pdf` §4.2: 6,720 bytes, zero padding bits, 64-byte multiple).
    fors_bytes = FORS_K * (N + FORS_A * N)
    low_ht_bytes = 4 * (WOTS_LEN + 7) * N
    top_ht_bytes = (WOTS_LEN + 14) * N
    sig_bytes = SALT_LEN + N + fors_bytes + low_ht_bytes + top_ht_bytes
    if (fors_bytes, low_ht_bytes, top_ht_bytes, sig_bytes) != (3120, 2752, 800, 6720):
        raise RuntimeError(f"wire layout mismatch: {(fors_bytes, low_ht_bytes, top_ht_bytes, sig_bytes)}")

    # 2. Exact HC16 slice cardinality (`BLINCS_SPEC.pdf` §3.2: T[36, 169] > 2^128, minimal Sigma).
    t36_169 = hc16_slice_size(WOTS_LEN, WOTS_W, WOTS_SIGMA)
    t36_168 = hc16_slice_size(WOTS_LEN, WOTS_W, WOTS_SIGMA - 1)
    if t36_169 != 351_094_431_949_340_104_254_875_397_079_246_121_088:
        raise RuntimeError(f"unexpected T[36, 169] = {t36_169}")
    if not (t36_168 < (1 << 128) < t36_169):
        raise RuntimeError("Sigma=169 minimality check failed")

    # 3. Exact zero-variance BLAKE3 compression counts (`BLINCS_SPEC.pdf` §4.4).
    per_wots_leaf = WOTS_PAIRS + WOTS_LEN * WOTS_STEPS + (WOTS_LEN - 1)  # 18 + 540 + 35 = 593
    assert per_wots_leaf == 593
    keygen_comps = (1 << 14) * per_wots_leaf + ((1 << 14) - 1)
    if keygen_comps != 9_732_095:
        raise RuntimeError(f"KeyGen compression count mismatch: {keygen_comps}")

    fors_sign_comps = (FORS_K * FORS_T) // 2 + (FORS_K * FORS_T) + FORS_K * (FORS_T - 1) + 15
    if fors_sign_comps != 153_600:
        raise RuntimeError(f"FORS build+commit count mismatch: {fors_sign_comps}")

    low_subtree_comps = 128 * per_wots_leaf + 127
    if low_subtree_comps != 76_031:
        raise RuntimeError(f"lower subtree count mismatch: {low_subtree_comps}")

    verify_base = 2 + 1 + FORS_K * (1 + FORS_A) + 15 + 5 * WOTS_SIGMA + 5 * (WOTS_LEN - 1) + sum(HT_HEIGHTS)
    if verify_base != 1_275:
        raise RuntimeError(f"Verify base count mismatch: {verify_base}")

    # Sign (cached, 0-64 B, c_M = 1):
    # preamble(6 + 2*c_M) + FORS(153,600) + 4*low(304,124) + L4 active(18 + 540 - 169 = 389) + L4 sib0(593) = 458,712 + 2*c_M
    sign_base = 6 + fors_sign_comps + 4 * low_subtree_comps + (WOTS_PAIRS + WOTS_LEN * WOTS_STEPS - WOTS_SIGMA) + per_wots_leaf
    if sign_base != 458_712:
        raise RuntimeError(f"Sign base count mismatch: {sign_base}")

    if (c_msg(0), c_msg(64), c_msg(1024), c_msg(4096)) != (1, 1, 16, 67):
        raise RuntimeError("c(m) mismatch")

    sign_64 = sign_base + 2 * c_msg(64)
    sign_ver_64 = sign_base + verify_base + 3 * c_msg(64)
    verify_64 = verify_base + c_msg(64)
    if (sign_64, sign_ver_64, verify_64) != (458_714, 459_990, 1_276):
        raise RuntimeError(f"64 B exact count mismatch: {(sign_64, sign_ver_64, verify_64)}")

    # 4. Exact layer-4 internal cache size: 16,383 * 16 = 262,128 bytes.
    cache_bytes = ((1 << 14) - 1) * N
    if cache_bytes != 262_128:
        raise RuntimeError(f"cache_bytes mismatch: {cache_bytes}")

    print(
        f"optimize.py --check PASSED: BLINCS-BLAKE3-q40-128-hc16-7-7-7-7-14 (PID=0x58, {sig_bytes} B, cache={cache_bytes} B); "
        f"V={WOTS_SIGMA} exact; KeyGen={keygen_comps:,}; Sign(64B)={sign_64:,} (cache+ver {sign_ver_64:,}); Verify(64B)={verify_64:,} exact."
    )


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--check", action="store_true", help="verify exact BLINCS-128-0x58 parameters and compression counts")
    args = p.parse_args()
    if not args.check:
        p.print_help()
        return 2
    run_check()
    return 0


if __name__ == "__main__":
    sys.exit(main())
