#!/usr/bin/env python3
"""Exact parameter, wire-layout, Winternitz expectation, and compression-count checker for
BLINCS-BLAKE3-q40-7-7-7-7-14 (PID = 0x56) (`BLINCS_SPEC.pdf` §§1–5).

Usage:
    python3 tools/optimize.py --check
"""

import argparse
import fractions
import math
import sys

N = 16
SALT_LEN = 32
FORS_K = 15
FORS_A = 12
FORS_T = 1 << FORS_A
HT_HEIGHTS = (7, 7, 7, 7, 14)
WOTS_W = 64
WOTS_STEPS = 63
WOTS_LEN1 = 22
WOTS_LEN2 = 2
WOTS_LEN = WOTS_LEN1 + WOTS_LEN2


def c_msg(m):
    """Exact BLAKE3 compression count for an m-byte raw message (`BLINCS_SPEC.pdf` §2)."""
    if m == 0:
        return 1
    return math.ceil(m / 64) + math.ceil(m / 1024) - 1


def exact_expected_verify_steps():
    """Exact rational E[V] = 90,279 / 128 for uniform 128-bit target y (`BLINCS_SPEC.pdf` §3.2)."""
    # Exact DP over digit sum s = sum_{c=0..21} (63 - v_c):
    # v_0..v_20 are uniform in {0..63} (each 63 - v_c uniform in {0..63});
    # v_21 is uniform in {0..3} (63 - v_21 uniform in {60..63}).
    counts = {0: 1}
    for _ in range(21):
        nxt = {}
        for s, cnt in counts.items():
            for d in range(64):
                nxt[s + d] = nxt.get(s + d, 0) + cnt
        counts = nxt
    nxt = {}
    for s, cnt in counts.items():
        for d in range(60, 64):
            nxt[s + d] = nxt.get(s + d, 0) + cnt
    counts = nxt

    total = sum(counts.values())
    assert total == (1 << 128)
    assert min(counts) == 60 and max(counts) == 1386
    weighted_v = sum(cnt * (1386 - 63 * (s // 64)) for s, cnt in counts.items())
    return fractions.Fraction(weighted_v, total)


def run_check():
    # 1. Exact wire layout (`BLINCS_SPEC.pdf` §4.2: 5,760 bytes, zero padding bits).
    fors_bytes = FORS_K * (N + FORS_A * N)
    low_ht_bytes = 4 * (WOTS_LEN + 7) * N
    top_ht_bytes = (WOTS_LEN + 14) * N
    sig_bytes = SALT_LEN + N + fors_bytes + low_ht_bytes + top_ht_bytes
    if (fors_bytes, low_ht_bytes, top_ht_bytes, sig_bytes) != (3120, 1984, 608, 5760):
        raise RuntimeError(f"wire layout mismatch: {(fors_bytes, low_ht_bytes, top_ht_bytes, sig_bytes)}")

    # 2. Exact Winternitz step distribution (`BLINCS_SPEC.pdf` §3.2: E[V] = 90,279 / 128 = 705.3046875).
    ev = exact_expected_verify_steps()
    if ev != fractions.Fraction(90279, 128):
        raise RuntimeError(f"unexpected E[V] = {ev}")

    # 3. Exact BLAKE3 compression counts (`BLINCS_SPEC.pdf` §4.3).
    per_wots_leaf = 12 + 24 * 63 + 23  # 1,547
    keygen_comps = (1 << 14) * per_wots_leaf + ((1 << 14) - 1)
    if keygen_comps != 25_362_431:
        raise RuntimeError(f"KeyGen compression count mismatch: {keygen_comps}")

    fors_sign_comps = (FORS_K * FORS_T) // 2 + (FORS_K * FORS_T) + FORS_K * (FORS_T - 1) + 15
    if fors_sign_comps != 153_600:
        raise RuntimeError(f"FORS build+commit count mismatch: {fors_sign_comps}")

    low_subtree_comps = 128 * per_wots_leaf + 127
    if low_subtree_comps != 198_143:
        raise RuntimeError(f"lower subtree count mismatch: {low_subtree_comps}")

    verify_fixed = 2 + 1 + FORS_K * (1 + FORS_A) + 15 + 5 * 23 + sum(HT_HEIGHTS)
    if verify_fixed != 370:
        raise RuntimeError(f"Verify fixed count mismatch: {verify_fixed}")

    # Sign fixed base (with 256 KiB internal cache + full self-verify; V_4 cancels cleanly):
    # preamble(6) + FORS(153,600) + 4*low(792,572) + L4 active PRF+chains(12 + 1512 - V_4) + L4 sib0(1,547) + verify_fixed(370)
    sign_fixed = 6 + fors_sign_comps + 4 * low_subtree_comps + 12 + 1512 + per_wots_leaf + verify_fixed
    if sign_fixed != 949_619:
        raise RuntimeError(f"Sign fixed count mismatch: {sign_fixed}")

    # Verify table entries for 0/64 B (c_M = 1), 1 KiB (c_M = 16), 4 KiB (c_M = 67).
    if (c_msg(0), c_msg(64), c_msg(1024), c_msg(4096)) != (1, 1, 16, 67):
        raise RuntimeError("c(m) mismatch")
    sign_min_64 = sign_fixed + 3 * c_msg(64) + 4 * 63
    sign_max_64 = sign_fixed + 3 * c_msg(64) + 4 * 1386
    verify_min_64 = verify_fixed + c_msg(64) + 5 * 63
    verify_max_64 = verify_fixed + c_msg(64) + 5 * 1386
    if (sign_min_64, sign_max_64) != (949_874, 955_166):
        raise RuntimeError(f"Sign 64 B min/max mismatch: {(sign_min_64, sign_max_64)}")
    if (verify_min_64, verify_max_64) != (686, 7301):
        raise RuntimeError(f"Verify 64 B min/max mismatch: {(verify_min_64, verify_max_64)}")

    # 4. Exact layer-4 internal cache size: 16,383 * 16 = 262,128 bytes.
    cache_bytes = ((1 << 14) - 1) * N
    if cache_bytes != 262_128:
        raise RuntimeError(f"cache_bytes mismatch: {cache_bytes}")

    sign_mean_64 = float(sign_fixed + 3 + 4 * ev)
    verify_mean_64 = float(verify_fixed + 1 + 5 * ev)
    print(
        f"optimize.py --check PASSED: BLINCS-BLAKE3-q40-7-7-7-7-14 (PID=0x56, {sig_bytes} B, cache={cache_bytes} B); "
        f"E[V]={ev} ({float(ev):.7f}); KeyGen={keygen_comps:,}; Sign(64B)={sign_min_64:,}/{sign_mean_64:,.1f}/{sign_max_64:,}; "
        f"Verify(64B)={verify_min_64:,}/{verify_mean_64:,.1f}/{verify_max_64:,}."
    )


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="verify exact BLINCS_SPEC.pdf parameters, wire layout, E[V], and compression counts")
    args = ap.parse_args()
    if not args.check:
        ap.print_help()
        return 2
    run_check()
    return 0


if __name__ == "__main__":
    sys.exit(main())
