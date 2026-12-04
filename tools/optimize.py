#!/usr/bin/env python3
"""Exact parameter, wire-layout, Winternitz expectation, and compression-count checker for
BLINCS-144 (BLINCS-BLAKE3-q40-160-w32-7-7-7-7-14, PID = 0x57) (`BLINCS144_SPEC.pdf` §§1–4).

Usage:
    python3 tools/optimize.py --check
"""

import argparse
import fractions
import math
import sys

N = 20
SALT_LEN = 32
FORS_K = 17
FORS_A = 12
FORS_T = 1 << FORS_A
HT_HEIGHTS = (7, 7, 7, 7, 14)
WOTS_W = 32
WOTS_STEPS = 31
WOTS_LEN1 = 32
WOTS_LEN2 = 2
WOTS_LEN = WOTS_LEN1 + WOTS_LEN2


def c_msg(m):
    """Exact BLAKE3 compression count for an m-byte raw message (`BLINCS144_SPEC.pdf` §2)."""
    if m == 0:
        return 1
    return math.ceil(m / 64) + math.ceil(m / 1024) - 1


def exact_expected_verify_steps():
    """Exact rational E[V] = 33,697 / 64 = 526.515625 for uniform 160-bit target y (`BLINCS144_SPEC.pdf` §3.2)."""
    # Exact DP over digit sum s = sum_{c=0..31} (31 - v_c): all 32 digits are uniform in {0..31}.
    counts = {0: 1}
    for _ in range(32):
        nxt = {}
        for s, cnt in counts.items():
            for d in range(32):
                nxt[s + d] = nxt.get(s + d, 0) + cnt
        counts = nxt

    total = sum(counts.values())
    assert total == (1 << 160)
    assert min(counts) == 0 and max(counts) == 992
    weighted_v = sum(cnt * (992 - 31 * (s // 32)) for s, cnt in counts.items())
    return fractions.Fraction(weighted_v, total)


def run_check():
    # 1. Exact wire layout (`BLINCS144_SPEC.pdf` §4.2: 8,712 bytes, zero padding bits).
    fors_bytes = FORS_K * (N + FORS_A * N)
    low_ht_bytes = 4 * (WOTS_LEN + 7) * N
    top_ht_bytes = (WOTS_LEN + 14) * N
    sig_bytes = SALT_LEN + N + fors_bytes + low_ht_bytes + top_ht_bytes
    if (fors_bytes, low_ht_bytes, top_ht_bytes, sig_bytes) != (4420, 3280, 960, 8712):
        raise RuntimeError(f"wire layout mismatch: {(fors_bytes, low_ht_bytes, top_ht_bytes, sig_bytes)}")

    # 2. Exact Winternitz step distribution (`BLINCS144_SPEC.pdf` §3.2: E[V] = 33,697 / 64 = 526.515625).
    ev = exact_expected_verify_steps()
    if ev != fractions.Fraction(33697, 64):
        raise RuntimeError(f"unexpected E[V] = {ev}")

    # 3. Exact BLAKE3 compression counts (`BLINCS144_SPEC.pdf` §4.4).
    per_wots_leaf = 17 + 34 * 31 + 33  # 1,104
    keygen_comps = (1 << 14) * per_wots_leaf + ((1 << 14) - 1)
    if keygen_comps != 18_104_319:
        raise RuntimeError(f"KeyGen compression count mismatch: {keygen_comps}")

    fors_sign_comps = (FORS_K * FORS_T) // 2 + (FORS_K * FORS_T) + FORS_K * (FORS_T - 1) + 17
    if fors_sign_comps != 174_080:
        raise RuntimeError(f"FORS build+commit count mismatch: {fors_sign_comps}")

    low_subtree_comps = 128 * per_wots_leaf + 127
    if low_subtree_comps != 141_439:
        raise RuntimeError(f"lower subtree count mismatch: {low_subtree_comps}")

    # Verify fixed: KDF_VK(1) + KDF_MSG(2) + H_SUBSET(1) + FORS(17*(1+12) = 221) + H_COMMIT(17) + 5*33(165) + HT_NODE(42) = 449
    verify_fixed = 1 + 2 + 1 + FORS_K * (1 + FORS_A) + 17 + 5 * 33 + sum(HT_HEIGHTS)
    if verify_fixed != 449:
        raise RuntimeError(f"Verify fixed count mismatch: {verify_fixed}")

    # Sign (cache, without self-verify): preamble(7) + FORS(174,080) + 4*low(565,756) + L4 active PRF+chains(17 + 1054 - V_4) + L4 sib0(1,104) = 742,018 - V_4
    sign_cache_fixed = 7 + fors_sign_comps + 4 * low_subtree_comps + 17 + 1054 + per_wots_leaf
    if sign_cache_fixed != 742_018:
        raise RuntimeError(f"Sign (cache) fixed count mismatch: {sign_cache_fixed}")

    # Sign (cache + self-verify; V_4 cancels cleanly): sign_cache_fixed + verify_fixed = 742,467
    sign_ver_fixed = sign_cache_fixed + verify_fixed
    if sign_ver_fixed != 742_467:
        raise RuntimeError(f"Sign (cache+ver) fixed count mismatch: {sign_ver_fixed}")

    # Verify table entries for 0/64 B (c_M = 1), 1 KiB (c_M = 16), 4 KiB (c_M = 67).
    if (c_msg(0), c_msg(64), c_msg(1024), c_msg(4096)) != (1, 1, 16, 67):
        raise RuntimeError("c(m) mismatch")
    sign_min_64 = sign_ver_fixed + 3 * c_msg(64) + 4 * 31
    sign_max_64 = sign_ver_fixed + 3 * c_msg(64) + 4 * 992
    verify_min_64 = verify_fixed + c_msg(64) + 5 * 31
    verify_max_64 = verify_fixed + c_msg(64) + 5 * 992
    if (sign_min_64, sign_max_64) != (742_594, 746_438):
        raise RuntimeError(f"Sign (cache+ver) 64 B min/max mismatch: {(sign_min_64, sign_max_64)}")
    if (verify_min_64, verify_max_64) != (605, 5410):
        raise RuntimeError(f"Verify 64 B min/max mismatch: {(verify_min_64, verify_max_64)}")

    # 4. Exact layer-4 internal cache size: 16,383 * 20 = 327,660 bytes.
    cache_bytes = ((1 << 14) - 1) * N
    if cache_bytes != 327_660:
        raise RuntimeError(f"cache_bytes mismatch: {cache_bytes}")

    sign_mean_64 = float(sign_ver_fixed + 3 + 4 * ev)
    verify_mean_64 = float(verify_fixed + 1 + 5 * ev)
    print(
        f"optimize.py --check PASSED: BLINCS-BLAKE3-q40-160-w32-7-7-7-7-14 (PID=0x57, {sig_bytes} B, cache={cache_bytes} B); "
        f"E[V]={ev} ({float(ev):.6f}); KeyGen={keygen_comps:,}; Sign(64B)={sign_min_64:,}/{sign_mean_64:,.1f}/{sign_max_64:,}; "
        f"Verify(64B)={verify_min_64:,}/{verify_mean_64:,.1f}/{verify_max_64:,}."
    )


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="verify exact BLINCS144_SPEC.pdf parameters, wire layout, E[V], and compression counts")
    args = ap.parse_args()
    if not args.check:
        ap.print_help()
        return 2
    run_check()
    return 0


if __name__ == "__main__":
    sys.exit(main())
