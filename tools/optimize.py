#!/usr/bin/env python3
"""Exact parameter, wire-layout, HC8 constant-sum slice, and compression-count checker for
BLINCS-128 (BLINCS-BLAKE3-q1e10-128-hc8-f16a10-soa-t3-7-7-7-14, PID = 0x5F) (SPEC.md §§1–5).

Usage:
    python3 tools/optimize.py --check
"""

import argparse
import math
import sys

N = 16
SALT_LEN = 32
FORS_K = 16
FORS_A = 10
FORS_T = 1 << FORS_A
HT_HEIGHTS = (7, 7, 7, 14)
WOTS_W = 8
WOTS_STEPS = 7
WOTS_LEN = 48
WOTS_PAIRS = 24
WOTS_SIGMA = 108
WOTS_OTK_3ARY_COMPS = 24  # 48 -> 16 (16) -> 6 (5 + prom) -> 2 (2) -> 1 (1)
H_COMMIT_3ARY_COMPS = 8   # 16 -> 6 (5 + prom) -> 2 (2) -> 1 (1)


def c_msg(m):
    """Exact BLAKE3 compression count for an m-byte raw message (SPEC.md §3)."""
    if m == 0:
        return 1
    return math.ceil(m / 64) + math.ceil(m / 1024) - 1


def hc_slice_size(length, base, sigma):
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


def fold3_comps(n):
    cur = n
    total = 0
    while cur > 2:
        triples = cur // 3
        total += triples
        cur = triples + (cur - 3 * triples)
    assert cur == 2
    return total + 1


def run_check():
    # 1. Exact salt-first section-grouped wire layout (SPEC.md §5.2: 6,480 B, zero padding bits).
    fors_bytes = (1 + FORS_A) * FORS_K * N
    wots_bytes = len(HT_HEIGHTS) * WOTS_LEN * N
    ht_sibs_bytes = sum(HT_HEIGHTS) * N
    sig_bytes = SALT_LEN + fors_bytes + wots_bytes + ht_sibs_bytes
    if (fors_bytes, wots_bytes, ht_sibs_bytes, sig_bytes) != (2816, 3072, 560, 6480):
        raise RuntimeError(f"wire layout mismatch: {(fors_bytes, wots_bytes, ht_sibs_bytes, sig_bytes)}")

    # 2. Exact HC8 slice cardinality (T[48, 108] > 2^128, minimal Sigma; T[47, 108] < 2^127 < 2^128).
    t48_108 = hc_slice_size(WOTS_LEN, WOTS_W, WOTS_SIGMA)
    t48_107 = hc_slice_size(WOTS_LEN, WOTS_W, WOTS_SIGMA - 1)
    t47_108 = hc_slice_size(WOTS_LEN - 1, WOTS_W, WOTS_SIGMA)
    if t48_108 != 385_419_680_384_777_969_699_865_835_429_139_308_384:
        raise RuntimeError(f"unexpected T[48, 108] = {t48_108}")
    if not (t48_107 < (1 << 128) < t48_108):
        raise RuntimeError("Sigma=108 minimality check failed")
    if not (t47_108 < (1 << 127)):
        raise RuntimeError("Row-47 127-bit u128 fit check failed")

    # 3. Exact 3-ary fold compression counts.
    if fold3_comps(WOTS_LEN) != WOTS_OTK_3ARY_COMPS or fold3_comps(FORS_K) != H_COMMIT_3ARY_COMPS:
        raise RuntimeError("3-ary fold count mismatch")

    # 4. Exact zero-variance BLAKE3 compression counts (SPEC.md §5.3 & signet#12).
    per_wots_leaf = WOTS_PAIRS + WOTS_LEN * WOTS_STEPS + WOTS_OTK_3ARY_COMPS  # 24 + 336 + 24 = 384
    assert per_wots_leaf == 384
    keygen_comps = (1 << 14) * per_wots_leaf + ((1 << 14) - 1)
    if keygen_comps != 6_307_839:
        raise RuntimeError(f"KeyGen compression count mismatch: {keygen_comps}")

    fors_sign_comps = (FORS_K * FORS_T) // 2 + (FORS_K * FORS_T) + FORS_K * (FORS_T - 1) + H_COMMIT_3ARY_COMPS
    if fors_sign_comps != 40_952:
        raise RuntimeError(f"FORS build+commit count mismatch: {fors_sign_comps}")

    low_subtree_comps = 128 * per_wots_leaf + 127
    if low_subtree_comps != 49_279:
        raise RuntimeError(f"lower subtree count mismatch: {low_subtree_comps}")

    # Verify (recomputing K_v): 1 KDF_VK + 2 KDF_MSG + 1 H_SUBSET + 16*11 FORS + 8 H_COMMIT + 4*108 + 4*24 + 35 = 751 + c_M
    verify_base = 1 + 2 + 1 + FORS_K * (1 + FORS_A) + H_COMMIT_3ARY_COMPS + len(HT_HEIGHTS) * (WOTS_SIGMA + WOTS_OTK_3ARY_COMPS) + sum(HT_HEIGHTS)
    if verify_base != 751:
        raise RuntimeError(f"Verify base count mismatch: {verify_base}")

    # Sign (internal cache, recomputing K_v, 0-64 B, c_M = 1):
    # preamble(6 + 2*c_M: 1 KDF_VK + 2 KDF_SALT + 2 KDF_MSG + 1 H_SUBSET) + FORS(40,952) + 3*low(147,837)
    # + L3 active(24 + 336 - 108 = 252) + L3 sib0(384) = 189,431 + 2*c_M
    sign_base = 6 + fors_sign_comps + 3 * low_subtree_comps + (WOTS_PAIRS + WOTS_LEN * WOTS_STEPS - WOTS_SIGMA) + per_wots_leaf
    if sign_base != 189_431:
        raise RuntimeError(f"Sign base count mismatch: {sign_base}")

    if (c_msg(0), c_msg(64), c_msg(1024), c_msg(4096)) != (1, 1, 16, 67):
        raise RuntimeError("c(m) mismatch")

    sign_64 = sign_base + 2 * c_msg(64)
    sign_ver_64 = sign_base + verify_base + 3 * c_msg(64)
    verify_64 = verify_base + c_msg(64)
    if (sign_64, sign_ver_64, verify_64) != (189_433, 190_185, 752):
        raise RuntimeError(f"64 B exact count mismatch: {(sign_64, sign_ver_64, verify_64)}")

    # 5. Informative layer-3 internal cache sizes (16,383 nodes = 262,128 B; Signet 2-level vEB = 16,512 * 16 = 264,192 B = 258 KiB).
    cache_nodes_bytes = ((1 << 14) - 1) * N
    veb_cache_bytes = (128 + 64 * 256) * N
    if (cache_nodes_bytes, veb_cache_bytes) != (262_128, 264_192):
        raise RuntimeError(f"cache bytes mismatch: {(cache_nodes_bytes, veb_cache_bytes)}")

    print(
        f"optimize.py --check PASSED: BLINCS-BLAKE3-q1e10-128-hc8-f16a10-soa-t3-7-7-7-14 (PID=0x5F, {sig_bytes} B, vEB cache={veb_cache_bytes} B); "
        f"V={WOTS_SIGMA} exact; KeyGen={keygen_comps:,}; Sign(64B)={sign_64:,} (cache+ver {sign_ver_64:,}); Verify(64B)={verify_64:,} exact."
    )


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--check", action="store_true", help="verify exact BLINCS-128 (PID=0x5F) parameters and compression counts")
    args = p.parse_args()
    if not args.check:
        p.print_help()
        return 2
    run_check()
    return 0


if __name__ == "__main__":
    sys.exit(main())
