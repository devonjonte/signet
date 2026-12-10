#!/usr/bin/env python3
"""Independent pure-Python reference verifier & oracle for BLINCS (SLINCS-128[BLAKE3], PID = 0x67).

Uses only standard unmodified BLAKE3 keyed_hash (t = 0) from reference/blake3.py.
"""

import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import blake3 as b3

SUITE_NAME = "BLINCS"
PID = 0x67
N = 16
VK_LEN = 64
SEED_LEN = 64
IMPRINT_LEN = 7632

H_LAYERS = (7, 7, 8, 12)
H_TOTAL = 34
D_LAYERS = 4
FORS_K = 15
FORS_A = 10
WOTS_L1 = 64
WOTS_L2 = 4
WOTS_L = 68
WOTS_STEPS = 3

WIRE_R_OFF = 0
WIRE_CKPTS_OFF = 32
WIRE_FORS_SK_OFF = 96
WIRE_FORS_AUTH_OFF = 336
WIRE_HT_WOTS_OFF = (2736, 3936, 5136, 6352)
WIRE_HT_AUTH_OFF = (3824, 5024, 6224, 7440)


def pi_m(key: bytes, data: bytes, m: int) -> bytes:
    assert len(key) == 32
    return b3.keyed_hash(key, data)[:m]


def addr_simple(dom: int) -> bytes:
    return struct.pack("<Q", (PID << 56) | (dom << 52))


def addr_fors(dom: int, leaf: int, r_or_lv: int, idx: int) -> bytes:
    return struct.pack("<Q", (PID << 56) | (dom << 52) | (leaf << 16) | (r_or_lv << 12) | idx)


def addr_wots(dom: int, layer: int, gkp: int, chain_or_pair: int, step: int) -> bytes:
    return struct.pack("<Q", (PID << 56) | (dom << 52) | (layer << 50) | (gkp << 12) | (chain_or_pair << 4) | step)


def addr_wots_otk(layer: int, gkp: int, lv: int, grp: int) -> bytes:
    return struct.pack("<Q", (PID << 56) | (0xA << 52) | (layer << 50) | (gkp << 12) | (lv << 8) | grp)


def addr_ht_node(layer: int, tree: int, hid: int) -> bytes:
    return struct.pack("<Q", (PID << 56) | (0xB << 52) | (layer << 50) | (tree << 16) | hid)


def heap_id(h_max: int, h: int, u: int) -> int:
    return (1 << (h_max - h)) + u


def read_bits_le(buf: bytes, bit_off: int, nbits: int) -> int:
    v = 0
    for i in range(nbits):
        pos = bit_off + i
        v |= ((buf[pos >> 3] >> (pos & 7)) & 1) << i
    return v


def wots_digits(msg: bytes) -> list[int]:
    d = []
    csum = 0
    for i in range(WOTS_L1):
        dig = (msg[i >> 2] >> (2 * (i & 3))) & 3
        d.append(dig)
        csum += 3 - dig
    for j in range(WOTS_L2):
        d.append((csum >> (2 * j)) & 3)
    return d


def bin_fold(P: bytes, nodes: list[bytes], make_addr) -> bytes:
    cur = list(nodes)
    lv = 0
    while len(cur) > 1:
        nxt = []
        grp = 0
        for i in range(0, len(cur) - 1, 2):
            nxt.append(pi_m(P, cur[i] + cur[i + 1] + make_addr(lv, grp), N))
            grp += 1
        if len(cur) & 1:
            nxt.append(cur[-1])
        cur = nxt
        lv += 1
    return cur[0]


def verify(vk: bytes, msg: bytes, sig: bytes) -> bool:
    if len(vk) != VK_LEN or len(sig) != IMPRINT_LEN:
        return False
    P, root32 = vk[:32], vk[32:64]
    R = sig[WIRE_R_OFF : WIRE_R_OFF + 32]
    ckpts = [sig[WIRE_CKPTS_OFF + i * N : WIRE_CKPTS_OFF + (i + 1) * N] for i in range(D_LAYERS)]

    k_msg = pi_m(P, R + addr_simple(0x3), 32)
    h1 = pi_m(k_msg, msg, 32)
    digest = pi_m(P, h1 + addr_simple(0x2), 32)

    leaf = read_bits_le(digest, 0, H_TOTAL)
    fidx = [read_bits_le(digest, H_TOTAL + r * FORS_A, FORS_A) for r in range(FORS_K)]

    # FORS
    fors_roots = []
    for r in range(FORS_K):
        sk_r = sig[WIRE_FORS_SK_OFF + r * N : WIRE_FORS_SK_OFF + (r + 1) * N]
        cur = pi_m(P, sk_r + addr_fors(0x5, leaf, r, fidx[r]), N)
        pos = fidx[r]
        for h in range(FORS_A):
            off = WIRE_FORS_AUTH_OFF + (h * FORS_K + r) * N
            sib = sig[off : off + N]
            pair = (sib + cur) if (pos & 1) else (cur + sib)
            pos >>= 1
            cur = pi_m(P, pair + addr_fors(0x6, leaf, r, heap_id(FORS_A, h + 1, pos)), N)
        fors_roots.append(cur)

    comp_fors = bin_fold(P, fors_roots, lambda lv, grp: addr_fors(0x7, leaf, lv, grp))
    if comp_fors != ckpts[0]:
        return False

    # Hypertree [7, 7, 8, 12]
    gkp = leaf
    for l in range(D_LAYERS):
        hl = H_LAYERS[l]
        idx_l = gkp & ((1 << hl) - 1)
        tree_l = gkp >> hl
        digits = wots_digits(ckpts[l])
        ends = []
        w_base = WIRE_HT_WOTS_OFF[l]
        for c in range(WOTS_L):
            x = sig[w_base + c * N : w_base + (c + 1) * N]
            for s in range(digits[c], WOTS_STEPS):
                x = pi_m(P, x + addr_wots(0x9, l, gkp, c, s), N)
            ends.append(x)
        cur = bin_fold(P, ends, lambda lv, grp, l=l, gkp=gkp: addr_wots_otk(l, gkp, lv, grp))
        pos = idx_l
        a_base = WIRE_HT_AUTH_OFF[l]
        for h in range(hl):
            sib = sig[a_base + h * N : a_base + (h + 1) * N]
            pair = (sib + cur) if (pos & 1) else (cur + sib)
            pos >>= 1
            if l == D_LAYERS - 1 and h + 1 == hl:
                comp_root32 = pi_m(P, pair + addr_simple(0xC), 32)
                if comp_root32 != root32:
                    return False
            else:
                cur = pi_m(P, pair + addr_ht_node(l, tree_l, heap_id(hl, h + 1, pos)), N)
        if l < D_LAYERS - 1 and cur != ckpts[l + 1]:
            return False
        gkp = tree_l
    return True


def check_kat(kat_path: str) -> None:
    d = json.load(open(kat_path, encoding="utf-8"))
    assert d["pid"] == "0x67" and d["vk_bytes"] == VK_LEN and d["sig_bytes"] == IMPRINT_LEN
    sk_seed = bytes.fromhex(d["sk_seed"])
    pk_seed = bytes.fromhex(d["pk_seed"])
    sk_prf = pi_m(sk_seed, addr_simple(0x0), 32)
    assert sk_prf.hex() == d["sk_prf"], "SK_prf mismatch"
    vk = bytes.fromhex(d["vk"])
    assert vk[:32] == pk_seed

    neg = 0
    for vec in d["vectors"]:
        msg = bytes.fromhex(vec["msg"])
        opt = bytes.fromhex(vec["opt_rand"])
        sig = bytes.fromhex(vec["sig"])
        assert pi_m(sk_prf, opt + msg, 32) == sig[:32], f"R mismatch on vec {vec['id']}"
        assert verify(vk, msg, sig), f"verify failed on vec {vec['id']}"

        # Negative checks across every section + msg + vk + length
        assert not verify(vk[:-1], msg, sig)
        assert not verify(vk, msg, sig[:-1])
        neg += 2
        for off in (0, 32, 48, 64, 80, 96, 336, 2736, 3824, 3936, 5024, 5136, 6224, 6352, 7440, IMPRINT_LEN - 1):
            bad = bytearray(sig)
            bad[off] ^= 1
            assert not verify(vk, msg, bytes(bad)), f"accepted flip at {off}"
            neg += 1
        bad_vk = bytearray(vk)
        bad_vk[0] ^= 1
        assert not verify(bytes(bad_vk), msg, sig)
        bad_vk = bytearray(vk)
        bad_vk[63] ^= 1
        assert not verify(bytes(bad_vk), msg, sig)
        bad_msg = (msg + b"\x00") if not msg else bytes([msg[0] ^ 1]) + msg[1:]
        assert not verify(vk, bad_msg, sig)
        neg += 3
    print(f"blincs.py (0x67): 3/3 E2E KATs + SK_prf + R + {neg} negative checks PASSED")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(f"usage: {sys.argv[0]} <test_vectors/blincs_0x67_kat.json>")
    check_kat(sys.argv[1])
