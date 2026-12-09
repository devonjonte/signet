#!/usr/bin/env python3
"""Independent pure-Python reference oracle for BLINCS-128 (PID = 0x63).

Implements the exact normative BLINCS-128 (0x63) specification using only
standard unmodified BLAKE3 (keyed hash + keyed XOF block at byte seek `64 * t`
with `t < 2^58`):
- Verifying key (32 B): `vk = K_V = keyed_xof_block(pub_w, root, t_k_v())`.
  `pk_seed` (24 B) is carried inside every 6,520 B signature and bound via `K_V`.
- Hypertree: d = 3, heights [7, 8, 16] (H = 31), top split at h = 8 (8 + 8).
- FORS: k = 16, a = 10 (T = 1,024 leaves/tree, 16,384 leaves), gf = 8 zero bits.
- WOTS+C: w = 4 (3 chain steps), L = 64, exact constant sum sigma = 72,
  canonicality bound ctr_w < 2^21, normative smallest valid ctr_f & ctr_w >= 0.
- 64-byte XOF PRF (`4 x 16 B` secrets per standard BLAKE3 compression).
- 4-ary single-block WOTS_OTK (64 -> 16 -> 4 -> 1) and h_commit (16 -> 4 -> 1).
- 13 disjoint structured single-block domains (0x1..0xD) in counter bits [57:54].
- Single-pass forward-streaming wave-major wire format (6,520 B, waves [20x7, 19x1, 16x2]).
"""

import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import blake3 as b3

SUITE_NAME = "BLINCS-BLAKE3-q1e9-128-w4c72-f16a10-t4-7-8-16"
PID = 0x63
N = 16
PK_SEED_LEN = 24
SALT_LEN = 32
SEED_LEN = 32
SIGNET_ID_LEN = 32
IMPRINT_LEN = 6520
PUB_KEY_LABEL = b"BLINCS\x00"

H_L0, H_L1, H_L2 = 7, 8, 16
H_LAYERS = (H_L0, H_L1, H_L2)
TOP_LOW_H, TOP_HIGH_H = 8, 8
HYPER_BITS = 31
HYPER_MASK = (1 << HYPER_BITS) - 1

FORS_K, FORS_A, FORS_T = 16, 10, 1024
FORS_MASK = FORS_T - 1
GRIND_F_MASK = (1 << 8) - 1

WOTS_W, WOTS_STEPS, WOTS_LEN, WOTS_QUADS, WOTS_SIGMA = 4, 3, 64, 16, 72
CTR_W_LIMIT = 1 << 21

CTX_SECRET_SEED = "BLINCS-BLAKE3-q1e9-128-w4c72-f16a10-t4-7-8-16 secret seed"
CTX_PUBLIC_SEED = "BLINCS-BLAKE3-q1e9-128-w4c72-f16a10-t4-7-8-16 public seed"

WIRE_SALT_OFF = 0
WIRE_PK_SEED_OFF = 32
WIRE_CTR_F_OFF = 56
WIRE_CTR_W_OFF = 60
WIRE_CKPTS_OFF = 72
WIRE_FORS_LEAVES_OFF = 136
WIRE_WOTS_OFF = 392
WIRE_MERKLE_OFF = 3464

PID_SHIFT = PID << 46


def t_k_v():
    return (0x1 << 54) | PID_SHIFT


def t_k_1():
    return (0x2 << 54) | PID_SHIFT


def t_h_subset(ctr_f):
    return (0x3 << 54) | PID_SHIFT | ctr_f


def t_fors_prf(j, quad):
    return (0x4 << 54) | PID_SHIFT | (j << 12) | quad


def t_fors_leaf(j, leaf):
    return (0x5 << 54) | (j << 14) | leaf


def t_fors_node(j, h, u):
    return (0x6 << 54) | (j << 17) | (h << 13) | u


def t_h_commit(j, lvl, q):
    return (0x7 << 54) | (j << 4) | (lvl << 2) | q


def t_wots_prf(layer, gi, quad):
    return (0x8 << 54) | PID_SHIFT | (layer << 35) | (gi << 4) | quad


def t_wots_chain(layer, gi, c, step):
    return (0x9 << 54) | (layer << 39) | (gi << 8) | (c << 2) | step


def t_wots_otk(layer, gi, lvl, q):
    return (0xA << 54) | (layer << 37) | (gi << 6) | (lvl << 4) | q


def t_ht_node(layer, tree, h, u):
    return (0xB << 54) | (layer << 44) | (tree << 20) | (h << 15) | u


def t_h_wots(layer, gi, ctr_w):
    return (0xC << 54) | (layer << 52) | (gi << 21) | ctr_w


def t_kdf_salt():
    return (0xD << 54) | PID_SHIFT


def expand_pub_key(pk_seed):
    assert len(pk_seed) == PK_SEED_LEN
    return pk_seed + PUB_KEY_LABEL + bytes([PID])


def decode_wots_digits(h16):
    digits = []
    for byte in h16:
        digits.append(byte & 3)
        digits.append((byte >> 2) & 3)
        digits.append((byte >> 4) & 3)
        digits.append((byte >> 6) & 3)
    return digits, sum(digits)


def parse_subset(x0):
    if x0[4] != 0:
        return None
    j = int.from_bytes(x0[0:4], "little") & HYPER_MASK
    fors_idx = []
    for m in range(FORS_K):
        bit = m * FORS_A
        byte = 12 + (bit >> 3)
        shift = bit & 7
        val = (int.from_bytes(x0[byte : byte + 3], "little") >> shift) & FORS_MASK
        fors_idx.append(val)
    return j, fors_idx


def ht_coords(j):
    gi0 = j
    tree0, leaf0 = gi0 >> H_L0, gi0 & ((1 << H_L0) - 1)
    gi1 = tree0
    tree1, leaf1 = gi1 >> H_L1, gi1 & ((1 << H_L1) - 1)
    gi2 = tree1
    tree2, leaf2 = 0, gi2 & ((1 << H_L2) - 1)
    return (gi0, gi1, gi2), (tree0, tree1, tree2), (leaf0, leaf1, leaf2)


def fold_h_commit(pub_w, j, roots):
    mid = [
        b3.keyed_xof_block(pub_w, b"".join(roots[4 * q : 4 * q + 4]), t_h_commit(j, 0, q))[:N]
        for q in range(4)
    ]
    return b3.keyed_xof_block(pub_w, b"".join(mid), t_h_commit(j, 1, 0))[:N]


def fold_wots_otk(pub_w, layer, gi, pk64):
    mid16 = [
        b3.keyed_xof_block(pub_w, b"".join(pk64[4 * q : 4 * q + 4]), t_wots_otk(layer, gi, 0, q))[:N]
        for q in range(16)
    ]
    mid4 = [
        b3.keyed_xof_block(pub_w, b"".join(mid16[4 * q : 4 * q + 4]), t_wots_otk(layer, gi, 1, q))[:N]
        for q in range(4)
    ]
    return b3.keyed_xof_block(pub_w, b"".join(mid4), t_wots_otk(layer, gi, 2, 0))[:N]


def verify(vk, message, sig):
    """Verify a 6,520-byte BLINCS-128 (0x63) signature using pure standard BLAKE3."""
    if len(vk) != SIGNET_ID_LEN or len(sig) != IMPRINT_LEN:
        return False
    kv_w = b3.key_words(vk)

    r = sig[WIRE_SALT_OFF : WIRE_SALT_OFF + SALT_LEN]
    pk_seed = sig[WIRE_PK_SEED_OFF : WIRE_PK_SEED_OFF + PK_SEED_LEN]
    ctr_f = struct.unpack_from("<I", sig, WIRE_CTR_F_OFF)[0]
    ctr_w = list(struct.unpack_from("<3I", sig, WIRE_CTR_W_OFF))
    if any(c >= CTR_W_LIMIT for c in ctr_w):
        return False
    ckpts = [sig[WIRE_CKPTS_OFF + N * i : WIRE_CKPTS_OFF + N * (i + 1)] for i in range(4)]

    k_1 = b3.keyed_xof_block(kv_w, r, t_k_1())
    mu = b3.keyed_hash(k_1, message)
    x0 = b3.keyed_xof_block(kv_w, mu, t_h_subset(ctr_f))
    parsed = parse_subset(x0)
    if parsed is None:
        return False
    j, fors_idx = parsed
    gi, tree, leaf = ht_coords(j)

    pub_w = b3.key_words(expand_pub_key(pk_seed))

    # FORS leaves
    cur_fors = []
    for m in range(FORS_K):
        raw_leaf = sig[WIRE_FORS_LEAVES_OFF + N * m : WIRE_FORS_LEAVES_OFF + N * (m + 1)]
        cur_fors.append(b3.keyed_xof_block(pub_w, raw_leaf, t_fors_leaf(j, m * FORS_T + fors_idx[m]))[:N])

    # WOTS+C verification for layers 0, 1, 2
    ht_leaves = []
    for l in range(3):
        hw = b3.keyed_xof_block(pub_w, ckpts[l], t_h_wots(l, gi[l], ctr_w[l]))[:N]
        digits, total = decode_wots_digits(hw)
        if total != WOTS_SIGMA:
            return False
        pk64 = []
        base_off = WIRE_WOTS_OFF + l * 1024
        for c in range(WOTS_LEN):
            cur = sig[base_off + N * c : base_off + N * (c + 1)]
            start_step = WOTS_STEPS - digits[c]
            for step in range(start_step, WOTS_STEPS):
                cur = b3.keyed_xof_block(pub_w, cur, t_wots_chain(l, gi[l], c, step))[:N]
            pk64.append(cur)
        ht_leaves.append(fold_wots_otk(pub_w, l, gi[l], pk64))

    # 10 lockstep wave-major Merkle sibling rows: [20 x 7, 19 x 1, 16 x 2]
    cur_l0, cur_l1, cur_l2_lo, cur_l2_hi = ht_leaves[0], ht_leaves[1], ht_leaves[2], ckpts[3]
    pos = WIRE_MERKLE_OFF

    def take_sib():
        nonlocal pos
        s = sig[pos : pos + N]
        pos += N
        return s

    for w in range(FORS_A):
        h = w + 1
        for m in range(FORS_K):
            sib = take_sib()
            idx = fors_idx[m] >> w
            pair = (cur_fors[m] + sib) if (idx & 1) == 0 else (sib + cur_fors[m])
            u_global = (m << (FORS_A - 1 - w)) + (idx >> 1)
            cur_fors[m] = b3.keyed_xof_block(pub_w, pair, t_fors_node(j, h, u_global))[:N]
        if w < H_L0:
            sib = take_sib()
            idx = leaf[0] >> w
            pair = (cur_l0 + sib) if (idx & 1) == 0 else (sib + cur_l0)
            cur_l0 = b3.keyed_xof_block(pub_w, pair, t_ht_node(0, tree[0], h, idx >> 1))[:N]
        if w < H_L1:
            sib = take_sib()
            idx = leaf[1] >> w
            pair = (cur_l1 + sib) if (idx & 1) == 0 else (sib + cur_l1)
            cur_l1 = b3.keyed_xof_block(pub_w, pair, t_ht_node(1, tree[1], h, idx >> 1))[:N]
        if w < TOP_LOW_H:
            sib = take_sib()
            idx = leaf[2] >> w
            pair = (cur_l2_lo + sib) if (idx & 1) == 0 else (sib + cur_l2_lo)
            cur_l2_lo = b3.keyed_xof_block(pub_w, pair, t_ht_node(2, 0, h, idx >> 1))[:N]
        if w < TOP_HIGH_H:
            sib = take_sib()
            hi_h = TOP_LOW_H + w
            idx = leaf[2] >> hi_h
            pair = (cur_l2_hi + sib) if (idx & 1) == 0 else (sib + cur_l2_hi)
            cur_l2_hi = b3.keyed_xof_block(pub_w, pair, t_ht_node(2, 0, hi_h + 1, idx >> 1))[:N]

    assert pos == IMPRINT_LEN
    computed_val0 = fold_h_commit(pub_w, j, cur_fors)
    computed_vk = b3.keyed_xof_block(pub_w, cur_l2_hi, t_k_v())
    return (
        computed_val0 == ckpts[0]
        and cur_l0 == ckpts[1]
        and cur_l1 == ckpts[2]
        and cur_l2_lo == ckpts[3]
        and computed_vk == vk
    )


def verify_sig_from_seed_partial(seed, opt_rand, message, vk, sig):
    """Independent pure-Python end-to-end verification of a Rust-generated signature:
    re-derives S, pk_seed, K_salt, R, K_1, mu, normative smallest ctr_f, normative smallest
    ctr_w[0..3], all 16 FORS raw leaves (64 B XOF), all 3 WOTS+C signatures, AND verifies the full wire."""
    sk_w = b3.key_words(b3.derive_key(CTX_SECRET_SEED, seed))
    pk_seed = b3.derive_key(CTX_PUBLIC_SEED, seed)[:PK_SEED_LEN]
    assert sig[WIRE_PK_SEED_OFF : WIRE_PK_SEED_OFF + PK_SEED_LEN] == pk_seed, "sig pk_seed mismatch"
    pub_w = b3.key_words(expand_pub_key(pk_seed))
    kv_w = b3.key_words(vk)

    k_salt = b3.keyed_xof_block(sk_w, vk + opt_rand, t_kdf_salt())
    r = b3.keyed_hash(k_salt, message)
    assert sig[WIRE_SALT_OFF : WIRE_SALT_OFF + SALT_LEN] == r, "salt R mismatch"

    k_1 = b3.keyed_xof_block(kv_w, r, t_k_1())
    mu = b3.keyed_hash(k_1, message)

    # Check ctr_f is the EXACT normative smallest valid counter!
    ctr_f = struct.unpack_from("<I", sig, WIRE_CTR_F_OFF)[0]
    for c in range(ctr_f):
        assert parse_subset(b3.keyed_xof_block(kv_w, mu, t_h_subset(c))) is None, f"smaller ctr_f={c} < {ctr_f} existed!"
    parsed = parse_subset(b3.keyed_xof_block(kv_w, mu, t_h_subset(ctr_f)))
    assert parsed is not None, "ctr_f invalid"
    j, fors_idx = parsed
    gi, _, _ = ht_coords(j)

    # Check all 16 FORS raw leaves match 0x4 FORS_PRF (64 B XOF = 4 x 16 B)!
    for m in range(FORS_K):
        leaf = m * FORS_T + fors_idx[m]
        raw_quad = b3.keyed_xof_block64(sk_w, b"", t_fors_prf(j, leaf >> 2))
        lane = leaf & 3
        want_leaf = raw_quad[lane * N : (lane + 1) * N]
        assert sig[WIRE_FORS_LEAVES_OFF + N * m : WIRE_FORS_LEAVES_OFF + N * (m + 1)] == want_leaf, f"FORS raw leaf {m} mismatch"

    # Check ctr_w[0..3] are EXACT normative smallest valid counters AND WOTS sigs match!
    ckpts = [sig[WIRE_CKPTS_OFF + N * i : WIRE_CKPTS_OFF + N * (i + 1)] for i in range(4)]
    ctr_w = list(struct.unpack_from("<3I", sig, WIRE_CTR_W_OFF))
    for l in range(3):
        for c in range(ctr_w[l]):
            _, s = decode_wots_digits(b3.keyed_xof_block(pub_w, ckpts[l], t_h_wots(l, gi[l], c))[:N])
            assert s != WOTS_SIGMA, f"layer {l}: smaller ctr_w={c} < {ctr_w[l]} existed!"
        digits, total = decode_wots_digits(b3.keyed_xof_block(pub_w, ckpts[l], t_h_wots(l, gi[l], ctr_w[l]))[:N])
        assert total == WOTS_SIGMA
        base_off = WIRE_WOTS_OFF + l * 1024
        for quad in range(WOTS_QUADS):
            raw64 = b3.keyed_xof_block64(sk_w, b"", t_wots_prf(l, gi[l], quad))
            for k in range(4):
                c = 4 * quad + k
                cur = raw64[k * N : (k + 1) * N]
                for step in range(WOTS_STEPS - digits[c]):
                    cur = b3.keyed_xof_block(pub_w, cur, t_wots_chain(l, gi[l], c, step))[:N]
                assert sig[base_off + N * c : base_off + N * (c + 1)] == cur, f"WOTS L{l} c={c} mismatch"

    assert verify(vk, message, sig), "full Python verify failed"
    return True


if __name__ == "__main__":
    import json

    if len(sys.argv) == 2 and sys.argv[1].endswith(".json"):
        data = json.load(open(sys.argv[1]))
        assert data["pid"] == f"0x{PID:02x}"
        assert data["suite"] == SUITE_NAME
        for i, v in enumerate(data["vectors"]):
            seed = bytes.fromhex(v["seed"])
            opt_rand = bytes.fromhex(v["opt_rand"])
            msg = bytes.fromhex(v["message"])
            vk = bytes.fromhex(v["vk"])
            sig = bytes.fromhex(v["sig"])
            verify_sig_from_seed_partial(seed, opt_rand, msg, vk, sig)
            # Negative conformance cases: all 31 normative §6.3 cases per vector (93 total) + v[31].
            pub_w = b3.key_words(expand_pub_key(sig[WIRE_PK_SEED_OFF : WIRE_PK_SEED_OFF + PK_SEED_LEN]))
            kv_w = b3.key_words(vk)
            k_1 = b3.keyed_xof_block(kv_w, sig[0:32], t_k_1())
            mu = b3.keyed_hash(k_1, msg)
            orig_cf = struct.unpack_from("<I", sig, WIRE_CTR_F_OFF)[0]
            j, _ = parse_subset(b3.keyed_xof_block(kv_w, mu, t_h_subset(orig_cf)))
            bad_cw = next(c for c in range(CTR_W_LIMIT) if decode_wots_digits(b3.keyed_xof_block(pub_w, sig[WIRE_CKPTS_OFF : WIRE_CKPTS_OFF + N], t_h_wots(0, j, c))[:N])[1] != WOTS_SIGMA)
            bad_cf = next(c for c in range(1024) if parse_subset(b3.keyed_xof_block(kv_w, mu, t_h_subset(c))) is None)
            assert not verify(vk[:-1], msg, sig)
            assert not verify(vk + b"\x00", msg, sig)
            assert not verify(vk, msg, sig[:-1])
            assert not verify(vk, msg, sig + b"\x00")
            for pos, val in ((WIRE_CTR_W_OFF, CTR_W_LIMIT), (WIRE_CTR_W_OFF, bad_cw), (WIRE_CTR_F_OFF, bad_cf)):
                bad = bytearray(sig)
                struct.pack_into("<I", bad, pos, val)
                assert not verify(vk, msg, bytes(bad)), f"vector {i} accepted bad ctr at {pos}={val}"
            for off in (0, 15, 31, 32, 44, 55, 56, 60, 64, 68, 72, 88, 104, 120, 136, 391, 392, 1416, 2440, 3464, 5000, IMPRINT_LEN - 1):
                bad = bytearray(sig)
                bad[off] ^= 0x01
                assert not verify(vk, msg, bytes(bad)), f"vector {i} accepted bit flip at {off}"
            for voff in (0, 31):
                vbad = bytearray(vk)
                vbad[voff] ^= 0x01
                assert not verify(bytes(vbad), msg, sig)
            mbad = bytearray(msg) if msg else bytearray(b"\x00")
            if msg:
                mbad[0] ^= 0x01
            assert not verify(vk, bytes(mbad), sig)
            print(f"OK vector {i} (msg_len={len(msg)}): full Python standard-BLAKE3 oracle + smallest-ctr + 32 negative cases (all 31 §6.3) PASSED!")
    else:
        print("Usage: python3 reference/blincs.py <kat.json>")
