#!/usr/bin/env python3
"""BLINCS-144 (BLINCS-BLAKE3-q1e12-160-hc16-f14-7-7-7-7-14, PID = 0x5C) — pure-Python specification reference.

NOT FOR PRODUCTION USE: pure Python, reads whole messages into RAM, and the CLI accepts test seeds
on argv (never pass real signing seeds on command lines). Self-contained except reference/blake3.py
and Python's standard library (`hashlib`, `hmac`, `sys`).
"""

import hashlib
import hmac
import sys

import blake3

SUITE_NAME = "BLINCS-BLAKE3-q1e12-160-hc16-f14-7-7-7-7-14"
PID = 0x5C
MAX_CONTEXT_LEN = 255

N = 20
SALT_LEN = 32
SIGNET_ID_LEN = 40
CTX32_LEN = 32
PRF_PAIR_LEN = 40
HT_LAYERS = 5
HT_LOW_LAYERS = 4
HT_LOW_HEIGHT = 7
HT_LOW_LEAVES = 1 << HT_LOW_HEIGHT
HT_TOP_HEIGHT = 14
HT_TOP_LEAVES = 1 << HT_TOP_HEIGHT
HT_HEIGHTS = (7, 7, 7, 7, 14)
HT_SHIFTS = (0, 7, 14, 21, 28)
HYPER_BITS = 42
HYPER_MASK = (1 << HYPER_BITS) - 1

WOTS_W = 16
WOTS_STEPS = 15
WOTS_LEN = 44
WOTS_PAIRS = 22
WOTS_SIGMA = 219

FORS_K = 14
FORS_A = 12
FORS_T = 1 << FORS_A
FORS_TOTAL_LEAVES = FORS_K * FORS_T
FORS_LAYER_BYTE = 0xFF
PRF_ROLE_FORS = 0x00
PRF_ROLE_WOTS = 0x01

FORS_RECORD_LEN = N + FORS_A * N  # 260
FORS_SECTION_LEN = FORS_K * FORS_RECORD_LEN  # 3640
HT_LOW_LAYER_LEN = (WOTS_LEN + HT_LOW_HEIGHT) * N  # 1020
HT_TOP_LAYER_LEN = (WOTS_LEN + HT_TOP_HEIGHT) * N  # 1160
IMPRINT_LEN = SALT_LEN + FORS_SECTION_LEN + HT_LOW_LAYERS * HT_LOW_LAYER_LEN + HT_TOP_LAYER_LEN  # 8912

# Key-derivation contexts (`SPEC.md`, "Key-derivation contexts").
CTX_CTX32 = "BLINCS-ctx32-v1"
CTX_SECRET_SEED = "Signet BLINCS-BLAKE3-q1e12-160-hc16-f14-7-7-7-7-14 2026-12-05 secret seed"
CTX_PUBLIC_SEED = "Signet BLINCS-BLAKE3-q1e12-160-hc16-f14-7-7-7-7-14 2026-12-05 public seed"
CTX_GENERATE_SIGNET = "Signet BLINCS-BLAKE3-q1e12-160-hc16-f14-7-7-7-7-14 2026-12-05 generate signet"
CTX_MIX = "Signet 2026-11-28 randomness: mix"
CTX_NEXT_SEED = "Signet 2026-11-28 randomness: next seed"
CTX_RUN_KEY = "Signet 2026-11-28 randomness: key of this run"
CTX_KEYGEN_KEY = "Signet 2026-11-28 randomness: keygen key"

# Numbered keyed-BLAKE3 domain tags (`0x01`, `0x03..=0x0B`; `0x02` reserved/unused, `BLINCS144_SPEC.pdf` §2).
TAG_PRF_PAIR = 0x01
TAG_KDF_SALT = 0x03
TAG_KDF_MSG = 0x04
TAG_H_SUBSET = 0x05
TAG_FORS_LEAF = 0x06
TAG_CHAIN_STEP = 0x07
TAG_WOTS_OTK_NODE = 0x08
TAG_NODE = 0x09
TAG_H_COMMIT_NODE = 0x0A
TAG_KDF_VK = 0x0B


def _to_bytes(name, value):
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError(f"{name} must be bytes-like")
    return bytes(value)


def _check_len(name, value, expected):
    out = _to_bytes(name, value)
    if len(out) != expected:
        raise ValueError(f"{name} must be {expected} bytes, got {len(out)}")
    return out


def ctx_to_ctx32(ctx):
    """Map a 0..=255-byte variable-length context label to normative 32-byte ctx32."""
    ctx = _to_bytes("ctx", ctx)
    if len(ctx) > MAX_CONTEXT_LEN:
        raise ValueError(f"context length {len(ctx)} exceeds {MAX_CONTEXT_LEN} bytes")
    if len(ctx) == 0:
        return b"\x00" * CTX32_LEN
    return blake3.derive_key(CTX_CTX32, ctx)


def domain_header(tag, a, b, index, word):
    """16-byte header: D(tag, a, b, index) || le32(word)."""
    return bytes([PID, tag, a, b]) + index.to_bytes(8, "little") + word.to_bytes(4, "little")


def prf_pair_input(layer_byte, role, index, pair):
    return domain_header(TAG_PRF_PAIR, layer_byte, role, index, pair)


def kdf_salt_input(vk, opt_rand, ctx32):
    vk = _check_len("vk", vk, SIGNET_ID_LEN)
    opt_rand = _check_len("opt_rand", opt_rand, 32)
    ctx32 = _check_len("ctx32", ctx32, 32)
    return bytes([PID, TAG_KDF_SALT]) + (b"\x00" * 22) + vk + opt_rand + ctx32


def kdf_vk_input(root):
    root = _check_len("root", root, N)
    return bytes([PID, TAG_KDF_VK]) + (b"\x00" * 14) + root


def kdf_msg_input(r, ctx32):
    r = _check_len("r", r, 32)
    ctx32 = _check_len("ctx32", ctx32, 32)
    return bytes([PID, TAG_KDF_MSG]) + (b"\x00" * 30) + r + ctx32


def h_subset_input(mu):
    mu = _check_len("mu", mu, 32)
    return bytes([PID, TAG_H_SUBSET]) + (b"\x00" * 30) + mu


def fors_leaf_input(j, g, secret):
    secret = _check_len("secret", secret, N)
    return domain_header(TAG_FORS_LEAF, 0, 0, j, g) + secret


def chain_step_input(layer, chain_idx, global_idx, pos, state):
    state = _check_len("state", state, N)
    return domain_header(TAG_CHAIN_STEP, layer, chain_idx, global_idx, pos) + state


def wots_otk_node_input(layer, height, global_idx, parent, left, right):
    left = _check_len("left", left, N)
    right = _check_len("right", right, N)
    return domain_header(TAG_WOTS_OTK_NODE, layer, height, global_idx, parent) + left + right


def node_input(layer_byte, height, tree, parent, left, right):
    left = _check_len("left", left, N)
    right = _check_len("right", right, N)
    return domain_header(TAG_NODE, layer_byte, height, tree, parent) + left + right


def h_commit_node_input(height, j, parent, left, right):
    left = _check_len("left", left, N)
    right = _check_len("right", right, N)
    return domain_header(TAG_H_COMMIT_NODE, 0, height, j, parent) + left + right


def _build_hc16_table():
    t = [[0] * (WOTS_SIGMA + 1) for _ in range(WOTS_LEN)]
    t[0][0] = 1
    for m in range(1, WOTS_LEN):
        running = 0
        for s in range(WOTS_SIGMA + 1):
            running += t[m - 1][s]
            if s >= WOTS_W:
                running -= t[m - 1][s - WOTS_W]
            t[m][s] = running
    return t


_HC16_T = _build_hc16_table()


def encode_wots(y):
    """Hypercube constant-sum Winternitz unranking (`HC16`, `w = 16, len = 44, Sigma = 219`, `BLINCS144_SPEC.pdf` §3.2)."""
    y = _check_len("y", y, N)
    r = int.from_bytes(y, "little")
    s_rem = WOTS_SIGMA
    digits = []
    for c in range(WOTS_LEN):
        m = WOTS_LEN - 1 - c
        for d in range(min(WOTS_STEPS, s_rem) + 1):
            cnt = _HC16_T[m][s_rem - d]
            if r < cnt:
                digits.append(d)
                s_rem -= d
                break
            r -= cnt
        else:
            raise RuntimeError("HC16 unranking out of range")
    assert r == 0 and s_rem == 0 and sum(digits) == WOTS_SIGMA
    return digits


def extract_fors_indices(x):
    """Extract 14 12-bit LSB-first FORS indices from X[8..29] (`BLINCS144_SPEC.pdf` §3.1)."""
    x = _check_len("x", x, 32)
    val = int.from_bytes(x[8:29], "little")
    return [(val >> (12 * r)) & 0xFFF for r in range(FORS_K)]


def prf_pair(s_key, layer_byte, role, index, pair):
    return blake3.keyed_hash_xof(s_key, prf_pair_input(layer_byte, role, index, pair), PRF_PAIR_LEN)


def chain(p_key, layer, chain_idx, global_idx, state, start, steps):
    cur = state
    for pos in range(start, start + steps):
        cur = blake3.keyed_hash(p_key, chain_step_input(layer, chain_idx, global_idx, pos, cur))[:N]
    return cur


def _fold_odd_promote(p_key, tag, layer, index, nodes):
    """Binary fold promoting any trailing unpaired node unchanged (`WOTS_OTK_NODE` 44->1, `H_COMMIT_NODE` 14->1)."""
    cur = list(nodes)
    h = 0
    while len(cur) > 1:
        parents = len(cur) // 2
        nxt = [
            blake3.keyed_hash(p_key, domain_header(tag, layer, h, index, u) + cur[2 * u] + cur[2 * u + 1])[:N]
            for u in range(parents)
        ]
        if len(cur) & 1:
            nxt.append(cur[-1])
        cur = nxt
        h += 1
    return cur[0]


def fold_wots_otk(p_key, layer, global_idx, endpoints):
    """Fold 44 endpoints into 20-byte Winternitz public key (`44->22->11->6->3->2->1`)."""
    assert len(endpoints) == WOTS_LEN
    return _fold_odd_promote(p_key, TAG_WOTS_OTK_NODE, layer, global_idx, endpoints)


def fold_h_commit(p_key, j, roots):
    """Fold (root_0..root_13) via 13 calls to H_COMMIT_NODE (`14->7->4->2->1`)."""
    assert len(roots) == FORS_K
    return _fold_odd_promote(p_key, TAG_H_COMMIT_NODE, 0, j, list(roots))


def wots_leaf_pk(s_key, p_key, layer, global_idx):
    ends = []
    for pair in range(WOTS_PAIRS):
        raw = prf_pair(s_key, layer, PRF_ROLE_WOTS, global_idx, pair)
        ends.append(chain(p_key, layer, 2 * pair, global_idx, raw[:N], 0, WOTS_STEPS))
        ends.append(chain(p_key, layer, 2 * pair + 1, global_idx, raw[N:], 0, WOTS_STEPS))
    return fold_wots_otk(p_key, layer, global_idx, ends)


def merkle_tree(p_key, layer_byte, tree, leaves):
    levels = [list(leaves)]
    h = 0
    while len(levels[-1]) > 1:
        cur = levels[-1]
        nxt = [
            blake3.keyed_hash(p_key, node_input(layer_byte, h, tree, u, cur[2 * u], cur[2 * u + 1]))[:N]
            for u in range(len(cur) // 2)
        ]
        levels.append(nxt)
        h += 1
    return levels


def generate_seed(local, os_bytes):
    local = _check_len("local", local, 32)
    os_bytes = _check_len("os", os_bytes, 32)
    return blake3.derive_key(CTX_GENERATE_SIGNET, local + os_bytes)


def mix_pool(prior_salt, system, pid, clock):
    system = _check_len("system", system, 32)
    clock = _to_bytes("clock", clock)
    if not isinstance(pid, int) or isinstance(pid, bool) or not (0 <= pid < 1 << 32):
        raise ValueError("pid must be a u32")
    if prior_salt is None:
        prefix = b"\x00"
    else:
        prior = _check_len("prior_salt", prior_salt, 32)
        prefix = bytes([32]) + prior
    material = prefix + system + pid.to_bytes(4, "little") + clock
    return blake3.derive_key(CTX_MIX, material)


def expand_pool(pool):
    pool = _check_len("pool", pool, 32)
    return (
        blake3.derive_key(CTX_NEXT_SEED, pool),
        blake3.derive_key(CTX_RUN_KEY, pool),
        blake3.derive_key(CTX_KEYGEN_KEY, pool),
    )


def draw(key, count):
    key = _check_len("key", key, 32)
    if not isinstance(count, int) or isinstance(count, bool) or not (0 <= count < 1 << 64):
        raise ValueError("count must be a u64")
    return blake3.keyed_hash(key, count.to_bytes(8, "little"))


class SignetId:
    def __init__(self, id_bytes):
        id_bytes = _check_len("signet id", id_bytes, SIGNET_ID_LEN)
        self.bytes = id_bytes
        self.pk_seed, self.root = id_bytes[:N], id_bytes[N:]
        self.p_key = self.pk_seed + (b"\x00" * (32 - N))
        self.kv = blake3.keyed_hash(self.p_key, kdf_vk_input(self.root))

    def verify_ctx32(self, ctx32, message, imprint):
        ctx32 = _check_len("ctx32", ctx32, CTX32_LEN)
        message = _to_bytes("message", message)
        imprint = _to_bytes("imprint", imprint)
        if len(imprint) != IMPRINT_LEN:
            return False

        r = imprint[:SALT_LEN]
        k_1 = blake3.keyed_hash(self.kv, kdf_msg_input(r, ctx32))
        mu = blake3.keyed_hash(k_1, message)
        x = blake3.keyed_hash(self.kv, h_subset_input(mu))
        j = int.from_bytes(x[:8], "little") & HYPER_MASK

        # FORS verification
        indices = extract_fors_indices(x)
        off = SALT_LEN
        roots = []
        for tree_r, x_r in enumerate(indices):
            g = tree_r * FORS_T + x_r
            secret = imprint[off : off + N]
            off += N
            cur = blake3.keyed_hash(self.p_key, fors_leaf_input(j, g, secret))[:N]
            for h in range(FORS_A):
                sib = imprint[off : off + N]
                off += N
                left, right = (cur, sib) if ((g >> h) & 1) == 0 else (sib, cur)
                cur = blake3.keyed_hash(self.p_key, node_input(FORS_LAYER_BYTE, h, j, g >> (h + 1), left, right))[:N]
            roots.append(cur)

        node = fold_h_commit(self.p_key, j, roots)

        # Hypertree verification (5 layers: 7, 7, 7, 7, 14)
        for layer, (h_l, shift) in enumerate(zip(HT_HEIGHTS, HT_SHIFTS)):
            global_idx = j >> shift
            tree = global_idx >> h_l
            local = global_idx & ((1 << h_l) - 1)
            digits = encode_wots(node)
            ends = []
            for c, v_c in enumerate(digits):
                st = imprint[off : off + N]
                off += N
                ends.append(chain(self.p_key, layer, c, global_idx, st, WOTS_STEPS - v_c, v_c))
            cur = fold_wots_otk(self.p_key, layer, global_idx, ends)
            for h in range(h_l):
                sib = imprint[off : off + N]
                off += N
                left, right = (cur, sib) if ((local >> h) & 1) == 0 else (sib, cur)
                cur = blake3.keyed_hash(self.p_key, node_input(layer, h, tree, local >> (h + 1), left, right))[:N]
            node = cur

        return off == IMPRINT_LEN and hmac.compare_digest(node, self.root)

    def verify(self, ctx, message, imprint):
        return self.verify_ctx32(ctx_to_ctx32(ctx), message, imprint)


class Signet:
    def __init__(self, seed):
        seed = _check_len("seed", seed, 32)
        self.seed = seed
        self.s_key = blake3.derive_key(CTX_SECRET_SEED, seed)
        self.pk_seed = blake3.derive_key(CTX_PUBLIC_SEED, seed)[:N]
        self.p_key = self.pk_seed + (b"\x00" * (32 - N))
        top_leaves = [wots_leaf_pk(self.s_key, self.p_key, 4, l) for l in range(HT_TOP_LEAVES)]
        self.top_levels = merkle_tree(self.p_key, 4, 0, top_leaves)
        self.id = SignetId(self.pk_seed + self.top_levels[-1][0])

    def imprint_ctx32(self, opt_rand, ctx32, message):
        opt_rand = _check_len("opt_rand", opt_rand, 32)
        ctx32 = _check_len("ctx32", ctx32, CTX32_LEN)
        message = _to_bytes("message", message)

        k_salt = blake3.keyed_hash(self.s_key, kdf_salt_input(self.id.bytes, opt_rand, ctx32))
        r = blake3.keyed_hash(k_salt, message)
        k_1 = blake3.keyed_hash(self.id.kv, kdf_msg_input(r, ctx32))
        mu = blake3.keyed_hash(k_1, message)
        x = blake3.keyed_hash(self.id.kv, h_subset_input(mu))
        j = int.from_bytes(x[:8], "little") & HYPER_MASK

        # FORS signing
        indices = extract_fors_indices(x)
        out = bytearray(r)
        roots = []
        for tree_r, x_r in enumerate(indices):
            base_g = tree_r * FORS_T
            secrets = []
            leaves = []
            for local in range(0, FORS_T, 2):
                g0 = base_g + local
                pair_bytes = prf_pair(self.s_key, FORS_LAYER_BYTE, PRF_ROLE_FORS, j, g0 >> 1)
                s0, s1 = pair_bytes[:N], pair_bytes[N:]
                secrets.append(s0)
                secrets.append(s1)
                leaves.append(blake3.keyed_hash(self.p_key, fors_leaf_input(j, g0, s0))[:N])
                leaves.append(blake3.keyed_hash(self.p_key, fors_leaf_input(j, g0 + 1, s1))[:N])
            levels = [leaves]
            for h in range(FORS_A):
                cur = levels[-1]
                base_u = base_g >> (h + 1)
                nxt = [
                    blake3.keyed_hash(self.p_key, node_input(FORS_LAYER_BYTE, h, j, base_u + u, cur[2 * u], cur[2 * u + 1]))[:N]
                    for u in range(len(cur) // 2)
                ]
                levels.append(nxt)
            out.extend(secrets[x_r])
            for h in range(FORS_A):
                out.extend(levels[h][(x_r >> h) ^ 1])
            roots.append(levels[-1][0])

        node = fold_h_commit(self.p_key, j, roots)

        # Hypertree signing
        for layer, (h_l, shift) in enumerate(zip(HT_HEIGHTS, HT_SHIFTS)):
            global_idx = j >> shift
            tree = global_idx >> h_l
            local = global_idx & ((1 << h_l) - 1)
            digits = encode_wots(node)
            for pair in range(WOTS_PAIRS):
                raw = prf_pair(self.s_key, layer, PRF_ROLE_WOTS, global_idx, pair)
                out.extend(chain(self.p_key, layer, 2 * pair, global_idx, raw[:N], 0, WOTS_STEPS - digits[2 * pair]))
                out.extend(chain(self.p_key, layer, 2 * pair + 1, global_idx, raw[N:], 0, WOTS_STEPS - digits[2 * pair + 1]))
            if layer < 4:
                base_i = tree << h_l
                leaves = [wots_leaf_pk(self.s_key, self.p_key, layer, base_i + l) for l in range(1 << h_l)]
                levels = merkle_tree(self.p_key, layer, tree, leaves)
            else:
                levels = self.top_levels
            for h in range(h_l):
                out.extend(levels[h][(local >> h) ^ 1])
            node = levels[-1][0]

        sig = bytes(out)
        if not self.id.verify_ctx32(ctx32, message, sig):
            raise RuntimeError("self-verification failed")
        return sig

    def imprint(self, opt_rand, ctx, message):
        return self.imprint_ctx32(opt_rand, ctx_to_ctx32(ctx), message)


def check_spec_kat_vectors():
    """Verify all 13 Section 6.1 domain KATs + CtxHash + multi-chunk + Winternitz boundary vectors from BLINCS144_SPEC.pdf (`PID = 0x5C`)."""
    A = bytes(range(0x00, 0x14))
    B = bytes(range(0x14, 0x28))
    V = A + B
    O = bytes(range(0x30, 0x50))
    C = bytes(range(0x50, 0x70))
    S0 = bytes(range(0x80, 0xA0))
    P0 = A + (b"\x00" * 12)
    J = 0x12345
    g = 4096 * 2 + 5
    i = J >> 7
    M0 = bytes.fromhex("0080ff")

    kv0 = blake3.keyed_hash(P0, kdf_vk_input(B))

    cases = [
        (1, prf_pair(S0, 0xFF, 0, J, g >> 1), bytes.fromhex("bdf92fe2521debc5bddff6d7796f161ceb7b0464cfabcaeeac52de845ed8cf21e986507bec8dc1e0")),
        (2, prf_pair(S0, 1, 1, i, 5 >> 1), bytes.fromhex("2705a6c66f0c26785fd345fae33bfa8f0412bcb4d9b679ca5cc5adfeebae9b6aae7caec36d14cc33")),
        (3, blake3.keyed_hash(S0, kdf_salt_input(V, O, C)), bytes.fromhex("b1d24192385f872e7a47914f1e6fbafef1c668d8dcb543c7829db1718c796026")),
        (4, blake3.keyed_hash(O, M0), bytes.fromhex("368009da61f7c221dd9de5447c098c7c2c610a01b51ee710c03c67268bc3347a")),
        (5, kv0, bytes.fromhex("6d444a1ea835cd0c3fe0ca5291fd539ecb7316116d81e72ec01c0d7f4eb7ee8e")),
        (6, blake3.keyed_hash(kv0, kdf_msg_input(O, C)), bytes.fromhex("3e6f99c4ecbd41959da41c12d977cc69e34898f7ddeed228bdac766a17bc2c3d")),
        (7, blake3.keyed_hash(kv0, h_subset_input(O)), bytes.fromhex("320c7a4a84ec5cf99bf48c5360665aeb5086636d88732858a8cfda145f7e8fa5")),
        (8, blake3.keyed_hash(C, M0), bytes.fromhex("73708d0000fb767589c4a9b8ee87576548a709def43fd16bd4934ade90d7c268")),
        (9, blake3.keyed_hash(P0, fors_leaf_input(J, g, A))[:N], bytes.fromhex("5d161759825361bf01416c2b5efaabe7cb25d62f")),
        (10, blake3.keyed_hash(P0, chain_step_input(1, 5, i, 9, A))[:N], bytes.fromhex("2bc6d8933ea8fc9cd164bd9533c0deee41c31bc2")),
        (11, blake3.keyed_hash(P0, wots_otk_node_input(1, 5, i, 0, A, B))[:N], bytes.fromhex("b331c1396b319a1017332fc1bbc8654b7863e1e0")),
        (12, blake3.keyed_hash(P0, node_input(0xFF, 2, J, g >> 3, A, B))[:N], bytes.fromhex("d0fa5340c118f585a4089bf0510dd7521caa3c8b")),
        (13, blake3.keyed_hash(P0, h_commit_node_input(3, J, 0, A, B))[:N], bytes.fromhex("a89d81d0d479fd0b6705e8f15a5f906ab4639a41")),
    ]
    for num, got, want in cases:
        if got != want:
            raise RuntimeError(f"Spec Section 6.1 KAT #{num} mismatch: got {got.hex()} != want {want.hex()}")

    if ctx_to_ctx32(b"") != b"\x00" * 32:
        raise RuntimeError("CtxHash('') mismatch")
    if ctx_to_ctx32(b"example-context").hex() != "0f5347afd4de58315f8fbd1046730c70b6cfd8fbf1a68ba4a53affe91c962bc6":
        raise RuntimeError("CtxHash('example-context') mismatch")

    for length, want_hex in [
        (0, "e43490a86539a6373a839cf6aa356c1658d91285d215ca2993a716127aea06a8"),
        (64, "df844d099822e427ba3ff09a7e4c5420d8d1c55575bb39b72b552781378e8e31"),
        (65, "55e7b4d31048220e9f69b613045545c5bcdb028e6799acc8b8bb94301f1a74cc"),
        (1024, "b21ff9c40036698d7545824a460610a4e2f16e464cc54b34a9ff4a8bd1b5b5d2"),
        (1025, "0d5ca056908a2484486143ad3b5406ae5ed8c6fefb42083ea63ddc9b844a2193"),
    ]:
        msg = bytes(k % 251 for k in range(length))
        got = blake3.keyed_hash(C, msg).hex()
        if got != want_hex:
            raise RuntimeError(f"Multi-chunk KAT len={length} mismatch: {got} != {want_hex}")

    # Section 6.3 Hypercube Winternitz table spot-check & encoding vectors
    row43_bytes = b"".join(_HC16_T[43][s].to_bytes(20, "little") for s in range(WOTS_SIGMA + 1))
    if hashlib.sha256(row43_bytes).hexdigest() != "214e1e15c7f4e13504055b6113a46a189d7292673ce8543a300d9d5ae1f29cc9":
        raise RuntimeError("HC16 Row-43 SHA-256 mismatch")
    if encode_wots(b"\x00" * 20) != [0] * 29 + [9] + [15] * 14:
        raise RuntimeError("HC16 zero boundary mismatch")
    if encode_wots(b"\xff" * 20) != [
        14, 0, 0, 3, 0, 4, 1, 3, 12, 1, 2, 10, 10, 0, 2, 5, 2, 1, 11, 9, 3, 4,
        7, 11, 11, 9, 10, 15, 0, 10, 4, 6, 3, 1, 3, 0, 7, 5, 8, 2, 3, 4, 3, 0,
    ]:
        raise RuntimeError("HC16 ff boundary mismatch")
    if encode_wots(A) != [
        0, 5, 0, 0, 8, 4, 3, 3, 1, 14, 7, 13, 1, 0, 3, 5, 1, 8, 3, 2, 7, 13,
        7, 0, 8, 9, 13, 4, 6, 2, 4, 10, 12, 9, 1, 13, 3, 4, 2, 4, 6, 0, 1, 0,
    ]:
        raise RuntimeError("HC16 00..13 endianness vector mismatch")

    # Section 6.2 KeyGen leaf 0 and leaf 1 check
    s_kat = bytes(range(0x00, 0x20))
    pk_kat = bytes(range(0x20, 0x34))
    p_kat = pk_kat + (b"\x00" * 12)
    leaf0 = wots_leaf_pk(s_kat, p_kat, 4, 0)
    leaf1 = wots_leaf_pk(s_kat, p_kat, 4, 1)
    if leaf0.hex() != "b245572509a147e7d226b5d53827c48119a066d9":
        raise RuntimeError(f"KeyGen leaf 0 mismatch: {leaf0.hex()}")
    if leaf1.hex() != "5d0cc21ed3345ca5ba404309f886824ae99d72cb":
        raise RuntimeError(f"KeyGen leaf 1 mismatch: {leaf1.hex()}")


def main(argv):
    if len(argv) == 2 and argv[1] == "kat":
        check_spec_kat_vectors()
        print("13 Section 6.1 domain KATs + CtxHash + 5 multi-chunk + 3 Winternitz + KeyGen leaf 0/1 PASSED")
        return 0
    if len(argv) == 6 and argv[1] == "verify":
        vk = SignetId(bytes.fromhex(argv[2]))
        ctx = bytes.fromhex(argv[3])
        msg = open(argv[4], "rb").read()
        sig = open(argv[5], "rb").read()
        ok = vk.verify(ctx, msg, sig)
        print("VALID" if ok else "INVALID")
        return 0 if ok else 1
    if len(argv) == 6 and argv[1] == "verify-ctx32":
        vk = SignetId(bytes.fromhex(argv[2]))
        ctx32 = bytes.fromhex(argv[3])
        msg = open(argv[4], "rb").read()
        sig = open(argv[5], "rb").read()
        ok = vk.verify_ctx32(ctx32, msg, sig)
        print("VALID" if ok else "INVALID")
        return 0 if ok else 1
    print(f"usage: {argv[0]} kat | verify <id_hex> <ctx_hex> <msg_path> <sig_path> | verify-ctx32 <id_hex> <ctx32_hex> <msg_path> <sig_path>", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
