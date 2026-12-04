#!/usr/bin/env python3
"""BLINCS-128-0x58 (BLINCS-BLAKE3-q40-128-hc16-7-7-7-7-14, PID = 0x58) — pure-Python specification reference.

NOT FOR PRODUCTION USE: pure Python, reads whole messages into RAM, and the CLI accepts test seeds
on argv (never pass real signing seeds on command lines). Self-contained except reference/blake3.py
and Python's standard library (`hashlib`, `hmac`, `sys`).
"""

import hashlib
import hmac
import sys

import blake3

SUITE_NAME = "BLINCS-BLAKE3-q40-128-hc16-7-7-7-7-14"
PID = 0x58
MAX_CONTEXT_LEN = 255

N = 16
SALT_LEN = 32
CTX32_LEN = 32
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
WOTS_LEN = 36
WOTS_PAIRS = 18
WOTS_SIGMA = 169

FORS_K = 15
FORS_A = 12
FORS_T = 1 << FORS_A
FORS_TOTAL_LEAVES = FORS_K * FORS_T
FORS_LAYER_BYTE = 0xFF
PRF_ROLE_FORS = 0x00
PRF_ROLE_WOTS = 0x01

FORS_RECORD_LEN = N + FORS_A * N  # 208
FORS_SECTION_LEN = FORS_K * FORS_RECORD_LEN  # 3120
HT_LOW_LAYER_LEN = (WOTS_LEN + HT_LOW_HEIGHT) * N  # 688
HT_TOP_LAYER_LEN = (WOTS_LEN + HT_TOP_HEIGHT) * N  # 800
IMPRINT_LEN = SALT_LEN + N + FORS_SECTION_LEN + HT_LOW_LAYERS * HT_LOW_LAYER_LEN + HT_TOP_LAYER_LEN  # 6720

# Key-derivation contexts (`SPEC.md`, "Key-derivation contexts").
CTX_CTX32 = "BLINCS-ctx32-v1"
CTX_SECRET_SEED = "Signet BLINCS-BLAKE3-q40-128-hc16-7-7-7-7-14 2026-12-04 secret seed"
CTX_PUBLIC_SEED = "Signet BLINCS-BLAKE3-q40-128-hc16-7-7-7-7-14 2026-12-04 public seed"
CTX_GENERATE_SIGNET = "Signet BLINCS-BLAKE3-q40-128-hc16-7-7-7-7-14 2026-12-04 generate signet"
CTX_MIX = "Signet 2026-11-28 randomness: mix"
CTX_NEXT_SEED = "Signet 2026-11-28 randomness: next seed"
CTX_RUN_KEY = "Signet 2026-11-28 randomness: key of this run"
CTX_KEYGEN_KEY = "Signet 2026-11-28 randomness: keygen key"

# Numbered keyed-BLAKE3 domain tags (`BLINCS_SPEC.pdf` §2).
TAG_PRF_PAIR = 0x01
TAG_PRF_KEY = 0x02
TAG_KDF_SALT = 0x03
TAG_KDF_MSG = 0x04
TAG_H_SUBSET = 0x05
TAG_FORS_LEAF = 0x06
TAG_CHAIN_STEP = 0x07
TAG_WOTS_OTK_NODE = 0x08
TAG_NODE = 0x09
TAG_H_COMMIT_NODE = 0x0A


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


def prf_key_input(j):
    return domain_header(TAG_PRF_KEY, 0, 0, j, 0)


def kdf_salt_input(vk, opt_rand, ctx32):
    vk = _check_len("vk", vk, 32)
    opt_rand = _check_len("opt_rand", opt_rand, 32)
    ctx32 = _check_len("ctx32", ctx32, 32)
    return bytes([PID, TAG_KDF_SALT]) + (b"\x00" * 30) + vk + opt_rand + ctx32


def kdf_msg_input(r, ctx32):
    r = _check_len("r", r, 32)
    ctx32 = _check_len("ctx32", ctx32, 32)
    return bytes([PID, TAG_KDF_MSG]) + (b"\x00" * 30) + r + ctx32


def h_subset_input(j, k_j, mu):
    k_j = _check_len("k_j", k_j, N)
    mu = _check_len("mu", mu, 32)
    return bytes([PID, TAG_H_SUBSET, 0, 0]) + j.to_bytes(8, "little") + k_j + mu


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
    t = [[0] * (WOTS_SIGMA + 1) for _ in range(WOTS_LEN + 1)]
    t[0][0] = 1
    for c in range(1, WOTS_LEN + 1):
        running = 0
        prev = t[c - 1]
        cur = t[c]
        for s in range(WOTS_SIGMA + 1):
            running += prev[s]
            if s >= WOTS_W:
                running -= prev[s - WOTS_W]
            cur[s] = running
    assert t[WOTS_LEN][WOTS_SIGMA] > (1 << 128)
    return t


HC16_T = _build_hc16_table()


def encode_wots(y):
    """Hypercube constant-sum Winternitz encoding (`HC16`: w=16, len=36, Sigma=169, `BLINCS_SPEC.pdf` §3.2)."""
    y = _check_len("y", y, N)
    r = int.from_bytes(y, "little")
    s_rem = WOTS_SIGMA
    digits = []
    for c in range(WOTS_LEN):
        m = WOTS_LEN - 1 - c
        row = HC16_T[m]
        for d in range(min(WOTS_STEPS, s_rem) + 1):
            cnt = row[s_rem - d]
            if r < cnt:
                digits.append(d)
                s_rem -= d
                break
            r -= cnt
        else:
            raise RuntimeError("HC16 rank out of slice bound")
    assert r == 0 and s_rem == 0
    return digits


def extract_fors_indices(x):
    """Extract 15 12-bit LSB-first FORS indices from X (`BLINCS_SPEC.pdf` §3.1)."""
    x = _check_len("x", x, 32)
    val = int.from_bytes(x, "little")
    return [(val >> (12 * r)) & 0xFFF for r in range(FORS_K)]


def prf_pair(s_key, layer_byte, role, index, pair):
    return blake3.keyed_hash(s_key, prf_pair_input(layer_byte, role, index, pair))


def chain(p_key, layer, chain_idx, global_idx, state, start, steps):
    cur = state
    for pos in range(start, start + steps):
        cur = blake3.keyed_hash(p_key, chain_step_input(layer, chain_idx, global_idx, pos, cur))[:N]
    return cur


def fold_wots_otk(p_key, layer, global_idx, endpoints):
    """Fold 36 endpoints into 16-byte Winternitz public key (`36->18->9->5->3->2->1`, odd promotion at h=2,3,4)."""
    cur = list(endpoints)
    h = 0
    while len(cur) > 1:
        parents = len(cur) // 2
        nxt = [
            blake3.keyed_hash(p_key, wots_otk_node_input(layer, h, global_idx, u, cur[2 * u], cur[2 * u + 1]))[:N]
            for u in range(parents)
        ]
        if len(cur) & 1:
            nxt.append(cur[-1])
        cur = nxt
        h += 1
    return cur[0]


def fold_h_commit(p_key, j, k_j, roots):
    """Fold (K_J, root_0..root_14) via 15 calls to H_COMMIT_NODE."""
    cur = [k_j] + list(roots)
    for h in range(4):
        cur = [
            blake3.keyed_hash(p_key, h_commit_node_input(h, j, u, cur[2 * u], cur[2 * u + 1]))[:N]
            for u in range(len(cur) // 2)
        ]
    return cur[0]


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
        id_bytes = _check_len("signet id", id_bytes, 32)
        self.bytes = id_bytes
        self.pk_seed, self.root = id_bytes[:N], id_bytes[N:]
        self.p_key = self.pk_seed + (b"\x00" * N)

    def verify_ctx32(self, ctx32, message, imprint):
        ctx32 = _check_len("ctx32", ctx32, CTX32_LEN)
        message = _to_bytes("message", message)
        imprint = _to_bytes("imprint", imprint)
        if len(imprint) != IMPRINT_LEN:
            return False

        r = imprint[:SALT_LEN]
        k_j = imprint[SALT_LEN : SALT_LEN + N]
        k_1 = blake3.keyed_hash(self.bytes, kdf_msg_input(r, ctx32))
        mu = blake3.keyed_hash(k_1, message)
        j = int.from_bytes(mu[:8], "little") & HYPER_MASK
        x = blake3.keyed_hash(self.bytes, h_subset_input(j, k_j, mu))

        # FORS verification
        indices = extract_fors_indices(x)
        off = SALT_LEN + N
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

        node = fold_h_commit(self.p_key, j, k_j, roots)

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
        self.p_key = self.pk_seed + (b"\x00" * N)
        top_leaves = [wots_leaf_pk(self.s_key, self.p_key, 4, l) for l in range(HT_TOP_LEAVES)]
        self.top_levels = merkle_tree(self.p_key, 4, 0, top_leaves)
        self.id = SignetId(self.pk_seed + self.top_levels[-1][0])

    def imprint_ctx32(self, opt_rand, ctx32, message):
        opt_rand = _check_len("opt_rand", opt_rand, 32)
        ctx32 = _check_len("ctx32", ctx32, CTX32_LEN)
        message = _to_bytes("message", message)

        k_salt = blake3.keyed_hash(self.s_key, kdf_salt_input(self.id.bytes, opt_rand, ctx32))
        r = blake3.keyed_hash(k_salt, message)
        k_1 = blake3.keyed_hash(self.id.bytes, kdf_msg_input(r, ctx32))
        mu = blake3.keyed_hash(k_1, message)
        j = int.from_bytes(mu[:8], "little") & HYPER_MASK
        k_j = blake3.keyed_hash(self.s_key, prf_key_input(j))[:N]
        x = blake3.keyed_hash(self.id.bytes, h_subset_input(j, k_j, mu))

        # FORS signing
        indices = extract_fors_indices(x)
        out = bytearray(r + k_j)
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

        node = fold_h_commit(self.p_key, j, k_j, roots)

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
    """Verify all 13 Section 6.1 domain KATs, CtxHash, 5 multi-chunk KATs, Row-35 SHA-256, 3 Winternitz vectors, and KeyGen leaves 0/1."""
    A = bytes(range(0x00, 0x10))
    B = bytes(range(0x10, 0x20))
    V = A + B
    O = bytes(range(0x20, 0x40))
    C = bytes(range(0x40, 0x60))
    S0 = bytes(range(0x80, 0xA0))
    P0 = A + (b"\x00" * 16)
    J = 0x12345
    g = 4096 * 2 + 5
    i = J >> 7
    M0 = bytes.fromhex("0080ff")

    cases = [
        (1, prf_pair(S0, 0xFF, 0, J, g >> 1).hex(), "d00dabf83d489e05691d160057d9fda88ccbe07f36b1fa7ae5a09f1a2593dab6"),
        (2, prf_pair(S0, 1, 1, i, 5 >> 1).hex(), "c490da7f5d3070153290234c50050f11ca3f8c294d166d4d119bf86b621e81a2"),
        (3, blake3.keyed_hash(S0, prf_key_input(J))[:N].hex(), "d3064a50f7d14eef3ef9ca4f51da167b"),
        (4, blake3.keyed_hash(S0, kdf_salt_input(V, O, C)).hex(), "5ce92d29daeeac7f7b36b7a482dd5093ffd43410ffe453cde0e355cc64c16274"),
        (5, blake3.keyed_hash(O, M0).hex(), "18880ee872879880fc9f88513a7b85cc33a48b5794f8135017f9562d7056190f"),
        (6, blake3.keyed_hash(V, kdf_msg_input(O, C)).hex(), "8c89bb5f0d952ee713d7818c1ca1539a949137f15f477188f146adafe177372b"),
        (7, blake3.keyed_hash(V, h_subset_input(J, A, O)).hex(), "7ceda60438147ffc15ac89a11b2e0ef77b8139506a69fd528507fdc15a94163c"),
        (8, blake3.keyed_hash(C, M0).hex(), "47b9eef9941452e51f05e765a81001d8b6dd98a5ea19e6052a52cc882ddfe4c2"),
        (9, blake3.keyed_hash(P0, fors_leaf_input(J, g, A))[:N].hex(), "f801c8195f92dad8237c8e88ea80980d"),
        (10, blake3.keyed_hash(P0, chain_step_input(1, 5, i, 9, A))[:N].hex(), "d182475e3ab588911f7722661c848c7a"),
        (11, blake3.keyed_hash(P0, wots_otk_node_input(1, 5, i, 0, A, B))[:N].hex(), "2a457add630caae4870c766d0d3b8cfb"),
        (12, blake3.keyed_hash(P0, node_input(0xFF, 2, J, g >> 3, A, B))[:N].hex(), "3983214cb0e976f784b5c3d95f786e3b"),
        (13, blake3.keyed_hash(P0, h_commit_node_input(3, J, 0, A, B))[:N].hex(), "b5c96baceb35679356649da8a9d4cdec"),
    ]
    for num, got, want in cases:
        if got != want:
            raise RuntimeError(f"Spec Section 6.1 KAT #{num} mismatch: got {got} != want {want}")

    if ctx_to_ctx32(b"") != b"\x00" * 32:
        raise RuntimeError("CtxHash empty mismatch")
    if ctx_to_ctx32(b"example-context").hex() != "0f5347afd4de58315f8fbd1046730c70b6cfd8fbf1a68ba4a53affe91c962bc6":
        raise RuntimeError("CtxHash example-context mismatch")

    for length, want in [
        (0, "0f98b04f8ae91f2d32500fe8a0fcad43451089e360c0879c93203cb512b52382"),
        (64, "2d2d85173bdf5622825d93ca90623c16edb2155b1ae59abe3f273b642c484499"),
        (65, "59d36bf93bd6c6aae8f3d813df8da5e8b08b5badbd9982af871b112b664ca985"),
        (1024, "e78ab63117ee72bab3b0020ab7514819d8fa4574f20cd99e715e9898b7b4e63d"),
        (1025, "d310efe52316b4a82746a9c455912b760789f26ec401541e90072b8769fa0ef9"),
    ]:
        msg = bytes(k % 251 for k in range(length))
        got = blake3.keyed_hash(C, msg).hex()
        if got != want:
            raise RuntimeError(f"Multi-chunk KAT len={length} mismatch: {got} != {want}")

    row35_bytes = b"".join(val.to_bytes(N, "little") for val in HC16_T[WOTS_LEN - 1])
    if HC16_T[WOTS_LEN - 1][WOTS_SIGMA].to_bytes(N, "little").hex() != "34d871d37555e29320b29c3468af8a26":
        raise RuntimeError("HC16 T[35, 169] mismatch")
    if hashlib.sha256(row35_bytes).hexdigest() != "25c86f577129d63b88cb862d720be77687e0ad10088183e30dc26672119d9567":
        raise RuntimeError("HC16 Row-35 SHA-256 mismatch")

    d_zero = encode_wots(b"\x00" * N)
    if d_zero != [0] * 24 + [4] + [15] * 11:
        raise RuntimeError(f"Winternitz zero boundary mismatch: {d_zero}")
    d_ff = encode_wots(b"\xff" * N)
    if d_ff != [14, 1, 7, 5, 2, 4, 1, 1, 1, 2, 1, 13, 8, 3, 8, 8, 1, 5, 6, 7, 1, 13, 3, 11, 0, 6, 1, 0, 1, 12, 8, 0, 10, 0, 0, 5]:
        raise RuntimeError(f"Winternitz ff boundary mismatch: {d_ff}")
    d_a = encode_wots(A)
    if d_a != [0, 3, 1, 2, 10, 14, 2, 10, 4, 1, 13, 7, 10, 1, 1, 0, 0, 4, 3, 7, 4, 11, 1, 4, 2, 6, 2, 3, 4, 1, 4, 13, 1, 12, 0, 8]:
        raise RuntimeError(f"Winternitz endianness mismatch: {d_a}")

    s_kat = bytes(range(0x00, 0x20))
    pk_kat = bytes(range(0x20, 0x30))
    p_kat = pk_kat + (b"\x00" * 16)
    if wots_leaf_pk(s_kat, p_kat, 4, 0).hex() != "392811c7b111146c30c95fcc4c57d353":
        raise RuntimeError("KeyGen leaf 0 KAT mismatch")
    if wots_leaf_pk(s_kat, p_kat, 4, 1).hex() != "d6d27c52902d02e93c228ee48401765a":
        raise RuntimeError("KeyGen leaf 1 KAT mismatch")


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
