#!/usr/bin/env python3
"""BLINCS-BLAKE3-q40-7-7-7-7-14 (PID = 0x56) — pure-Python specification reference.

NOT FOR PRODUCTION USE: pure Python, reads whole messages into RAM, and the CLI accepts test seeds
on argv (never pass real signing seeds on command lines). Self-contained except reference/blake3.py.
"""

import hmac
import sys

import blake3

SUITE_NAME = "BLINCS-BLAKE3-q40-7-7-7-7-14"
PID = 0x56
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

WOTS_W = 64
WOTS_STEPS = 63
WOTS_LEN1 = 22
WOTS_LEN2 = 2
WOTS_LEN = 24
WOTS_PAIRS = 12

FORS_K = 15
FORS_A = 12
FORS_T = 1 << FORS_A
FORS_TOTAL_LEAVES = FORS_K * FORS_T
FORS_LAYER_BYTE = 0xFF
PRF_ROLE_FORS = 0x00
PRF_ROLE_WOTS = 0x01

FORS_RECORD_LEN = N + FORS_A * N  # 208
FORS_SECTION_LEN = FORS_K * FORS_RECORD_LEN  # 3120
HT_LOW_LAYER_LEN = (WOTS_LEN + HT_LOW_HEIGHT) * N  # 496
HT_TOP_LAYER_LEN = (WOTS_LEN + HT_TOP_HEIGHT) * N  # 608
IMPRINT_LEN = SALT_LEN + N + FORS_SECTION_LEN + HT_LOW_LAYERS * HT_LOW_LAYER_LEN + HT_TOP_LAYER_LEN  # 5760

# Key-derivation contexts (`SPEC.md`, "Key-derivation contexts").
CTX_CTX32 = "BLINCS-ctx32-v1"
CTX_SECRET_SEED = "Signet BLINCS-BLAKE3-q40-7-7-7-7-14 2026-12-03 secret seed"
CTX_PUBLIC_SEED = "Signet BLINCS-BLAKE3-q40-7-7-7-7-14 2026-12-03 public seed"
CTX_GENERATE_SIGNET = "Signet BLINCS-BLAKE3-q40-7-7-7-7-14 2026-12-03 generate signet"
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


def encode_wots(y):
    """Base-64 Winternitz encoding (`BLINCS_SPEC.pdf` §3.2): 22 message digits + 2 checksum digits."""
    y = _check_len("y", y, N)
    val = int.from_bytes(y, "little")
    digits = [(val >> (6 * c)) & 63 for c in range(WOTS_LEN1)]
    s = sum(WOTS_STEPS - d for d in digits)
    digits.append(s & 63)
    digits.append(s >> 6)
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
    """Fold 24 endpoints into 16-byte Winternitz public key (`24->12->6->3->1+promote->1`)."""
    cur = list(endpoints)
    for h in range(3):
        cur = [
            blake3.keyed_hash(p_key, wots_otk_node_input(layer, h, global_idx, u, cur[2 * u], cur[2 * u + 1]))[:N]
            for u in range(len(cur) // 2)
        ]
    d0 = blake3.keyed_hash(p_key, wots_otk_node_input(layer, 3, global_idx, 0, cur[0], cur[1]))[:N]
    return blake3.keyed_hash(p_key, wots_otk_node_input(layer, 4, global_idx, 0, d0, cur[2]))[:N]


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
    """Verify all 13 Section 5 KAT serialization vectors + 2 Winternitz boundary vectors from BLINCS_SPEC.pdf."""
    A = bytes(range(0x00, 0x10))
    B = bytes(range(0x10, 0x20))
    V = A + B
    O = bytes(range(0x20, 0x40))
    C = bytes(range(0x40, 0x60))
    Z = lambda m: b"\x00" * m
    J = 0x12345
    j = bytes.fromhex("4523010000000000")
    g = 4096 * 2 + 5
    i = J >> 7
    i_b = bytes.fromhex("4602000000000000")

    M = bytes.fromhex("0080ff")
    k4 = kdf_salt_input(V, O, C)
    k6 = kdf_msg_input(O, C)
    k_salt = blake3.keyed_hash(V, k4)
    k_1 = blake3.keyed_hash(V, k6)

    cases = [
        (1, prf_pair_input(0xFF, 0, J, g >> 1), bytes.fromhex("5601ff00") + j + bytes.fromhex("02100000")),
        (2, prf_pair_input(1, 1, i, 5 >> 1), bytes.fromhex("56010101") + i_b + bytes.fromhex("02000000")),
        (3, prf_key_input(J), bytes.fromhex("56020000") + j + bytes.fromhex("00000000")),
        (4, k4, bytes.fromhex("5603") + Z(30) + V + O + C),
        (5, blake3.keyed_hash(k_salt, M), blake3.keyed_hash(k_salt, bytes.fromhex("0080ff"))),
        (6, k6, bytes.fromhex("5604") + Z(30) + O + C),
        (7, h_subset_input(J, A, V), bytes.fromhex("56050000") + j + A + V),
        (8, blake3.keyed_hash(k_1, M), blake3.keyed_hash(k_1, bytes.fromhex("0080ff"))),
        (9, fors_leaf_input(J, g, A), bytes.fromhex("56060000") + j + bytes.fromhex("05200000") + A),
        (10, chain_step_input(1, 5, i, 9, A), bytes.fromhex("56070105") + i_b + bytes.fromhex("09000000") + A),
        (11, wots_otk_node_input(1, 4, i, 0, A, B), bytes.fromhex("56080104") + i_b + bytes.fromhex("00000000") + A + B),
        (12, node_input(0xFF, 2, J, g >> 3, A, B), bytes.fromhex("5609ff02") + j + bytes.fromhex("00040000") + A + B),
        (13, h_commit_node_input(1, J, 2, A, B), bytes.fromhex("560a0001") + j + bytes.fromhex("02000000") + A + B),
    ]
    for num, got, want in cases:
        if got != want:
            raise RuntimeError(f"Spec Section 5 KAT #{num} mismatch: got {got.hex()} != want {want.hex()}")

    d_zero = encode_wots(b"\x00" * 16)
    if d_zero != [0] * 22 + [42, 21]:
        raise RuntimeError(f"Winternitz zero boundary mismatch: {d_zero}")
    d_ff = encode_wots(b"\xff" * 16)
    if d_ff != [63] * 21 + [3, 60, 0]:
        raise RuntimeError(f"Winternitz ff boundary mismatch: {d_ff}")


def main(argv):
    if len(argv) == 2 and argv[1] == "kat":
        check_spec_kat_vectors()
        print("13 Section 5 KAT vectors + 2 Winternitz boundary vectors PASSED")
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
