# BLINCS-128 Specification (`BLINCS-BLAKE3-q1e9-128-w4c-f16a9-t4-7-8-16`, `PID = 0x60`)

> **Pre-1.0 — Experimental & Unsupported.** This document specifies the `blincs` and `blincs-verify` crates' implementation of **`BLINCS-128`** (normative suite **`BLINCS-BLAKE3-q1e9-128-w4c-f16a9-t4-7-8-16`**, **`PID = 0x60`**, locked in [servil-software-factory/blincs #17](https://github.com/servil-software-factory/blincs/issues/17), 5-way cross-verified across `Signet`, `#![no_std]` `CompactSignet`, `#![no_std]` `blincs-verify` slice and streaming paths, and pure-Python `reference/blincs.py` against `test_vectors/blincs_0x60_kat.json`), plus the deterministic 32-byte master-seed expansion and lock-free local randomness state file with per-call OS CSPRNG + fast-key-erasure ratcheting. **Crash-only memory retention:** `blincs` intentionally preserves its crash-only / zero-`Drop` policy. **No independent human cryptographic audit has been performed.**

---

## 1. Parameters and Byte Conventions

| Parameter | Value |
|---|---|
| Suite identifier | `BLINCS-BLAKE3-q1e9-128-w4c-f16a9-t4-7-8-16` |
| Protocol identifier byte (`PID`) | `0x60` |
| Signing budget ($q_s$) | $10^9$ signatures per key pair ($\ge 128$ b classical at $q = 10^9$; $\ge 64$ b at $q = 10^{11}$) |
| Public node, chain state, forest leaf secret width ($n$) | `16` bytes (`128` bits) |
| Secret seed $S$, verifying key $v$, derived VK key $K_V$, salt $R$, `opt_rand`, digest $\mu$, subset digest $X_0$ width ($\kappa$) | `32` bytes (`256` bits) |
| Public seed `pk_seed`, public root `root` | `16` bytes each |
| Verifying key $v$ (`SignetId`) | `pk_seed \|\| root` (`32` bytes) |
| Public compression key $P$ | `pk_seed(16) \|\| b"BLINCS-128-PUB\0"(15) \|\| 0x60(1)` (`32` bytes) |
| Derived verifying-key binding key $K_V$ | `0x1 K_V(P; root)` (`32` bytes) |
| Bottom address width ($H$) | `31` bits ($j \in [0, 2^{31})$) |
| FORS forest | $k = 16$ binary trees of height $a = 9$ ($T = 512$ leaves/tree, $8{,}192$ leaves total), message grinding $g_f = 14$ zero bits in `le16(X_0[4..6]) & 0x3FFF == 0` |
| Hypertree layers ($d = 3$), bottom to top | Heights $(h_0, h_1, h_2) = (7, 8, 16)$, shifts $(0, 7, 15)$; L2 checkpointed at $h = 8$ (`top_mid`) for 9 lockstep verification waves `[20 × 7, 19, 16]` |
| Zero-table `WOTS+C` (`w`, `L`, $\sigma$, `ctr_w`) | $w = 4$ (3 chain steps), $L = 64$ (32 PRF pairs), exact base-4 digit sum $\sigma = 68$ ($E[\text{tries}] = 3{,}124$), normative smallest canonical counter $0 \le \text{ctr}_w < 2^{21}$, zero lookup tables |
| 4-ary single-block tree folding (`WOTS_OTK`, `H_COMMIT`) | `WOTS_OTK`: `64 -> 16 -> 4 -> 1` (21 compressions); `H_COMMIT`: `16 -> 4 -> 1` (5 compressions); every compression is strictly $\le 64$ B (`flags = 27`) |
| Fixed signature length (`Imprint`) | **`6,240` bytes** (single-pass forward-streaming wave-major wire layout, zero padding bytes) |
| Informative layer-2 signing caches | Host `Signet`: `h = 1..=16` binary heap (`65,536` slots, `1.0 MiB`); `#![no_std]` `CompactSignet`: `h = 7..=16` (`1,024` slots, `16 KiB`) |

**Notation.** Multi-byte integers are unsigned little-endian. Write `||` for byte concatenation. Every structured domain (`0x1..0xD`) invokes a single BLAKE3 root compression (`CHUNK_START | CHUNK_END | ROOT | KEYED_HASH`, `flags = 27`) on an input of length $\le 64$ bytes with a 64-bit block counter $t < 2^{58}$ (`bits [63:58] = 0`). Because $t < 2^{58}$, every structured call is bit-for-bit identical to standard unmodified BLAKE3 keyed XOF sought to byte offset $64 \cdot t$:

```text
CompressAt(K, I, t) == BLAKE3_Keyed_XOF(K, I)[64*t .. 64*t + 32]
```

A 16-byte output takes the first 16 bytes (`[..16]`). Two full-message domains (`H_SALT` under $K_{\text{salt}}$ and `H_MSG` under $K_1$) invoke standard keyed BLAKE3 directly on the raw message $M$ from byte 0 (`t = 0`, arbitrary streaming length).

**Terminology.** `blincs` calls the signing key **`Signet`** (or **`CompactSignet`** in `#![no_std]`), its 32-byte verifying key $v = \text{pk\_seed} \parallel \text{root}$ a **`SignetId`**, and the 6,240-byte signature an **`Imprint`**. Application-level domain separation belongs in the caller's message framing (no separate `ctx32`/`Context` parameter).

---

## 2. Key-Derivation Contexts

`blincs` uses `DERIVE_KEY` with 7 distinct UTF-8 context strings for deterministic 32-byte master-seed expansion, key generation, and the local randomness state file:

| Name | Context string |
|---|---|
| `SECRET_SEED` | `"BLINCS-BLAKE3-q1e9-128-w4c-f16a9-t4-7-8-16 secret seed"` |
| `PUBLIC_SEED` | `"BLINCS-BLAKE3-q1e9-128-w4c-f16a9-t4-7-8-16 public seed"` |
| `GENERATE_SIGNET` | `"BLINCS-BLAKE3-q1e9-128-w4c-f16a9-t4-7-8-16 generate signet"` |
| `MIX` | `"BLINCS 2026-12-07 randomness: mix"` |
| `NEXT_SEED` | `"BLINCS 2026-12-07 randomness: next seed"` |
| `RUN_KEY` | `"BLINCS 2026-12-07 randomness: key of this run"` |
| `KEYGEN_KEY` | `"BLINCS 2026-12-07 randomness: keygen key"` |

---

## 3. Keyed BLAKE3 Counter-Tweak Domains (`0x1..0xD`, All $t < 2^{58}$)

Every structured domain places its 4-bit domain identifier `DOM` in bits `[57:54]` of the 64-bit BLAKE3 counter $t$, leaving bits `[63:58] = 0` so $t < 2^{58}$ everywhere.

| Key (32 B) | Domain (`t[57:54]`) | Counter $t$ bit layout | Input layout | Input B | Output B |
|---|---|---|----|---:|---:|
| `P` | `0x1 K_V` | `(0x1 << 54) \| (PID << 46)` | `root` | 16 | 32 |
| `K_V` | `0x2 K_1` | `(0x2 << 54) \| (PID << 46)` | `R` | 32 | 32 |
| `K_V` | `0x3 H_SUBSET` | `(0x3 << 54) \| (PID << 46) \| ctr_f` | `mu` | 32 | 32 |
| `S` | `0x4 FORS_PRF` | `(0x4 << 54) \| (PID << 46) \| (j << 12) \| pair` | empty `""` | 0 | 32 |
| `P` | `0x5 FORS_LEAF` | `(0x5 << 54) \| (j << 13) \| leaf` | `sk_leaf` | 16 | 16 |
| `P` | `0x6 FORS_NODE` | `(0x6 << 54) \| (j << 16) \| (h << 12) \| u` | `L \|\| R'` | 32 | 16 |
| `P` | `0x7 H_COMMIT` | `(0x7 << 54) \| (j << 4) \| (lvl << 2) \| q` | `C0 \|\| C1 \|\| C2 \|\| C3` | 64 | 16 |
| `S` | `0x8 WOTS_PRF` | `(0x8 << 54) \| (PID << 46) \| (layer << 36) \| (gi << 5) \| pair` | empty `""` | 0 | 32 |
| `P` | `0x9 WOTS_CHAIN` | `(0x9 << 54) \| (layer << 39) \| (gi << 8) \| (c << 2) \| step` | `state` | 16 | 16 |
| `P` | `0xA WOTS_OTK` | `(0xA << 54) \| (layer << 37) \| (gi << 6) \| (lvl << 4) \| q` | `C0 \|\| C1 \|\| C2 \|\| C3` | 64 | 16 |
| `P` | `0xB HT_NODE` | `(0xB << 54) \| (layer << 44) \| (tree << 20) \| (h << 15) \| u` | `L \|\| R'` | 32 | 16 |
| `P` | `0xC H_WOTS` | `(0xC << 54) \| (layer << 52) \| (gi << 21) \| ctr_w` | `val` | 16 | 16 |
| `S` | `0xD KDF_SALT` | `(0xD << 54) \| (PID << 46)` | `vk(32) \|\| opt_rand(32)` | 64 | 32 |

Additionally, raw message hashing uses `H_SALT`: `Keyed(K_salt, M) -> R (32 B)` and `H_MSG`: `Keyed(K_1, M) -> mu (32 B)`.

**Secret pair extraction.** `0x4 FORS_PRF` (`pair in 0..4096`) and `0x8 WOTS_PRF` (`pair in 0..32`) output 32 bytes: `[0..16)` is the even 16-byte secret and `[16..32)` is the odd 16-byte secret.

---

## 4. Challenge Grinding, `WOTS+C`, 4-ary Commitments, and Hypertree Addressing

1. **Verifying-key binding (`0x1 K_V`, `0x2 K_1`):** $P = \text{pk\_seed} \parallel \text{b"BLINCS-128-PUB\0"} \parallel \text{0x60}$, $K_V = \text{CompressAt}(P, \text{root}, t_{\text{K\_V}})$, $K_1 = \text{CompressAt}(K_V, R, t_{\text{K\_1}})$, $\mu = \text{Keyed}(K_1, M)$.
2. **Subset challenge grinding (`0x3 H_SUBSET`):** Signer MUST select the **normative smallest** `ctr_f >= 0` such that $X_0 = \text{CompressAt}(K_V, \mu, t_{\text{H\_SUBSET}}(\text{ctr\_f}))$ satisfies `le16(X_0[4..6]) & 0x3FFF == 0`. Verifier checks this single counter directly (1 compression).
   - Bottom address: `j = le32(X_0[0..4]) & 0x7FFF_FFFF` (31 bits).
   - FORS indices ($m \in 0..16$): 9-bit unsigned little-endian chunks starting at bit $9m$ of `X_0[8..26]` (`144` bits).
3. **FORS forest & 4-ary `H_COMMIT`:** Global leaf index is `leaf = 512 * m + fors_idx[m]`. Hash raw leaf via `0x5 FORS_LEAF`, climb heights $h = 1..=9$ via `0x6 FORS_NODE` (`u = leaf >> h`), then fold the 16 tree roots via 4-ary `0x7 H_COMMIT`: `lvl=0` (`q = 0..4`, `16 -> 4`) and `lvl=1` (`q = 0`, `4 -> 1`) to yield `val0`.
4. **Zero-table `WOTS+C` (`0xC H_WOTS`, `0x9 WOTS_CHAIN`, `0xA WOTS_OTK`):**
   - For layer $l \in \{0, 1, 2\}$, global key index `gi`, and 16-byte target `val`: signer MUST select the **normative smallest** `ctr_w` in `0..2^21` such that the 64 base-4 (2-bit LE) digits of $D = \text{CompressAt}(P, \text{val}, t_{\text{H\_WOTS}}(l, \text{gi}, \text{ctr\_w}))[..16]$ sum to exactly $\sigma = 68$.
   - Verifier rejects `ctr_w >= 2^21` or `sum(digits) != 68`.
   - Chain $c \in 0..64$ starts at `z_0` from `0x8 WOTS_PRF` and advances via `z_{s+1} = CompressAt(P, z_s, t_wots_chain(l, gi, c, s))[..16]` for $s \in \{0, 1, 2\}$. Signer releases `z_{3 - d_c}` (`3 - d_c` steps); verifier advances `d_c` steps from `3 - d_c` to `z_3` (exact sum `68` per layer, `204` total across 3 layers).
   - Fold the 64 endpoints via 4-ary `0xA WOTS_OTK`: `lvl=0` (`q = 0..16`, `64 -> 16`), `lvl=1` (`q = 0..4`, `16 -> 4`), `lvl=2` (`q = 0`, `4 -> 1`).
5. **Hypertree addressing (`[7, 8, 16]`):**
   - Layer 0 (`h = 7`): `gi = j`, `tree = j >> 7`, `leaf = j & 0x7F`.
   - Layer 1 (`h = 8`): `gi = j >> 7`, `tree = j >> 15`, `leaf = (j >> 7) & 0xFF`.
   - Layer 2 (`h = 16`): `gi = j >> 15`, `tree = 0`, `leaf = j >> 15`. Split into `L2_lo` ($h = 1..=8$ climbing to `top_mid`) and `L2_hi` ($h = 9..=16$ climbing from `top_mid` to `root`).

---

## 5. Wire Layout (`6,240` Bytes) and Exact Verifier Compression Count

| Half-open byte interval | Length (B) | Contents |
|---|---:|---|
| `[0, 32)` | 32 | Salt `R` (first for single-pass streaming `K_1` derivation) |
| `[32, 36)` | 4 | `ctr_f` (`u32` LE, smallest valid `H_SUBSET` counter) |
| `[36, 48)` | 12 | `ctr_w[0..3]` (`3 × u32` LE, each `< 2^21`, smallest valid `H_WOTS` counter) |
| `[48, 112)` | 64 | Checkpoints `[val0, root_l0, root_l1, top_mid]` (`4 × 16 B`) |
| `[112, 368)` | 256 | FORS raw leaves (`16 × 16 B`) |
| `[368, 3440)` | 3,072 | `WOTS+C` signatures (`3 × 64 × 16 B`: L0, L1, L2) |
| `[3440, 6240)` | 2,800 | Wave-major Merkle siblings (`175 × 16 B`): `w = 0..7` (`7 × 20`: `FORS[0..16], L0, L1, L2_lo, L2_hi`), `w = 7` (`19`: `FORS[0..16], L1, L2_lo, L2_hi`), `w = 8` (`16`: `FORS[0..16]`) |

**Exact zero-variance Verifier compression count (`64 B` message):** `1 (K_V) + 1 (K_1) + 1 (H_MSG) + 1 (H_SUBSET) + 3 (H_WOTS) + 204 (WOTS_CHAIN) + 63 (WOTS_OTK) + 16 (FORS_LEAF) + 175 (9 Merkle waves) + 5 (H_COMMIT) = 470` compressions (`469` with cached `K_V`).

---

## 6. Signer Randomness State File

`Randomness` supplies 32-byte `opt_rand` draws by mixing per-call OS CSPRNG output (`getrandom(2)` / `getentropy`) with a fast-key-erasure ratcheting key seeded from a private 32-byte regular state file (`0600` on Unix) via `MIX`, `NEXT_SEED`, `RUN_KEY`, and `KEYGEN_KEY`. Counter exhaustion panics fail-closed without wrapping.

---

## 7. Conformance Test Vectors

Canonical test vectors in `test_vectors/blincs_0x60_kat.json` (`SHA-256: 9e21c2ebac22e5d40d421f6373d0a00456273015ae440fe2ef498f5722ffd66f`) pin `pk_seed`, `root`, `K_V`, and full 6,240-byte deterministic signatures across `Signet`, `CompactSignet`, `blincs-verify` (slice + streaming), and pure-Python `reference/blincs.py` alongside negative tamper & canonicality checks (`ctr_w >= 2^21`, non-canonical sum, checkpoint mismatch, leaf/WOTS/Merkle bit flips).
