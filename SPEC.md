# BLINCS Specification (`BLINCS-BLAKE3-q40-7-7-7-7-14`, `PID = 0x56`)

> **Pre-1.0 — Experimental & Unsupported.** This document specifies Signet's implementation of the normative **`BLINCS-BLAKE3-q40-7-7-7-7-14` (`PID = 0x56`)** specification ([`BLINCS_SPEC.pdf`](https://github.com/servil-software-factory/blincs-paper/blob/f7345a6a3bf3341c558b162c52fe16b099eba98c/BLINCS_SPEC.pdf), release `v2026.12`, SHA-256 `79b9c356ef64263eaccb31085fe30c9c08c70a3593f84904d02eefc5a878bb09`, BLAKE3 `13ffc688a02e2efede3a694ad57c81e9e91f9cfc948af04b0d73fe5cebc1d7cf`, cross-verified against `blincs_0x56_kat.json`), plus Signet's deterministic 32-byte master-seed expansion, variable-length `Context` mapping, and lock-free local randomness state file. **Note on §5.6 zeroization:** Signet intentionally preserves its crash-only / zero-`Drop` policy (no explicit zeroization on drop). **No independent human cryptographic audit has been performed.** Do not rely on Signet / BLINCS to protect production assets.

---

## 1. Parameters and Byte Conventions

| Parameter | Value |
|---|---|
| Suite identifier | `BLINCS-BLAKE3-q40-7-7-7-7-14` |
| Protocol identifier byte (`PID`) | `0x56` |
| Maximum signing budget $q_s$ | $2^{40}$ signatures per key pair |
| Public node, chain state, forest secret, subset key width ($n$) | `16` bytes (`128` bits) |
| Secret seed $S$, verifying key $v$, salt $R$, `opt_rand`, context `ctx32`, digest $\mu$ width ($\kappa$) | `32` bytes (`256` bits) |
| Public seed `pk_seed`, public root `root` | `16` bytes each |
| Verifying key $v$ (`SignetId`) | `pk_seed \|\| root` (`32` bytes) |
| Public compression key $P$ | `pk_seed \|\| 0^16` (`32` bytes) |
| Bottom address width ($h$) | `42` bits ($J \in [0, 2^{42})$) |
| FORS forest | $k = 15$ binary trees of height $a = 12$ ($t = 4{,}096$ leaves/tree, $61{,}440$ leaves total) |
| Hypertree layers ($d = 5$), bottom to top | Heights $(h_0, h_1, h_2, h_3, h_4) = (7, 7, 7, 7, 14)$, shifts $(0, 7, 14, 21, 28)$ |
| Winternitz base ($w$), chains ($\mathrm{len}$), max steps | $w = 64$, $\mathrm{len} = 24$ ($\mathrm{len}_1 = 22$, $\mathrm{len}_2 = 2$), $w - 1 = 63$ |
| Fixed signature length (`Imprint`) | **`5,760` bytes** (`5.625 KiB`, zero padding bits) |
| Optional layer-4 internal-node signing cache | `16,383` nodes (`262,128` bytes; Signet holds a 1-indexed `16,384`-slot `256 KiB` heap) |

**Notation.** All multi-byte integers are unsigned little-endian. Write `||` for byte concatenation, `0^m` for `m` zero bytes, and `le_k(x)` for the fixed-width `k`-bit little-endian encoding of `x`. Write `Keyed(K, I)` for BLAKE3 keyed hash (`KEYED_HASH`) on byte string `I` under 32-byte key `K`; a 16-byte output is the **first** 16 bytes (`[..16]`) of the 32-byte digest. Write `Derive(ctx, M)` for BLAKE3 key derivation (`DERIVE_KEY`). No XOF mode is used.

**Terminology.** Signet calls the signing key a **`Signet`**, its 32-byte verifying key $v = \text{pk\_seed} \parallel \text{root}$ a **`SignetId`**, and the 5,760-byte signature an **`Imprint`**.

**Application context (`ctx32` and `Context`).** Normative BLINCS takes a fixed 32-byte context `ctx32` alongside the message $M$ (`0^32` when no context is used). Signet's `Context` type supports both:
- Raw 32-byte normative contexts via `Context::from_ctx32(&[u8; 32])` (passed directly as `ctx32`).
- Variable-length FIPS 204/205–style labels (`0..=255` bytes) via `Context::new` / `Context::try_new`: empty (`Context::EMPTY`, `b""`) maps to `ctx32 = 0^32`, and any non-empty label maps via `Derive("BLINCS-ctx32-v1", ctx)` (matching the example in `BLINCS_SPEC.pdf` §1).

---

## 2. Key-Derivation Contexts

Normative BLINCS uses `KEYED_HASH` for all 12 core domains in Section 3. Signet uses `DERIVE_KEY` with 8 distinct UTF-8 context strings for variable-length `Context` hashing, deterministic expansion of a 32-byte master seed into independent `(S, pk_seed)`, key generation, and the local randomness state file:

| Name | Context string |
|---|---|
| `CTX32` | `"BLINCS-ctx32-v1"` |
| `SECRET_SEED` | `"Signet BLINCS-BLAKE3-q40-7-7-7-7-14 2026-12-03 secret seed"` |
| `PUBLIC_SEED` | `"Signet BLINCS-BLAKE3-q40-7-7-7-7-14 2026-12-03 public seed"` |
| `GENERATE_SIGNET` | `"Signet BLINCS-BLAKE3-q40-7-7-7-7-14 2026-12-03 generate signet"` |
| `MIX` | `"Signet 2026-11-28 randomness: mix"` |
| `NEXT_SEED` | `"Signet 2026-11-28 randomness: next seed"` |
| `RUN_KEY` | `"Signet 2026-11-28 randomness: key of this run"` |
| `KEYGEN_KEY` | `"Signet 2026-11-28 randomness: keygen key"` |

---

## 3. Keyed BLAKE3 Domains

Define the 12-byte structured prefix:

```text
D(t, a, b, i) = 0x56 || t || a || b || le64(i)
```

where `0x56` (`PID`), `t`, `a`, and `b` are 1-byte fields. Let `L, R'` denote ordered 16-byte children and `s', z` denote 16-byte values.

| Key (32 B) | Tag & Domain | Input layout | Input B | Output B | Comps |
|---|---|---|---:|---:|---:|
| `S` | `0x01 PRF_PAIR` | `D(0x01, l, role, i) \|\| le32(pair)` | 16 | 32 | 1 |
| `S` | `0x02 PRF_KEY` | `D(0x02, 0, 0, J) \|\| 0^4` | 16 | 16 | 1 |
| `S` | `0x03 KDF_SALT` | `56 03 \|\| 0^30 \|\| v \|\| opt_rand \|\| ctx32` | 128 | 32 | 2 |
| `K_salt` | `H_SALT` (raw) | raw message `M` | `\|M\|` | 32 | `c(\|M\|)` |
| `v` | `0x04 KDF_MSG` | `56 04 \|\| 0^30 \|\| R \|\| ctx32` | 96 | 32 | 2 |
| `v` | `0x05 H_SUBSET` | `56 05 \|\| 0^2 \|\| le64(J) \|\| K_J \|\| mu` | 60 | 32 | 1 |
| `K_1` | `H_MSG` (raw) | raw message `M` | `\|M\|` | 32 | `c(\|M\|)` |
| `P` | `0x06 FORS_LEAF` | `D(0x06, 0, 0, J) \|\| le32(g) \|\| s'` | 32 | 16 | 1 |
| `P` | `0x07 CHAIN_STEP` | `D(0x07, l, c, i) \|\| le32(p) \|\| z` | 32 | 16 | 1 |
| `P` | `0x08 WOTS_OTK_NODE` | `D(0x08, l, h, i) \|\| le32(u) \|\| L \|\| R'` | 48 | 16 | 1 |
| `P` | `0x09 NODE` | `D(0x09, l, h, tree) \|\| le32(u) \|\| L \|\| R'` | 48 | 16 | 1 |
| `P` | `0x0A H_COMMIT_NODE` | `D(0x0A, 0, h, J) \|\| le32(u) \|\| L \|\| R'` | 48 | 16 | 1 |

The two raw-message domains (`H_SALT` and `H_MSG`) carry no serialized prefix tag and hash `M` directly from byte 0. For an `m`-byte message, the BLAKE3 compression count is `c(0) = 1` and `c(m) = ceil(m / 64) + ceil(m / 1024) - 1` for `m > 0`.

**Secret pair extraction.** `PRF_PAIR` outputs 32 bytes: bytes `[0..16)` give the even-indexed 16-byte secret, and bytes `[16..32)` give the odd-indexed 16-byte secret.
- For FORS leaf `g in [0, 61440)` at bottom address `J`: `(l, role, i, pair) = (0xFF, 0x00, J, g >> 1)`.
- For Winternitz chain `c in [0, 24)` at layer `l in [0, 5)` and global layer key index `i`: `(l, role, i, pair) = (l, 0x01, i, c >> 1)`.

---

## 4. Forest, Commitment, Hypertree, and Winternitz Encoding

### 4.1 Message Digestion, Bottom Address, and FORS Forest

1. **Bottom address `J`:** Decode `mu[0..8]` as unsigned little-endian `u64` and take the low 42 bits: `J = le64decode(mu[0..8]) & ((1 << 42) - 1)`.
2. **Subset indices:** Compute `X = H_SUBSET(v; J, K_J, mu)` (`32` B). Number bits of `X` from 0, least-significant bit first within each byte. For `r = 0..15`, bits `12r .. 12r + 12` form the 12-bit leaf index `x_r in [0, 4096)` in tree `r`; the top 76 bits of `X` are unused.
3. **FORS trees:** Global leaf index is `g = 4096 * r + x_r`. Hash leaf secret `s'` via `FORS_LEAF(P; J, g, s')`. Climb child heights `h = 0..12` via `NODE(P; 0xFF, h, J, g >> (h + 1), L, R')`, ordering `(running, sibling)` when `((g >> h) & 1) == 0` and `(sibling, running)` when `1`.
4. **FORS commitment:** Fold the 16-element leaf array `(K_J, root_0, ..., root_14)` via a 4-level complete binary tree of 15 calls to `H_COMMIT_NODE(P; 0, h, J, u, L, R')` (`h in 0..4`, `u in 0..2^(3-h)`) to obtain the 16-byte layer-0 target `val_0`.

### 4.2 Base-64 Winternitz Encoding and Endpoint Fold

Given a 16-byte target `y`, interpret `y` as little-endian `u128` `Y` and compute 24 base-64 digits `(v_0, ..., v_23)`:
- `v_c = (Y >> (6 * c)) & 63` for `0 <= c < 22` (note `v_21 in 0..=3`),
- `s = sum_{c=0..22} (63 - v_c) in [60, 1386]`,
- `v_22 = s & 63`, `v_23 = s >> 6 in [0, 21]`.

Chain `c in 0..24` has states `z_0, ..., z_63`, where `z_0` comes from `PRF_PAIR` and `z_{p+1} = CHAIN_STEP(P; l, c, i, p, z_p)` for `p = 0..63`. Signing releases `z_{63 - v_c}`; verification advances `v_c` steps from `63 - v_c` to `z_63`. The verifier step sum `V = sum_{c=0..24} v_c = 1386 - 63 * floor(s / 64)` has exact minimum `63`, mean `90,279 / 128 = 705.3046875`, and maximum `1,386`.

The 24 endpoints `z_63` fold into a 16-byte Winternitz public key via 23 calls to `WOTS_OTK_NODE`:
- `h = 0`: `24 -> 12` (`u = 0..12`, 12 calls)
- `h = 1`: `12 -> 6` (`u = 0..6`, 6 calls)
- `h = 2`: `6 -> 3` (`u = 0..3`, 3 calls)
- `h = 3`: pair nodes `(0, 1)` (`u = 0`, 1 call) -> `d0`; promote node `2` unchanged (zero hash calls)
- `h = 4`: pair `(d0, promoted node 2)` (`u = 0`, 1 call) -> WOTS public key.

### 4.3 Five-Layer Hypertree Addressing

At layer `l in 0..5` with cumulative shift `s_l = 7 * l` (`[0, 7, 14, 21, 28]`):
- Global layer key index: `i = J >> s_l` (used in `PRF_PAIR`, `CHAIN_STEP`, `WOTS_OTK_NODE`).
- Subtree identifier: `tree = i >> h_l` (`tree = 0` at layer `4`).
- Local leaf index: `k_l = i & ((1 << h_l) - 1)`.
- Merkle climb: for child height `h = 0..h_l`, invoke `NODE(P; l, h, tree, k_l >> (h + 1), L, R')`, ordering left/right by path bit `(k_l >> h) & 1`.

---

## 5. Algorithms, Wire Layout, and Exact Compression Counts

### 5.1 Key Generation, Signing, and Verification

- **Master seed expansion (Signet):** Given a 32-byte master `seed`, Signet derives independent uniform `S = Derive(SECRET_SEED, seed)` (32 B) and `pk_seed = Derive(PUBLIC_SEED, seed)[..16]` (16 B). `Signet::generate(&rng)` constructs `seed = Derive(GENERATE_SIGNET, rng.draw_for_keygen() || os_randomness)`.
- **`KeyGen(S, pk_seed)`:** Set `P = pk_seed || 0^16`. Compute all `16,384` layer-4 Winternitz public keys (`1,547` compressions/leaf) and fold the height-14 Merkle tree (`16,383` `NODE` calls) to obtain `root`. Output `v = pk_seed || root` (`32` B) and retain `(S, v)` plus the `16,383`-node internal Merkle cache (`262,128` bytes; `16,384` 1-indexed slots = `256 KiB` in memory).
- **`Sign(S, v, cache, ctx32, M, opt_rand)`:**
  1. Compute `K_salt = KDF_SALT(S; v, opt_rand, ctx32)` and `R = H_SALT(K_salt; M)`.
  2. Compute `K_1 = KDF_MSG(v; R, ctx32)`, `mu = H_MSG(K_1; M)`, `J = low_42(mu)`, `K_J = PRF_KEY(S; J)`, and `X = H_SUBSET(v; J, K_J, mu)`.
  3. Build the 15 FORS trees at `J`, emit 15 × 208-byte records, and fold `(K_J, root_0..14)` -> `val_0`.
  4. For `l = 0..4`: build height-7 subtree `(l, tree)`, emit active leaf's 24 Winternitz states + 7 siblings, set `val_{l+1}` to subtree root.
  5. At layer `4`: compute active leaf's 24 Winternitz states and height-0 sibling leaf `k_4 ^ 1`, read remaining 13 siblings from the `256 KiB` internal-node cache, and emit the 608-byte layer-4 record.
  6. Self-verify before releasing the imprint (`Signet::imprint` executes full `Verify(v, ctx32, M, sig)`; streaming `Signet::imprint_with` verifies `(R, K_J, FORS, HT, root)` against `(R, mu)` after checking identical byte counts across the two streaming passes).
- **`Verify(v, ctx32, M, sig)`:**
  1. Reject unless `|sig| == 5,760`.
  2. Read `R = sig[0..32)` and `K_J = sig[32..48)`. Derive `K_1 = KDF_MSG(v; R, ctx32)`, stream raw `M` **once** to compute `mu = H_MSG(K_1; M)`, extract `J = low_42(mu)`, and compute `X = H_SUBSET(v; J, K_J, mu)`.
  3. Verify the 15 FORS records (`[48..3168)`) -> `root_0..14` -> `val_0`.
  4. Verify hypertree layers `l = 0..5` (`[3168..5760)`) -> `val_5`.
  5. Accept iff `constant_time_eq_16(val_5, v[16..32))`.

### 5.2 Exact Wire Layout (`5,760` Bytes, Zero Padding Bits)

| Half-open byte interval | Length (B) | Contents |
|---|---:|---|
| `[0, 32)` | 32 | Salt `R` |
| `[32, 48)` | 16 | Subset key `K_J` |
| `[48, 3168)` | 3,120 | 15 FORS records (`r = 0..14`), each 208 B: leaf secret (16 B) `\|\|` 12 siblings bottom-to-top (192 B) |
| `[3168, 5152)` | 1,984 | Hypertree layers `l = 0..3`, each 496 B: 24 Winternitz states `z_{63-v_c}` (384 B) `\|\|` 7 siblings bottom-to-top (112 B) |
| `[5152, 5760)` | 608 | Hypertree layer `4`: 24 Winternitz states `z_{63-v_c}` (384 B) `\|\|` 14 siblings bottom-to-top (224 B) |

### 5.3 Exact BLAKE3 Compression Counts

| Operation | Exact formula (`c_M = c(\|M\|)`) | Min / mean / max (`0` or `64` B) | Mean (`1 KiB` / `4 KiB`) |
|---|---|---:|---:|
| `KeyGen` | `16,384 * 1,547 + 16,383` | `25,362,431` (exact) | `25,362,431` |
| `Sign` (spec `256 KiB` cache + self-verify) | `949,619 + 3*c_M + sum_{l=0}^3 V_l` | `949,874` / `952,443.2` / `955,166` | `952,488.2` / `952,641.2` |
| `Verify` | `370 + c_M + sum_{l=0}^4 V_l` | `686` / `3,897.5` / `7,301` | `3,912.5` / `3,963.5` |

*(Note: Signet's SIMD bulk super-wave evaluates all 513 lower-HT+sibling leaves in one fixed-step `hash_chains_32_trunc16` pass and the 120 active Winternitz chains in one `hash_chains_varlen_32_trunc16` pass, adding ~3,200 compressions / `+0.34%` over capturing active lower states mid-wave to keep the hot bulk loop branch-free, with 100% byte-for-byte identical signatures.)*

---

## 6. Signer Randomness State File (Signet)

Signet's lock-free `Randomness` generator supplies 32-byte `opt_rand` draws from a private 32-byte regular state file (`0600` on Unix):
- `mix_pool(prior_salt, system, pid, clock) = Derive(MIX, prefix || system || le32(pid) || clock)`, where `prefix = 0x00` if `prior_salt` is absent else `0x20 || prior_salt`.
- `expand_pool(pool) = (Derive(NEXT_SEED, pool), Derive(RUN_KEY, pool), Derive(KEYGEN_KEY, pool))`.
- Per-imprint draw `count` (`u64`, checked increment panicking on exhaustion): `Keyed(run_key, le64(count))`.
- Keygen draw: `Keyed(keygen_key, le64(count))`.

---

## 7. Known-Answer Serialization Vectors (`BLINCS_SPEC.pdf` §5)

Let `A = 00 01 ... 0f` (16 B), `B = 10 11 ... 1f` (16 B), `V = A || B` (32 B), `O = 20 21 ... 3f` (32 B), `C = 40 41 ... 5f` (32 B), `Z(m) = 0^m`, `J = 0x12345` (`j = 45 23 01 00 00 00 00 00`), `g = 4096 * 2 + 5 = 0x2005`, `i = J >> 7 = 0x246` (`i = 46 02 00 00 00 00 00 00`), and `M = 00 80 ff`.

| # | Domain & test case | Expected input bytes |
|---:|---|---|
| 1 | `PRF_PAIR`, FORS `g = 0x2005` (odd half) | `56 01 ff 00 j 02 10 00 00` |
| 2 | `PRF_PAIR`, Winternitz `l = 1`, chain `5` (odd half) | `56 01 01 01 i 02 00 00 00` |
| 3 | `PRF_KEY`, `J = 0x12345` | `56 02 00 00 j 00 00 00 00` |
| 4 | `KDF_SALT` (128 B, 2 compressions) | `56 03 Z(30) V O C` |
| 5 | `H_SALT`, key `K_salt` | `00 80 ff` |
| 6 | `KDF_MSG` (96 B, 2 compressions) | `56 04 Z(30) O C` |
| 7 | `H_SUBSET` (60 B) | `56 05 00 00 j A V` |
| 8 | `H_MSG`, key `K_1` | `00 80 ff` |
| 9 | `FORS_LEAF`, secret `A` (32 B) | `56 06 00 00 j 05 20 00 00 A` |
| 10 | `CHAIN_STEP`, `l = 1`, chain `5`, position `9` (32 B) | `56 07 01 05 i 09 00 00 00 A` |
| 11 | `WOTS_OTK_NODE`, `l = 1`, final pair `h = 4, u = 0` (48 B) | `56 08 01 04 i 00 00 00 00 A B` |
| 12 | `NODE`, FORS child height `h = 2`, `g >> 3 = 0x400` (48 B) | `56 09 ff 02 j 00 04 00 00 A B` |
| 13 | `H_COMMIT_NODE`, child height `h = 1`, parent `u = 2` (48 B) | `56 0a 00 01 j 02 00 00 00 A B` |

Winternitz boundary digit vectors:
- `y = 0^16`: 22 zero message digits, `s = 1386`, checksum digits `(v_22, v_23) = (42, 21)`, `V = 63`.
- `y = ff^16`: 21 digits of `63`, `v_21 = 3`, `s = 60`, checksum digits `(v_22, v_23) = (60, 0)`, `V = 1,386`.
