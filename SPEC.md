# BLINCS-160-0x5D Specification (`BLINCS-BLAKE3-q40-192-hc16-f16-7-7-7-7-14`, `PID = 0x5D`)

> **Pre-1.0 — Experimental & Unsupported.** This document specifies Signet's implementation of the normative **`BLINCS-BLAKE3-q40-192-hc16-f16-7-7-7-7-14` (`BLINCS-160-0x5D`, `PID = 0x5D`)** specification ([`BLINCS160_SPEC.pdf`](https://github.com/servil-software-factory/blincs-paper/releases/tag/v2026.12), `blincs-paper` release `v2026.12`, conformance KAT `blincs160_0x5d_kat.json` SHA-256 `7f1fe633bf0dbe63428b9e37898f7ea1da7cc446a1e92ed48f967efc83c61053`, BLAKE3 `8a55af74a9352d11c1c51c129de1b15bc90ca346d75df6f7b7b5ff9297f2fe85`), plus Signet's deterministic 32-byte master-seed expansion, variable-length `Context` mapping, and lock-free local randomness state file. Signet intentionally preserves its crash-only / zero-`Drop` policy (Nothing is wiped on drop). **No independent human cryptographic audit has been performed.** Do not rely on Signet / BLINCS-160-0x5D to protect production assets.

---

## 1. Parameters and Byte Conventions

| Parameter | Value |
|---|---|
| Suite identifier | `BLINCS-BLAKE3-q40-192-hc16-f16-7-7-7-7-14` |
| Protocol identifier byte (`PID`) | `0x5D` |
| Maximum signing budget $q_s$ | $2^{40}$ signatures per key pair |
| Public node, chain state, forest secret width ($n$) | `24` bytes (`192` bits = `6 × u32` = `3 × u64`) |
| Secret seed $S$, salt $R$, `opt_rand`, context `ctx32`, digest $\mu$, subset digest $X$, derived keys ($\kappa$) | `32` bytes (`256` bits) |
| Public seed `pk_seed`, public root `root` | `24` bytes each |
| Verifying key $v$ (`SignetId`) | `pk_seed \|\| root` (`48` bytes) |
| Public tree compression key $P$ | `pk_seed \|\| 0^8` (`32` bytes) |
| Derived verifying-key compression key $K_v$ | `KDF_VK(P; root)` (`32` bytes, 1 compression once per key) |
| Bottom address width ($h$) | `42` bits ($J = \mathrm{low}_{42}(X[0..8]) \in [0, 2^{42})$) |
| FORS forest | $k = 16$ binary trees of height $a = 12$ ($t = 4{,}096$ leaves/tree, $65{,}536$ leaves total) |
| Hypertree layers ($d = 5$), bottom to top | Heights $(h_0, h_1, h_2, h_3, h_4) = (7, 7, 7, 7, 14)$, shifts $(0, 7, 14, 21, 28)$ |
| Hypercube Winternitz (`HC16`) base ($w$), chains ($\mathrm{len}$), fixed sum ($\Sigma$) | $w = 16$, $\mathrm{len} = 52$ (even, 26 `PRF_PAIR` calls), $w - 1 = 15$, $\Sigma = 270$ exact |
| Fixed signature length (`Imprint`) | **`12,272` bytes** (`11.984 KiB`, zero padding bits, 8-byte aligned throughout) |
| Optional layer-4 internal-node signing cache | `16,383` nodes (`393,192` bytes; Signet holds a 1-indexed `16,384`-slot `384 KiB` heap) |

**Notation.** All multi-byte integers are unsigned little-endian. Write `||` for byte concatenation, `0^m` for `m` zero bytes, and `le_k(x)` for the fixed-width `k`-bit little-endian encoding of `x` (`le32`, `le64`). Write `Keyed_m(K, I)` for the first `m` bytes of `BLAKE3_keyed_hash(K, I)` in standard XOF mode (`m in {24, 32, 48}`; `m = 48` executes one root compression with counter `0`). Write `Derive(ctx, M)` for BLAKE3 key derivation (`DERIVE_KEY`).

**Terminology.** Signet calls the signing key a **`Signet`**, its 48-byte verifying key $v = \text{pk\_seed} \parallel \text{root}$ a **`SignetId`**, and the 12,272-byte signature an **`Imprint`**.

**Application context (`ctx32` and `Context`).** Normative BLINCS-160-0x5D takes a fixed 32-byte context `ctx32` alongside the message $M$ (`0^32` when no context is used). Signet's `Context` type supports both:
- Raw 32-byte normative contexts via `Context::from_ctx32(&[u8; 32])` (passed directly as `ctx32`).
- Variable-length FIPS 204/205–style labels (`0..=255` bytes) via `Context::new` / `Context::try_new`: empty (`Context::EMPTY`, `b""`) maps to `ctx32 = 0^32`, and any non-empty label maps via `Derive("BLINCS-ctx32-v1", ctx)` (`BLINCS160_SPEC.pdf` §1).

---

## 2. Key-Derivation Contexts

Normative BLINCS-160-0x5D uses `KEYED_HASH` for all 12 core domains in Section 3 (10 numbered tags plus raw `H_SALT` and `H_MSG`). Signet uses `DERIVE_KEY` with 8 distinct UTF-8 context strings for variable-length `Context` hashing, deterministic expansion of a 32-byte master seed into independent `(S, pk_seed)`, key generation, and the local randomness state file:

| Name | Context string |
|---|---|
| `CTX32` | `"BLINCS-ctx32-v1"` |
| `SECRET_SEED` | `"Signet BLINCS-BLAKE3-q40-192-hc16-f16-7-7-7-7-14 2026-12-05 secret seed"` |
| `PUBLIC_SEED` | `"Signet BLINCS-BLAKE3-q40-192-hc16-f16-7-7-7-7-14 2026-12-05 public seed"` |
| `GENERATE_SIGNET` | `"Signet BLINCS-BLAKE3-q40-192-hc16-f16-7-7-7-7-14 2026-12-05 generate signet"` |
| `MIX` | `"Signet 2026-11-28 randomness: mix"` |
| `NEXT_SEED` | `"Signet 2026-11-28 randomness: next seed"` |
| `RUN_KEY` | `"Signet 2026-11-28 randomness: key of this run"` |
| `KEYGEN_KEY` | `"Signet 2026-11-28 randomness: keygen key"` |

---

## 3. Keyed BLAKE3 Domains

Define the 12-byte structured prefix:

```text
D(t, a, b, i) = 0x5D || t || a || b || le64(i)
```

where `0x5D` (`PID`), `t`, `a`, and `b` are 1-byte fields. Let `L, R'` denote ordered 24-byte children and `s', z` denote 24-byte values.

| Key (32 B) | Tag & Domain | Input layout | Input B | Output B | Comps |
|---|---|---|---:|---:|---:|
| `S` | `0x01 PRF_PAIR` | `D(0x01, l, role, i) \|\| le32(pair)` | 16 | 48 | 1 |
| `S` | `0x03 KDF_SALT` | `5D 03 \|\| 0^14 \|\| v \|\| opt_rand \|\| ctx32` | 128 | 32 | 2 |
| `K_salt` | `H_SALT` (raw) | raw message `M` | `\|M\|` | 32 | `c(\|M\|)` |
| `P` | `0x0B KDF_VK` | `5D 0B \|\| 0^14 \|\| root` | 40 | 32 | 1 |
| `K_v` | `0x04 KDF_MSG` | `5D 04 \|\| 0^30 \|\| R \|\| ctx32` | 96 | 32 | 2 |
| `K_v` | `0x05 H_SUBSET` | `5D 05 \|\| 0^30 \|\| mu` | 64 | 32 | 1 |
| `K_1` | `H_MSG` (raw) | raw message `M` | `\|M\|` | 32 | `c(\|M\|)` |
| `P` | `0x06 FORS_LEAF` | `D(0x06, 0, 0, J) \|\| le32(g) \|\| s'` | 40 | 24 | 1 |
| `P` | `0x07 CHAIN_STEP` | `D(0x07, l, c, i) \|\| le32(p) \|\| z` | 40 | 24 | 1 |
| `P` | `0x08 WOTS_OTK_NODE` | `D(0x08, l, h, i) \|\| le32(u) \|\| L \|\| R'` | 64 | 24 | 1 |
| `P` | `0x09 NODE` | `D(0x09, l, h, tree) \|\| le32(u) \|\| L \|\| R'` | 64 | 24 | 1 |
| `P` | `0x0A H_COMMIT_NODE` | `D(0x0A, 0, h, J) \|\| le32(u) \|\| L \|\| R'` | 64 | 24 | 1 |

The two raw-message domains (`H_SALT` and `H_MSG`) carry no serialized prefix tag and hash `M` directly from byte 0. For an `m`-byte message, the BLAKE3 compression count is `c(0) = 1` and `c(m) = ceil(m / 64) + ceil(m / 1024) - 1` for `m > 0`.

**Secret pair extraction.** `PRF_PAIR` outputs 48 bytes from one root compression in XOF mode: bytes `[0..24)` give the even-indexed 24-byte secret, and bytes `[24..48)` give the odd-indexed 24-byte secret.
- For FORS leaf `g in [0, 65536)` at bottom address `J`: `(l, role, i, pair) = (0xFF, 0x00, J, g >> 1)`.
- For Winternitz chain `c in [0, 52)` at layer `l in [0, 5)` and global layer key index `i`: `(l, role, i, pair) = (l, 0x01, i, c >> 1)`.

---

## 4. Forest, Commitment, Hypertree, and Winternitz Encoding

### 4.1 Message Digestion, Joint `(J, xs)` Derivation, and FORS Forest

1. **Verifying-key compression key `K_v`:** Set `P = pk_seed || 0^8` and compute `K_v = KDF_VK(P; root)` (`32` B, cached per `SignetId`).
2. **Joint `(J, xs)` digest `X`:** Compute `X = H_SUBSET(K_v; mu)` (`32` B) using the 64-byte layout `5D 05 || 0^30 || mu`.
   - **Bottom address `J`:** Decode `X[0..8]` as unsigned little-endian `u64` and take the low 42 bits: `J = le64decode(X[0..8]) & ((1 << 42) - 1)` (the upper 22 bits of `X[0..8]` are unused).
   - **FORS leaf indices `xs`:** Number bits of `X[8..32]` (`192` bits) from 0, least-significant bit first within each byte. For `r = 0..16`, bits `12r .. 12r + 12` form the 12-bit leaf index `x_r in [0, 4096)` in tree `r` (exact 192-bit packing, zero unused bits in `X[8..32]`).
3. **FORS trees:** Global leaf index is `g = 4096 * r + x_r`. Hash leaf secret `s'` via `FORS_LEAF(P; J, g, s')`. Climb child heights `h = 0..12` via `NODE(P; 0xFF, h, J, g >> (h + 1), L, R')`, ordering `(running, sibling)` when `((g >> h) & 1) == 0` and `(sibling, running)` when `1`.
4. **FORS commitment (16 leaves, 15 calls):** Fold `(root_0, ..., root_15)` in adjacent ordered pairs via `H_COMMIT_NODE(P; 0, h, J, u, L, R')` (`h = 0..4`: `16 -> 8 -> 4 -> 2 -> 1`, perfect binary tree) to obtain the 24-byte layer-0 target `val_0`.

### 4.2 Hypercube Constant-Sum Winternitz Encoding (`HC16`) and Endpoint Fold

Given a 24-byte target `y`, interpret `y` as little-endian 192-bit integer `Y in [0, 2^192)` and lexicographically unrank `Y` into the constant-sum slice `S_{52, 16, 270} = {(v_0, ..., v_51) in {0..15}^52 : sum v_c = 270}` (`T[52, 270] > 2^192`, zero checksum, zero grinding).

Chain `c in 0..52` has states `z_0, ..., z_15`, where `z_0` comes from `PRF_PAIR` and `z_{p+1} = CHAIN_STEP(P; l, c, i, p, z_p)` for `p = 0..15`. Signing releases `z_{15 - v_c}`; verification advances `v_c` steps from `15 - v_c` to `z_15`. Every target has exact constant verifier step sum `V = 270` (`1,350` steps across 5 layers).

The 52 endpoints `z_15` fold into a 24-byte Winternitz public key via 51 calls to `WOTS_OTK_NODE`, promoting the trailing unpaired node unchanged at `h in {2, 3}` (`52 -> 26 -> 13 -> 7 -> 4 -> 2 -> 1`).

### 4.3 Five-Layer Hypertree Addressing

At layer `l in 0..5` with cumulative shift `s_l = 7 * l` (`[0, 7, 14, 21, 28]`):
- Global layer key index: `i = J >> s_l` (used in `PRF_PAIR`, `CHAIN_STEP`, `WOTS_OTK_NODE`).
- Subtree identifier: `tree = i >> h_l` (`tree = 0` at layer `4`).
- Local leaf index: `k_l = i & ((1 << h_l) - 1)`.
- Merkle climb: for child height `h = 0..h_l`, invoke `NODE(P; l, h, tree, k_l >> (h + 1), L, R')`, ordering left/right by path bit `(k_l >> h) & 1`.

---

## 5. Algorithms, Wire Layout, and Exact Compression Counts

### 5.1 Key Generation, Signing, and Verification

- **Master seed expansion (Signet):** Given a 32-byte master `seed`, Signet derives independent uniform `S = Derive(SECRET_SEED, seed)` (32 B) and `pk_seed = Derive(PUBLIC_SEED, seed)[..24]` (24 B). `Signet::generate(&rng)` constructs `seed = Derive(GENERATE_SIGNET, rng.draw_for_keygen() || os_randomness)`.
- **`KeyGen(S, pk_seed)`:** Set `P = pk_seed || 0^8`. Compute all `16,384` layer-4 Winternitz public keys (`857` compressions/leaf) and fold the height-14 Merkle tree (`16,383` `NODE` calls) to obtain `root`. Output `v = pk_seed || root` (`48` B), cache `K_v = KDF_VK(P; root)`, and retain `(S, v)` plus the `16,383`-node internal Merkle cache (`393,192` bytes; `16,384` 1-indexed slots = `384 KiB` in memory).
- **`Sign(S, v, cache, ctx32, M, opt_rand)`:**
  1. Compute `K_salt = KDF_SALT(S; v, opt_rand, ctx32)` and `R = H_SALT(K_salt; M)`.
  2. Compute `K_1 = KDF_MSG(K_v; R, ctx32)`, `mu = H_MSG(K_1; M)`, `X = H_SUBSET(K_v; mu)`, `J = low_42(X[0..8])`, and 16 FORS indices from `X[8..32]`.
  3. Build the 16 FORS trees at `J`, emit 16 × 312-byte records, and fold `(root_0..15)` -> `val_0`.
  4. For `l = 0..4`: unrank `val_l`, build height-7 subtree `(l, tree)`, emit active leaf's 52 Winternitz states + 7 siblings, set `val_{l+1}` to subtree root.
  5. At layer `4`: unrank `val_4`, compute active leaf's 52 Winternitz states and height-0 sibling leaf `k_4 ^ 1`, read remaining 13 siblings from the `384 KiB` internal-node cache, and emit the 1,584-byte layer-4 record.
  6. Re-check `KDF_SALT` and all released FORS / active WOTS `PRF_PAIR` secrets (`+148` compressions, default DFA key-extraction defense) and self-verify before releasing the imprint (`Signet::imprint` executes full `Verify(v, ctx32, M, sig)`; streaming `Signet::imprint_with` requires `Fn(&mut Sink)`, runs Pass-1 `H_SALT(K_salt; M)` and Pass-2 parallel `(H_MSG(K_1; M), H_SALT(K_salt; M))`, returning `Err(ImprintError::StreamChanged)` fail-closed if bytes or length changed between passes per §5.4, and verifies against `(R, mu)`). When Cargo feature **`glitch-hardening`** is enabled (off by default, recommended for physically exposed deployments), signing runs two independent passes with a secret-keyed permuted Pass-2 traversal order and checks redundant constant-time equality before pre-release `Verify`.
- **`Verify(v, ctx32, M, sig)`:**
  1. Reject unless `|v| == 48`, `|ctx32| == 32`, and `|sig| == 12,272`.
  2. Read `R = sig[0..32)`. Derive `K_1 = KDF_MSG(K_v; R, ctx32)`, stream raw `M` **once** to compute `mu = H_MSG(K_1; M)`, compute `X = H_SUBSET(K_v; mu)`, and extract `J = low_42(X[0..8])` and 16 FORS indices from `X[8..32]`.
  3. Verify the 16 FORS records (`[32..5024)`) -> `root_0..15` -> `val_0`.
  4. Verify hypertree layers `l = 0..5` (`[5024..12272)`) -> `val_5`.
  5. Accept iff `constant_time_eq_n::<24>(val_5, v[24..48))`.

### 5.2 Exact Wire Layout (`12,272` Bytes, Zero Padding Bits)

| Half-open byte interval | Length (B) | Contents |
|---|---:|---|
| `[0, 32)` | 32 | Salt `R` |
| `[32, 5024)` | 4,992 | 16 FORS records (`r = 0..15`), each 312 B: leaf secret (24 B) `\|\|` 12 siblings bottom-to-top (288 B) |
| `[5024, 10688)` | 5,664 | Hypertree layers `l = 0..3`, each 1,416 B: 52 Winternitz states `z_{15-v_c}` (1,248 B) `\|\|` 7 siblings bottom-to-top (168 B) |
| `[10688, 12272)` | 1,584 | Hypertree layer `4`: 52 Winternitz states `z_{15-v_c}` (1,248 B) `\|\|` 14 siblings bottom-to-top (336 B) |

### 5.3 Exact Zero-Variance BLAKE3 Compression Counts

| Operation | Exact formula (`c_M = c(\|M\|)`) | Exact (`0` or `64` B) | Exact (`1 KiB` / `4 KiB`) |
|---|---|---:|---:|
| `KeyGen` | `16,384 * 857 + 16,383` | `14,057,471` | `14,057,471` |
| `Sign` (spec `384 KiB` cache) | `604,530 + 2*c_M` | `604,532` | `604,562` / `604,664` |
| `Sign` (spec `384 KiB` cache + self-verify) | `606,404 + 3*c_M` | `606,407` | `606,452` / `606,605` |
| `Verify` | `1,874 + c_M` | `1,875` | `1,890` / `1,941` |

*(Signet caches `K_v` inside `SignetId`, saving 1 compression per `Sign` and `Verify`.)*

---

## 6. Signer Randomness State File (Signet)

Signet's lock-free `Randomness` generator supplies 32-byte `opt_rand` draws from a private 32-byte regular state file (`0600` on Unix), matching Section 7.2 of `BLINCS160_SPEC.pdf`:
- `mix_pool(prior_salt, system, pid, clock) = Derive(MIX, prefix || system || le32(pid) || clock)`, where `prefix = 0x00` if `prior_salt` is absent else `0x20 || prior_salt`.
- `expand_pool(pool) = (Derive(NEXT_SEED, pool), Derive(RUN_KEY, pool), Derive(KEYGEN_KEY, pool))`.
- Per-imprint draw `count` (`u64`, checked increment panicking on exhaustion): `Keyed(run_key, le64(count))`.
- Keygen draw: `Keyed(keygen_key, le64(count))`.
