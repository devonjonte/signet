# BLINCS-128 Specification (`BLINCS-BLAKE3-q1e10-128-hc8-f16a10-soa-t3-7-7-7-14`, `PID = 0x5F`)

> **Pre-1.0 — Experimental & Unsupported.** This document specifies Signet's implementation of **`BLINCS-128`** (normative suite **`BLINCS-BLAKE3-q1e10-128-hc8-f16a10-soa-t3-7-7-7-14`**, **`PID = 0x5F`**, approved as the primary `BLINCS-128` suite in [servil-software-factory/signet #12](https://github.com/servil-software-factory/signet/issues/12), 5-way cross-verified across `signet`, `#![no_std]` `CompactSignet`, `#![no_std]` `signet-verify`, `reference/blincs.py`, and Node 24 `reference/blincs.ts` against `test_vectors/blincs_0x5f_kat.json`), plus Signet's deterministic 32-byte master-seed expansion, variable-length `Context` mapping, and lock-free local randomness state file with per-call OS CSPRNG + fast-key-erasure ratcheting. **Note on crash-only memory retention:** Signet intentionally preserves its crash-only / zero-`Drop` policy (nothing is wiped on drop). **No independent human cryptographic audit has been performed.** Do not rely on Signet / BLINCS-128 to protect production assets.

---

## 1. Parameters and Byte Conventions

| Parameter | Value |
|---|---|
| Suite identifier | `BLINCS-BLAKE3-q1e10-128-hc8-f16a10-soa-t3-7-7-7-14` |
| Protocol identifier byte (`PID`) | `0x5F` |
| Maximum signing budget $q_s$ | $10^{10}$ signatures per key pair (`137.5` b classical; $\ge 96$ b through $3.65 \times 10^{11}$, $\ge 80$ b through $9.01 \times 10^{11}$) |
| Public node, chain state, forest secret width ($n$) | `16` bytes (`128` bits) |
| Secret seed $S$, verifying key $v$, derived VK key $K_v$, salt $R$, `opt_rand`, context `ctx32`, digest $\mu$, subset digest $X$ width ($\kappa$) | `32` bytes (`256` bits) |
| Public seed `pk_seed`, public root `root` | `16` bytes each |
| Verifying key $v$ (`SignetId`) | `pk_seed \|\| root` (`32` bytes) |
| Public compression key $P$ | `pk_seed \|\| 0^16` (`32` bytes) |
| Derived verifying-key binding key $K_v$ | `0B KDF_VK(P; root)` (`32` bytes) |
| Bottom address width ($H$) | `35` bits ($J \in [0, 2^{35})$) |
| FORS forest | $k = 16$ binary trees of height $a = 10$ ($t = 1{,}024$ leaves/tree, $16{,}384$ leaves total), level-major (`SoA`) wire layout |
| Hypertree layers ($d = 4$), bottom to top | Heights $(h_0, h_1, h_2, h_3) = (7, 7, 7, 14)$, shifts $(0, 7, 14, 21)$ |
| Hypercube Winternitz (`HC8`) base ($w$), chains ($\mathrm{len}$), fixed sum ($\Sigma$) | $w = 8$, $\mathrm{len} = 48$ (even, 24 `PRF_PAIR` calls), max steps $7$, exact constant sum $\Sigma = 108$ |
| Sibling-less tree folding (`WOTS_OTK_NODE`, `H_COMMIT_NODE`) | Unconditional 3-ary 64-byte single-block nodes (`48 -> 16 -> 6 -> 2 -> 1`, 24 comps; `16 -> 6 -> 2 -> 1`, 8 comps) |
| Fixed signature length (`Imprint`) | **`6,480` bytes** (`6.328125 KiB`, salt-first section-grouped, zero padding bits) |
| Informative layer-3 internal-node signing cache | `16,383` nodes (`262,128` B standard heap, or Signet's `16,512`-slot `264,192 B` = `258 KiB` 2-level van Emde Boas layout) |

**Notation.** All multi-byte integers are unsigned little-endian. Write `||` for byte concatenation, `0^m` for `m` zero bytes, and `le_k(x)` for the fixed-width `k`-bit little-endian encoding of `x`. Write `Keyed(K, I)` for BLAKE3 keyed hash (`KEYED_HASH`) on byte string `I` under 32-byte key `K`; a 16-byte output is the **first** 16 bytes (`[..16]`) of the 32-byte digest. Write `Derive(ctx, M)` for BLAKE3 key derivation (`DERIVE_KEY`). Zero XOF is used anywhere in BLINCS-128; every internal tree, chain, and PRF compression takes a single block (`<= 64` bytes).

**Terminology.** Signet calls the signing key a **`Signet`** (or **`CompactSignet`** in `#![no_std]`), its 32-byte verifying key $v = \text{pk\_seed} \parallel \text{root}$ a **`SignetId`**, and the 6,480-byte signature an **`Imprint`**.

**Application context (`ctx32` and `Context`).** Normative BLINCS-128 takes a fixed 32-byte context `ctx32` alongside the message $M$ (`0^32` when no context is used). Signet's `Context` type supports both:
- Raw 32-byte normative contexts via `Context::from_ctx32(&[u8; 32])` (passed directly as `ctx32`).
- Variable-length FIPS 204/205–style labels (`0..=255` bytes) via `Context::new` / `Context::try_new`: empty (`Context::EMPTY`, `b""`) maps to `ctx32 = 0^32`, and any non-empty label maps via `Derive("BLINCS-ctx32-v1", ctx)`.

---

## 2. Key-Derivation Contexts

Normative BLINCS-128 uses `KEYED_HASH` for all 12 core domains in Section 3 (`0x02` is reserved/unused). Signet uses `DERIVE_KEY` with 8 distinct UTF-8 context strings for variable-length `Context` hashing, deterministic expansion of a 32-byte master seed into independent `(S, pk_seed)`, key generation, and the local randomness state file:

| Name | Context string |
|---|---|
| `CTX32` | `"BLINCS-ctx32-v1"` |
| `SECRET_SEED` | `"Signet BLINCS-BLAKE3-q1e10-128-hc8-f16a10-soa-t3-7-7-7-14 2026-12-06 secret seed"` |
| `PUBLIC_SEED` | `"Signet BLINCS-BLAKE3-q1e10-128-hc8-f16a10-soa-t3-7-7-7-14 2026-12-06 public seed"` |
| `GENERATE_SIGNET` | `"Signet BLINCS-BLAKE3-q1e10-128-hc8-f16a10-soa-t3-7-7-7-14 2026-12-06 generate signet"` |
| `MIX` | `"Signet 2026-11-28 randomness: mix"` |
| `NEXT_SEED` | `"Signet 2026-11-28 randomness: next seed"` |
| `RUN_KEY` | `"Signet 2026-11-28 randomness: key of this run"` |
| `KEYGEN_KEY` | `"Signet 2026-11-28 randomness: keygen key"` |

---

## 3. Keyed BLAKE3 Domains

Define the 12-byte structured prefix:

```text
D(t, a, b, i) = 0x5F || t || a || b || le64(i)
```

where `0x5F` (`PID`), `t`, `a`, and `b` are 1-byte fields. Let `L, R'` denote ordered 16-byte children, `C0, C1, C2` denote ordered 16-byte children in a 3-ary node, and `s', z` denote 16-byte values. Tag `0x02` is reserved/unused.

| Key (32 B) | Tag & Domain | Input layout | Input B | Output B | Comps |
|---|---|---|---:|---:|---:|
| `S` | `0x01 PRF_PAIR` | `D(0x01, l, role, i) \|\| le32(pair)` | 16 | 32 | 1 |
| `S` | `0x03 KDF_SALT` | `5F 03 \|\| 0^30 \|\| v \|\| opt_rand \|\| ctx32` | 128 | 32 | 2 |
| `K_salt` | `H_SALT` (raw) | raw message `M` | `\|M\|` | 32 | `c(\|M\|)` |
| `P` | `0x0B KDF_VK` | `5F 0B \|\| 0^14 \|\| root` | 32 | 32 | 1 |
| `K_v` | `0x04 KDF_MSG` | `5F 04 \|\| 0^30 \|\| R \|\| ctx32` | 96 | 32 | 2 |
| `K_v` | `0x05 H_SUBSET` | `5F 05 \|\| 0^30 \|\| mu` | 64 | 32 | 1 |
| `K_1` | `H_MSG` (raw) | raw message `M` | `\|M\|` | 32 | `c(\|M\|)` |
| `P` | `0x06 FORS_LEAF` | `D(0x06, 0, 0, J) \|\| le32(g) \|\| s'` | 32 | 16 | 1 |
| `P` | `0x07 CHAIN_STEP` | `D(0x07, l, c, i) \|\| le32(p) \|\| z` | 32 | 16 | 1 |
| `P` | `0x08 WOTS_OTK_NODE` | `D(0x08, l, h, i) \|\| le32(u) \|\| C0 \|\| C1 \|\| C2` (`h in 0..=2`); `... \|\| L \|\| R'` (`h = 3`) | 64 / 48 | 16 | 1 |
| `P` | `0x09 NODE` | `D(0x09, l, h, tree) \|\| le32(u) \|\| L \|\| R'` | 48 | 16 | 1 |
| `P` | `0x0A H_COMMIT_NODE` | `D(0x0A, 0, h, J) \|\| le32(u) \|\| C0 \|\| C1 \|\| C2` (`h in 0..=1`); `... \|\| L \|\| R'` (`h = 2`) | 64 / 48 | 16 | 1 |

The two raw-message domains (`H_SALT` and `H_MSG`) carry no serialized prefix tag and hash `M` directly from byte 0. For an `m`-byte message, the BLAKE3 compression count is `c(0) = 1` and `c(m) = ceil(m / 64) + ceil(m / 1024) - 1` for `m > 0`.

**Secret pair extraction.** `PRF_PAIR` outputs 32 bytes: bytes `[0..16)` give the even-indexed 16-byte secret, and bytes `[16..32)` give the odd-indexed 16-byte secret.
- For FORS leaf `g in [0, 16384)` at bottom address `J`: `(l, role, i, pair) = (0xFF, 0x00, J, g >> 1)`.
- For Winternitz chain `c in [0, 48)` at layer `l in [0, 4)` and global layer key index `i`: `(l, role, i, pair) = (l, 0x01, i, c >> 1)`.

---

## 4. Forest, 3-ary Commitments, Hypertree, and Hypercube Winternitz (`HC8`) Encoding

### 4.1 Message Digestion, Joint `(J, X)` Finalizer, and Level-Major (`SoA`) FORS Forest

1. **Verifying-key binding key `K_v`:** Compute `K_v = KDF_VK(P; root)` (`32` B), where `P = pk_seed || 0^16`. (`signet::SignetId` caches `K_v` on construction.)
2. **Joint finalizer `(J, X)`:** Compute `K_1 = KDF_MSG(K_v; R, ctx32)`, `mu = H_MSG(K_1; M)`, and single-block `X = H_SUBSET(K_v; mu)` (`64 B -> 32 B`).
   - **Bottom address `J`:** Decode `X[0..8]` as unsigned little-endian `u64` and take the low 35 bits: `J = le64decode(X[0..8]) & ((1 << 35) - 1)`. Upper bits `X[0..8] >> 35` are ignored.
   - **FORS subset indices:** Number bits of `X[8..28]` (`20` bytes = `160` bits) from 0, least-significant bit first within each byte. For `r in 0..=15`, half-open bit range `[10r, 10r + 10)` (inclusive `10r..=10r + 9`) forms the 10-bit leaf index `x_r in 0..=1023` in tree `r`; bytes `X[28..32]` are ignored.
3. **FORS trees (level-major `SoA` wire order):** Global leaf index is `g = 1024 * r + x_r`. Strip `0` (`[32..288)`) holds the 16 leaf secrets `s'_0 .. s'_15` (`256` B); strips `1..=10` (`32 + (h + 1) * 256`) hold the 16 siblings at child height `h in 0..=9` across trees `r in 0..=15`. Hash leaf secret `s'_r` via `FORS_LEAF(P; J, g, s'_r)`. Climb child heights `h in 0..=9` via `NODE(P; 0xFF, h, J, g >> (h + 1), L, R')`, ordering `(running, sibling)` when `((g >> h) & 1) == 0` and `(sibling, running)` when `1`.
4. **3-ary FORS commitment (`H_COMMIT_NODE`):** Fold the 16 FORS tree roots `(root_0, ..., root_15)` via 8 single-block calls to `H_COMMIT_NODE(P; 0, h, J, u, ...)`:
   - `h = 0`: 5 triples (`64 B`, `u in 0..=4`) on `roots[0..15]` -> `b6[0..5]`, plus remainder promotion `roots[15] -> b6[5]`;
   - `h = 1`: 2 triples (`64 B`, `u in 0..=1`) on `b6[0..6]` -> `b2[0..2]`;
   - `h = 2`: 1 pair (`48 B`, `u = 0`) on `(b2[0], b2[1])` -> 16-byte layer-0 target `val_0`.

### 4.2 Hypercube Constant-Sum Winternitz (`HC8`) Encoding and 3-ary Endpoint Fold

Define the constant-sum slice `S_{48, 8, 108} = {(v_0, ..., v_47) in {0..=7}^48 : sum v_c = 108}` (`Sigma = 108`). Bounded-composition counts satisfy `T[0, s] = 1_{s=0}` and `T[c, s] = sum_{d=0..=min(7, s)} T[c-1, s-d]`. Because `T[48, 108] = 385,419,680,384,777,969,699,865,835,429,139,308,384 > 2^128` (129 bits, minimal `Sigma` with `T[48, Sigma] >= 2^128`) and every entry in rows `0..=47` satisfies `T[m, s] < 2^127 < 2^128`, lexicographic unranking starting from row `m = 47` (`T[47, 0..=108]`, `1,744` B) maps every 16-byte little-endian target `y` deterministically and injectively into `S_{48, 8, 108}` with zero checksum chains, zero grinding, and exact constant verifier step sum `V = 108` per layer (`4 * 108 = 432` steps across 4 layers).

Chain `c in 0..=47` has states `z_0, ..., z_7`, where `z_0` comes from `PRF_PAIR` and `z_{p+1} = CHAIN_STEP(P; l, c, i, p, z_p)` for `p in 0..=6`. Signing releases `z_{7 - v_c}` (running `7 - v_c` steps, sum `228` per layer); verification advances `v_c` steps from `7 - v_c` to `z_7` (sum `108` per layer).

The 48 endpoints `z_7` fold into a 16-byte Winternitz public key via 24 single-block calls to `WOTS_OTK_NODE(P; l, h, i, u, ...)`:
- `h = 0`: 16 triples (`64 B`, `u in 0..=15`) -> `b16[0..16]`;
- `h = 1`: 5 triples (`64 B`, `u in 0..=4`) on `b16[0..15]` -> `b6[0..5]`, plus remainder promotion `b16[15] -> b6[5]`;
- `h = 2`: 2 triples (`64 B`, `u in 0..=1`) on `b6[0..6]` -> `b2[0..2]`;
- `h = 3`: 1 pair (`48 B`, `u = 0`) on `(b2[0], b2[1])` -> Winternitz public key.

### 4.3 Four-Layer Hypertree Addressing

At layer `l in 0..=3` with heights `(7, 7, 7, 14)` and cumulative shift `s_l = 7 * l` (`[0, 7, 14, 21]`):
- Global layer key index: `i = J >> s_l` (used in `PRF_PAIR`, `CHAIN_STEP`, `WOTS_OTK_NODE`).
- Subtree identifier: `tree = i >> h_l` (`tree = 0` at layer `3`).
- Local leaf index: `k_l = i & ((1 << h_l) - 1)`.
- Merkle climb: for child height `h in 0..=h_l - 1`, invoke `NODE(P; l, h, tree, k_l >> (h + 1), L, R')`, ordering left/right by path bit `(k_l >> h) & 1`.

---

## 5. Algorithms, Wire Layout, and Exact Zero-Variance Compression Counts

### 5.1 Key Generation, Signing, and Verification

- **Master seed expansion (Signet):** Given a 32-byte master `seed`, Signet derives independent uniform `S = Derive(SECRET_SEED, seed)` (32 B) and `pk_seed = Derive(PUBLIC_SEED, seed)[..16]` (16 B). `Signet::generate(&rng)` constructs `seed = Derive(GENERATE_SIGNET, rng.draw_for_keygen() || os_randomness)`.
- **`KeyGen(S, pk_seed)`:** Set `P = pk_seed || 0^16`. Compute all `16,384` layer-3 Winternitz public keys (`24 PRF_PAIR + 336 CHAIN_STEP + 24 WOTS_OTK_NODE = 384` compressions/leaf) and fold the height-14 Merkle tree (`16,383` `NODE` calls) to obtain `root`. Output `v = pk_seed || root` (`32` B) and retain `(S, v, K_v)` plus an informative layer-3 internal Merkle cache (Signet uses a `258 KiB` 2-level van Emde Boas cache; signer cache layout is non-normative and does not affect wire signatures).
- **`Sign(S, v, cache, ctx32, M, opt_rand)`:**
  1. Derive `K_v = KDF_VK(P; root)` (cached in `SignetId`), `K_salt = KDF_SALT(S; v, opt_rand, ctx32)`, and `R = H_SALT(K_salt; M)`.
  2. Compute `K_1 = KDF_MSG(K_v; R, ctx32)`, `mu = H_MSG(K_1; M)`, and `X = H_SUBSET(K_v; mu)`. Parse `J = low_35(X[0..8])` and 10-bit FORS indices `x_0..x_15` from `X[8..28]`.
  3. Write `R` at `[0..32)`, build the 16 FORS trees at `J`, write the level-major `SoA` section at `[32..2848)`, and fold `(root_0..15)` -> `val_0` via 8 `H_COMMIT_NODE` calls.
  4. For `l in 0..=2`: build height-7 subtree `(l, tree)`, write active leaf's 48 Winternitz states at `[2848 + 768*l ..]` and 7 siblings at `[5920 + 112*l ..]`, set `val_{l+1}` to subtree root.
  5. At layer `3`: compute active leaf's 48 Winternitz states (`[5152..5920)`) and height-0 sibling leaf `k_3 ^ 1`, read remaining 13 siblings from the layer-3 cache, and write all 14 siblings at `[6256..6480)`.
  6. Self-verify before releasing the imprint (`Signet::imprint` executes full `Verify(v, ctx32, M, sig)`; streaming `Signet::imprint_with` runs Pass-1 `H_SALT(K_salt; M)` and Pass-2 parallel `(H_MSG(K_1; M), H_SALT(K_salt; M))`, returning `Err(ImprintError::StreamChanged)` fail-closed if bytes or length changed between passes, and verifies against `(R, mu)`). When Cargo feature **`glitch-hardening`** is enabled (off by default, recommended for physically exposed deployments), signing runs two independent passes and checks constant-time equality before pre-release `Verify`.
- **`Verify(v, ctx32, M, sig)`:**
  1. Reject unless `|sig| == 6,480`.
  2. Read `R = sig[0..32)`. Derive `K_v = KDF_VK(P; root)` (cached in `signet::SignetId`), `K_1 = KDF_MSG(K_v; R, ctx32)`, stream raw `M` **once** to compute `mu = H_MSG(K_1; M)`, compute `X = H_SUBSET(K_v; mu)`, and parse `J = low_35(X[0..8])` and `x_0..x_15` from `X[8..28]`.
  3. Verify the level-major `SoA` FORS section (`[32..2848)`) -> `root_0..15` -> `val_0`.
  4. Verify hypertree layers `l in 0..=3` (`WOTS [2848..5920)`, `HT_SIBS [5920..6480)`) -> `val_4`.
  5. Accept iff constant-time equality (`blake3_servil_core::Hash::eq` over 0-padded 32-byte values) holds between `val_4` and `v[16..32)`.

### 5.2 Exact Wire Layout (`6,480` Bytes, Salt-First, Section-Grouped, Zero Padding Bits)

| Half-open byte interval | Length (B) | Contents |
|---|---:|---|
| `[0, 32)` | 32 | Salt `R` (first for single-pass streaming `K_1` derivation) |
| `[32, 2848)` | 2,816 | FORS `SoA`: strip `0` (`256 B`, 16 leaf secrets `r = 0..15`) `\|\|` strips `1..10` (`10 × 256 B`, height `h = 0..9` siblings for `r = 0..15`) |
| `[2848, 5920)` | 3,072 | Hypertree Winternitz states (`l = 0..3`), `4 × 768 B` (`48 × 16 B` states `z_{7 - v_c}` per layer) |
| `[5920, 6480)` | 560 | Hypertree authentication siblings bottom-to-top (`L0: 112 B`, `L1: 112 B`, `L2: 112 B`, `L3: 224 B`; `35 × 16 B`) |

### 5.3 Exact Zero-Variance BLAKE3 Compression Counts

| Operation | Exact formula (`c_M = c(\|M\|)`) | Exact (`0` or `64` B) | Exact (`1 KiB` / `4 KiB`) |
|---|---|---:|---:|
| `KeyGen` | `16,384 * 384 + 16,383` | `6,307,839` | `6,307,839` |
| `Sign` (internal cache, recomputing `K_v`) | `189,431 + 2*c_M` | `189,433` | `189,463` / `189,565` |
| `Sign` (internal cache + self-verify) | `190,182 + 3*c_M` | `190,185` | `190,230` / `190,383` |
| `Verify` (recomputing `K_v`; `-1` with cached `K_v`) | `751 + c_M` | `752` (`751` cached) | `767` / `818` |

---

## 6. Signer Randomness State File (Signet)

Signet's `Randomness` generator supplies 32-byte `opt_rand` draws by combining fresh per-call OS cryptographic randomness (`getrandom(2)` / `getentropy`) with a fast-key-erasure ratcheting key seeded from a private 32-byte regular state file (`0600` on Unix):
- `mix_pool(prior_salt, system, pid, clock) = Derive(MIX, prefix || system || le32(pid) || clock)`, where `prefix = 0x00` if `prior_salt` is absent else `0x20 || prior_salt`.
- `expand_pool(pool) = (Derive(NEXT_SEED, pool), Derive(RUN_KEY, pool), Derive(KEYGEN_KEY, pool))`.
- Per-imprint draw (`count: u64`, checked increment panicking on exhaustion): draw 32 fresh bytes `os` from the OS CSPRNG (panicking fail-closed on OS RNG error), compute `out[0..64] = KeyedXOF(run_key, os || le64(count))`, overwrite `run_key = out[0..32]` (fast key erasure), and return `out[32..64]` as `opt_rand`.
- Keygen draw: draw 32 fresh bytes `os` from the OS CSPRNG (returning `io::Error` on failure), compute `out[0..64] = KeyedXOF(keygen_key, os || le64(count))`, overwrite `keygen_key = out[0..32]`, and return `out[32..64]`.

---

## 7. Conformance Test Vectors

All 16 §6.1 domain KATs (including 3-ary 64-byte `WOTS_OTK_NODE` and `H_COMMIT_NODE` plus their 48-byte root pairs and HT `NODE`), `CtxHash`, 5 multi-chunk `H_MSG` boundaries (`0/64/65/1024/1025` B), HC8 Row-47 SHA-256 (`0f670739...`), 3 Hypercube Winternitz vectors plus the Rank-$2^{128}$ boundary witness, KeyGen leaves `0`/`1`, root (`45b8358a...`), and `K_v` (`cd895461...`), all 3 full 6,480-byte end-to-end signatures (`vec_a`, `vec_b`, `vec_c`), and all 69 required §6.2 negative rejection checks (all 23 per vector in Python and TypeScript; all 21 runtime checks plus compile-time `&[u8; 32]` `ctx32` width enforcement in `signet` and `signet-verify`) are pinned verbatim to the official `blincs-paper` `test_vectors/blincs_0x5f_kat.json` (`SHA-256: ebef0d38144fdad23582c0e08275b3e3ecea98fd72232d3dcde58be460a06127`).
