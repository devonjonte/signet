# BLINCS (`SLINCS-128[BLAKE3]`, `PID = 0x67`) Normative Specification

**Suite name:** `BLINCS` (`SLINCS-128[BLAKE3]`, `PID = 0x67`)  
**Hypertree:** `d = 4`, layer heights `[7, 7, 8, 12]` (`H = 34`, $2^{34}$ leaves)  
**FORS:** `k = 15`, `a = 10` (`T = 1,024` leaves/tree)  
**WOTS+:** `w = 4` (`3` chain steps), `L_1 = 64`, `L_2 = 4`, `L = 68`  
**Primitive:** standard unmodified BLAKE3 `keyed_hash(K, X)` (`t = 0`), truncated to `m` bytes (`m = 16` or `32`)  
**Sizes:** `64 B` keypair seed (`sk_seed || pk_seed P`), `64 B` verifying key (`VK = P || root32`), `7,632 B` signature (`Imprint`)

---

## 1. Keyed BLAKE3 Domains

Every structured single-block call appends an 8-byte little-endian `addr_8` (`data || addr_8`):

- Bits `63..56`: `PID = 0x67`
- Bits `55..52`: domain nibble `dom` (`0x0..=0xC`, `0x1` reserved/unused)
- Bits `51..0`: domain-specific address fields

| Key Role | Domain | Input | Output | Purpose |
|---|---|---|---|---|
| `S` | `0x0 SK_PRF` | `addr_8` (`8 B`) | `32 B` | Derive `SK_prf = Π_32(sk_seed, addr(0x0))` |
| `P` | `0x2 H_MSG_FIN` | `h_1 (32) \|\| addr_8` (`40 B`) | `32 B` | Final message digest `digest = Π_32(P, h_1 \|\| addr(0x2))` |
| `P` | `0x3 H_MSG_KEY` | `R (32) \|\| addr_8` (`40 B`) | `32 B` | Per-signature message key `K_msg = Π_32(P, R \|\| addr(0x3))` |
| `S` | `0x4 FORS_SK` | `addr_8` (`8 B`) | `32 B` | Derive 2 adjacent 16 B FORS leaf secrets (`pair_idx = idx >> 1`) |
| `P` | `0x5 FORS_LEAF` | `sk (16) \|\| addr_8` (`24 B`) | `16 B` | Hash FORS leaf secret to leaf digest |
| `P` | `0x6 FORS_NODE` | `L (16) \|\| R (16) \|\| addr_8` (`40 B`) | `16 B` | Binary FORS internal Merkle node (`hid = 2^{10-h} + u`) |
| `P` | `0x7 FORS_ROOT` | `L (16) \|\| R (16) \|\| addr_8` (`40 B`) | `16 B` | Canonical binary odd-lift fold (`BinFold`) of 15 FORS roots |
| `S` | `0x8 WOTS_SK` | `addr_8` (`8 B`) | `32 B` | Derive 2 adjacent 16 B WOTS+ chain secrets (`pair_idx = c >> 1`) |
| `P` | `0x9 WOTS_CHAIN` | `x (16) \|\| addr_8` (`24 B`) | `16 B` | WOTS+ chain step (`step in 0..=2` in `addr_lo[3:0]`) |
| `P` | `0xA WOTS_OTK` | `L (16) \|\| R (16) \|\| addr_8` (`40 B`) | `16 B` | Canonical binary odd-lift fold (`BinFold`) of 68 WOTS+ ends |
| `P` | `0xB HT_NODE` | `L (16) \|\| R (16) \|\| addr_8` (`40 B`) | `16 B` | Binary hypertree internal node (`h <= h_l` for `l < 3`; `h <= 11` for `l = 3`) |
| `P` | `0xC HT_ROOT` | `L (16) \|\| R (16) \|\| addr_8` (`40 B`) | `32 B` | Final top-tree root merge `root32` (`h = 12`, `l = 3`) |

*(Domain `0x1` is reserved/unused; `VK = P || root32` has zero `CR` compression step.)*

---

## 2. Key-Derivation Contexts

Host key generation (`Signet::generate`) and the persisted `Randomness` ratchet use standard BLAKE3 `derive_key` with distinct domain-separated contexts (`Signet::from_seed` takes the explicit 64-byte `(sk_seed || pk_seed)` directly with no derivation PRF):

| Constant | Context String |
|---|---|
| `GENERATE_SK_SEED` | `"BLINCS 2026-12-10 generate sk_seed"` |
| `GENERATE_PK_SEED` | `"BLINCS 2026-12-10 generate pk_seed"` |
| `MIX` | `"BLINCS 2026-12-10 randomness: mix"` |
| `NEXT_SEED` | `"BLINCS 2026-12-10 randomness: next seed"` |
| `RUN_KEY` | `"BLINCS 2026-12-10 randomness: key of this run"` |
| `KEYGEN_KEY` | `"BLINCS 2026-12-10 randomness: keygen key"` |

---

## 3. Streaming Interleaved Wire Format (`7,632 B`)

| Offset (B) | Section | Size (B) | Layout |
|---:|---|---:|---|
| `0` | `R` | `32` | `R = Π_32(SK_prf, opt_rand \|\| M)` |
| `32` | `ckpts[0..3]` | `64` | `fors_root`, `ht_root[0]`, `ht_root[1]`, `ht_root[2]` |
| `96` | `fors_sk[0..14]` | `240` | 15 FORS leaf secrets (`r = 0..14`) |
| `336` | `fors_auth[0..9][0..14]` | `2,400` | Wave-major FORS auth paths (`h = 0..9`, inner `r = 0..14`) |
| `2,736` | `wots[0] \|\| ht_auth[0]` | `1,088 + 112` | Layer 0 WOTS+ sig (`68 × 16 B`) + 7 Merkle siblings |
| `3,936` | `wots[1] \|\| ht_auth[1]` | `1,088 + 112` | Layer 1 WOTS+ sig (`68 × 16 B`) + 7 Merkle siblings |
| `5,136` | `wots[2] \|\| ht_auth[2]` | `1,088 + 128` | Layer 2 WOTS+ sig (`68 × 16 B`) + 8 Merkle siblings |
| `6,352` | `wots[3] \|\| ht_auth[3]` | `1,088 + 192` | Layer 3 WOTS+ sig (`68 × 16 B`) + 12 Merkle siblings |

All 12 sections are 16-byte aligned. Canonical KAT file: `test_vectors/blincs_0x67_kat.json` (`SHA-256: b2528aaeb25925914393e03e06a376da21533a7bea757d41e4b2508587492993`, `BLAKE3: a18b3dce541f42317e707cb49c6160aa7bd013d7d4ba3a67956a250ec7cb5358`).

---

## 4. Exact Bitfields, Message Hashing, Checksum, and Folding

### 4.1 64-bit Little-Endian `addr_8` Bitfields (`bit 0` = LSB of byte 0)

All domains place `PID = 0x67` in bits `63..56` and `dom` in bits `55..52`. All unspecified bits are zero. Heap-ID is `hid(h_max, h, u) = 2^{h_max - h} + u` for `1 <= h <= h_max` (`h = 0` leaves are never addressed by `0x6` or `0xB`).

| Domains | Bits `51..50` | Bits `49..16` (or `49..12`) | Low Bits | Valid Ranges |
|---|---|---|---|---|
| `0x0`, `0x2`, `0x3`, `0xC` | `0` | `0` | `0` | Domain-only fixed trailer |
| `0x4` (`FORS_SK`) | `0` | `[49..16] = leaf` (34 b) | `[15..12] = r`, `[11..0] = pair` | `leaf < 2^34`, `r < 15`, `pair < 512` |
| `0x5` (`FORS_LEAF`) | `0` | `[49..16] = leaf` (34 b) | `[15..12] = r`, `[11..0] = idx` | `leaf < 2^34`, `r < 15`, `idx < 1024` |
| `0x6` (`FORS_NODE`) | `0` | `[49..16] = leaf` (34 b) | `[15..12] = r`, `[11..0] = hid` | `hid in 1..=1023` (`h in 1..=10`) |
| `0x7` (`FORS_ROOT`) | `0` | `[49..16] = leaf` (34 b) | `[15..12] = lv`, `[11..0] = grp` | `lv in 0..=3`, `grp in 0..=6` |
| `0x8` (`WOTS_SK`) | `layer` (2 b) | `[49..12] = gkp` (<= 34 b) | `[11..4] = pair`, `[3..0] = 0` | `layer < 4`, `pair < 34` |
| `0x9` (`WOTS_CHAIN`) | `layer` (2 b) | `[49..12] = gkp` (<= 34 b) | `[11..4] = c`, `[3..0] = step` | `layer < 4`, `c < 68`, `step in 0..=2` |
| `0xA` (`WOTS_OTK`) | `layer` (2 b) | `[49..12] = gkp` (<= 34 b) | `[11..8] = lv`, `[7..0] = grp` | `layer < 4`, `lv in 0..=6`, `grp < 34` |
| `0xB` (`HT_NODE`) | `layer` (2 b) | `[49..16] = tree` (<= 27 b) | `[15..0] = hid` | `hid in 1..=2^{h_l}-1` (`l < 3`); `2..=4095` (`l = 3`, `h <= 11`) |

### 4.2 Three-Call Message Hash `H_msg(P, R, M)` and LSB-First Index Parsing

1. `K_msg = Π_32(P, R || addr_8(0x3))` (40 B single block)
2. `h_1 = Π_32(K_msg, M)` (standard keyed BLAKE3 over raw `M`)
3. `D = Π_32(P, h_1 || addr_8(0x2))` (40 B single block)

Let `D_j` be bit `(j mod 8)` (0 = LSB) of byte `floor(j / 8)` of `D`:
- `leaf = sum_{i=0}^{33} D_i * 2^i` (34 bits)
- `idx_r = sum_{j=0}^{9} D_{34 + 10*r + j} * 2^j` for `r = 0..14` (15 × 10-bit FORS leaf indices)
- Hypertree coordinates: `gkp_0 = leaf`; for `l = 0..3`, `tree_l = gkp_l >> h_l`, `leaf_idx_l = gkp_l & ((1 << h_l) - 1)`, and `gkp_{l+1} = tree_l` (with `[h_0, h_1, h_2, h_3] = [7, 7, 8, 12]`).

### 4.3 WOTS+ Base-4 Digits & Checksum (`w = 4`, `L_1 = 64`, `L_2 = 4`, `L = 68`)

For a 16-byte checkpoint `X[0..16]`, unpack 64 base-4 digits LSB-first within each byte (`m[4*j + k] = (X[j] >> (2*k)) & 3` for `j in 0..16`, `k in 0..4`), compute `csum = sum_{i=0}^{63} (3 - m[i])` in `0..=192`, and append 4 LSB-first base-4 checksum digits `m[64 + k] = (csum >> (2*k)) & 3` (`k in 0..4`).

### 4.4 Canonical Binary Odd-Lift Fold (`BinFold`)

Given `m >= 1` 16-byte nodes `z[0..m]` starting at `lv = 0`, while `m > 1`:
- For `grp = 0..(m / 2)`, set `z'[grp] = Π_16(P, z[2*grp] || z[2*grp + 1] || addr_8(..., lv, grp))`.
- If `m` is odd, lift `z[m - 1]` unchanged to `z'[m / 2]`.
- Set `z = z'`, `m = (m + 1) / 2`, `lv = lv + 1`. Return `z[0]`.

This folds 15 FORS roots via `15 -> 8 -> 4 -> 2 -> 1` (`0x7`, 14 calls) and 68 WOTS+ endpoints via `68 -> 34 -> 17 -> 9 -> 5 -> 3 -> 2 -> 1` (`0xA`, 67 calls).
