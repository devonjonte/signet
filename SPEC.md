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
