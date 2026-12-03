# Canonical `BLINCS-BLAKE3-q40-7-7-7-7-14` (`PID = 0x56`) Test Vectors

Canonical byte-for-byte test vectors for the **`BLINCS-BLAKE3-q40-7-7-7-7-14`** (`PID = 0x56`) suite (`SPEC.md` / [`BLINCS_SPEC.pdf`](https://github.com/jasonhadler25/blincs-paper/releases/download/v2026.12/BLINCS_SPEC.pdf), `5,760` bytes, `q_s = 2^40`). Every vector below is independently cross-verified by Rust (`signet` & `#![no_std]` `signet-verify`), freestanding `wasm32-unknown-unknown`, pure-Python [`reference/blincs.py`](../reference/blincs.py), and Node 24 TypeScript [`reference/blincs.ts`](../reference/blincs.ts).

## Seed and SignetId

- `seed` (`32 B`): `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
- `SignetId` (`32 B`, `pk_seed || root`): `8e6e67ad8b7a7cc6570a99fcb64d937d5d3ac40c3427dd19d334a658fd9165e0`

## `reference-imprint-1.bin` (`5,760` bytes)

- `opt_rand` (`32 B`): `[0x07; 32]`
- `ctx`: `b"BLINCS-BLAKE3-q40-7-7-7-7-14 reference vector v1"` (`48` bytes)
- `ctx32`: `a7b6d325cd7693177500604d2413f7d696b8487827f39e016061ceb9ccb18845`
- `msg`: `b"hello, BLINCS"` (`13` bytes)
- `SHA-256`: `3bcd986a8fc85c0ffdd1fb7bb24a92b167b62793259fd5dc4d8e3f3163cc00dd`
- `BLAKE3`: `7e01d66bf339fc6bc040de247ae32619d2ec5c198c56610eaefdfe5c3461fd9a`
- Intermediate KATs:
  - `R`: `41757c51a6293f5eeb02f62623ada510828c5578514fe2dad1d953f7a175967a`
  - `K_1`: `d2dea0616c62c86a6a3164a3bcf0d4df9ba796f4558120372afcd9adefcf4fce`
  - `mu`: `1b35f7ed5504261e2b290da2c5cb2e69c77dbcc21318b332f6a40c0521fb324c`
  - `J`: `0x055edf7351b` (`42`-bit bottom address)
  - `K_J`: `be9626158383cefffd8d374987543462`
  - `X`: `40542af4e3dff9dc1f9481d3697e8c152615999c4b1fc0e72aa8a0fa86547b09`

## `edge-vectors.json`

- `SHA-256`: `7493f783240b061243d16a52c5d062ea939104c2bc910eaebe234a68bc8a0f8f`
- `BLAKE3`: `09da82538bf883731791589fb1aebd16070baf0c2f6273b0405917ffe4ebb1dd`
- Five boundary vectors:
  1. `empty` (`0 B` msg, `Context::EMPTY` -> `ctx32 = 0^32`, `opt_rand = [0x12; 32]`, `J = 0x23f886a051e`)
  2. `one-byte-zero` (`1 B` `0x00` msg, `ctx = b"one-byte"`, `opt_rand = [0x22; 32]`, `J = 0x2021074c590`)
  3. `chunk-1024` (`1,024 B` BLAKE3 chunk boundary, `255 B` max variable-length context, `opt_rand = [0x33; 32]`, `J = 0x2c08c337bd0`)
  4. `stream-16385-high-leaf` (`16,385 B` multi-chunk streaming boundary, `ctx = b"stream-16385"`, `J = 0x303822293a1`, bit 41 = `1`)
  5. `raw-ctx32` (`3 B` `00 80 ff` msg, raw normative `ctx32 = 40 41 ... 5f` via `Context::from_ctx32`, `opt_rand = 20 21 ... 3f`, `J = 0x20678ae1783`)

## `blincs_0x56_kat.json` (`BLINCS_SPEC.pdf` §6 conformance suite)

- Upstream source: `servil-software-factory/blincs-paper` (`f7345a6a3bf3341c558b162c52fe16b099eba98c`, `john/spec-v2-kats`)
- `SHA-256`: `eddf485fc528e109001f56a18c4a6be0f89f354a71532666a2b64e5f446a64c6`
- `BLAKE3`: `479e9626448ff46b8d59ad6b86e328055cb106c3ad326ef623af587907e7df23`
- Verifies `KeyGen_internal(S, pk_seed)` (`v = 202122232425262728292a2b2c2d2e2fa5862776c10207f251ee9593c92ca38d`), all 13 domain KAT outputs, multi-chunk `H_MSG` boundaries (`0/64/65/1024/1025` B), `CtxHash("example-context")`, all 3 Winternitz vectors (including non-palindromic `00..0f`), all 3 full 5,760-byte end-to-end signatures (`vec_a`, `vec_b`, `vec_c`) byte-for-byte, and all required negative rejection checks across `signet`, `#![no_std]` `signet-verify`, freestanding `wasm32-unknown-unknown`, `reference/blincs.py`, and `reference/blincs.ts`.
