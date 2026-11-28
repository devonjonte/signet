# Canonical `BLINCS-48-X` Test Vectors

Canonical byte-for-byte test vectors for the **`BLINCS-48-X`** suite (`SPEC.md`, draft `0.6.0`, `3,990` bytes, `q = 2^48`). Every vector below is independently cross-verified by Rust (`signet` & `#![no_std]` `signet-verify`), freestanding `wasm32-unknown-unknown`, pure-Python [`reference/blincs.py`](../reference/blincs.py), and Node 24 TypeScript [`reference/blincs.ts`](../reference/blincs.ts).

## Seed and SignetId

- `seed` (`32 B`): `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
- `SignetId` (`32 B`): `270129151a4f2b2a23b1b6c5a1d13d8377c531d0472f7dc6ad66d26579d80cc9`

## `reference-imprint-1.bin` (`3,990` bytes)

- `draw` (`32 B`): `[0x07; 32]`
- `ctx`: `b"BLINCS-48-X reference vector v1"` (`31` bytes)
- `msg`: `b"hello, BLINCS"` (`13` bytes)
- `SHA-256`: `6a0739ab7abfd27d554ee6db4809a5fd8716127a532cdf010b92e4e802d7818c`
- `BLAKE3`: `2f5f1fa960fda04e711f4e4043a1a9043ab925e63132c6f302cac4fe8fbc8937`
- Intermediate KATs:
  - `e`: `9de44ef17130c668c47a72269183ff79`
  - `K_msg`: `d993ead16e96d929caf697759646837db095728e468acd8f26a962aaaf57a925`
  - `h_msg`: `77ec95b502a80d26a80ac9a8e8eb9ff69f0224c34ea7a9a82ad38ae62dc5f998`
  - `R`: `ea43a892062eb5b258cf1f2dc197725b`
  - `D_seed`: `a5abe9840adce5906c418f4e72a35aaf8b97cc1619362462e722ded0c13adc11`
  - `ctr_ft = 10311`, `sibs = 45/45`, `leaf_addr = 0x2a7eb0c24eba`, `layer_ctrs = [6899, 691, 1880, 9390, 13325, 10188]`.

## `edge-vectors.json`

- `SHA-256`: `e8bef13c62ecc8d0dd938032e534e19a8df59ae2dc7373ef492d331df7c06a39`
- `BLAKE3`: `ef09f2be2128c878747cf7826b5f325736beb419672dc2936c370f6fd9cca9b6`
- Four boundary vectors:
  1. `empty` (`0 B` msg, `0 B` ctx, `draw = [0x12; 32]`, `sibs = 42/45` — 3 zero-padded Octopus slots = `48 B` canonical zero padding)
  2. `one-byte-zero` (`1 B` `0x00` msg, `draw = [0x22; 32]`, `sibs = 45/45`)
  3. `chunk-1024` (`1,024 B` BLAKE3 chunk boundary, `255 B` max context, `draw = [0x33; 32]`, `sibs = 45/45`)
  4. `stream-16385-high-leaf` (`16,385 B` multi-chunk streaming boundary, `draw = [0x45; 32]`, `leaf_addr = 0xd38ab9f7d7e1`, `bit 47 = 1`)
