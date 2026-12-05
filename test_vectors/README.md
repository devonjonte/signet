# Canonical `BLINCS-BLAKE3-q40-192-hc16-f16-7-7-7-7-14` (`BLINCS-160-0x5D`, `PID = 0x5D`) Test Vectors

Canonical byte-for-byte test vectors for the **`BLINCS-BLAKE3-q40-192-hc16-f16-7-7-7-7-14`** (`PID = 0x5D`, Hypercube `HC16`) suite (`SPEC.md` / [`BLINCS160_SPEC.pdf`](https://github.com/servil-software-factory/blincs-paper/releases/tag/v2026.12), `12,272` bytes, `q_s = 2^40`). Every vector below is independently cross-verified by Rust (`signet` & `#![no_std]` `signet-verify`), freestanding `wasm32-unknown-unknown`, pure-Python [`reference/blincs.py`](../reference/blincs.py), and Node 24 TypeScript [`reference/blincs.ts`](../reference/blincs.ts).

## Seed and SignetId

- `seed` (`32 B`): `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
- `SignetId` (`48 B`, `pk_seed || root`): `fedc3770dd5d8e54a8e6486f93df36e67003a55702e36022559a0d1412ed6b1e1359c0f314930593ca3fcb1e51073ea1`
- Derived `K_v` (`32 B`, `KDF_VK(P; root)`): `38981ccc3a913277ce9bec5b4473bdb6b7bb4ada64894e6dd4c674de1a655c81`

## `reference-imprint-1.bin` (`12,272` bytes)

- `opt_rand` (`32 B`): `[0x07; 32]`
- `ctx`: `b"BLINCS-BLAKE3-q40-192-hc16-f16-7-7-7-7-14 reference vector v1"` (`61` bytes)
- `ctx32`: `8c8972199fcadff0ba327a6c5272693101bd58e46e45032bdbbb0ec85e9c4755`
- `msg`: `b"hello, BLINCS-160"` (`17` bytes)
- `SHA-256`: `c7379b1564088439382dcd4c190ffed5e90b6844b34186244ee4333bfc5a94f8`
- `BLAKE3`: `954122b0e1b3e61fdf40de00aa6879b39a3dfbf15824fe4902d5543afe9c6db4`
- Intermediate KATs:
  - `R`: `b2366c8dd72158daa51e5b44eee74a25d3a226348a623b4354c4d00453e90ed8`
  - `K_1`: `fa914a5a139d166cb68ebb2369674c7a8cb63ff8c9784d0880e08defef690028`
  - `mu`: `215652e92920e359efbe931cdf069f4a221001028e1c67eb79b51683014324b9`
  - `X`: `bbfa8e2253d939d7b5a6c48f9e14691f19256c30128b72c9514a7b72bb3a416c`
  - `J`: `0x153228efabb` (`42`-bit bottom address, `low_42(X[0..8])`)

## `edge-vectors.json`

- `SHA-256`: `d211671e0d0758e12ddc3b2c886e85ec818192e65b6aa9a18901af5fe24e52ce`
- `BLAKE3`: `107f1e1da3a83d48ea3b8bebe44f8d9f30101c941f80f25521746bb081fcfb8e`
- Five boundary vectors (`empty`, `one-byte-zero`, `chunk-1024`, `stream-16385-high-leaf`, `raw-ctx32`).

## `blincs160_0x5d_kat.json` (`BLINCS160_SPEC.pdf` §6 conformance suite)

- Normative spec: [`BLINCS160_SPEC.pdf`](https://github.com/servil-software-factory/blincs-paper/releases/tag/v2026.12) (`blincs-paper` release `v2026.12`)
- `SHA-256`: `7f1fe633bf0dbe63428b9e37898f7ea1da7cc446a1e92ed48f967efc83c61053`
- `BLAKE3`: `8a55af74a9352d11c1c51c129de1b15bc90ca346d75df6f7b7b5ff9297f2fe85`
- Verifies `KeyGen_internal(S, pk_seed)` (`root = beaa8cc0d533ba302cf1afe33cfdda59a50dfa42d48cc264`, `K_v = f3bcc2ae9ef6c46f9f10b61b8a12fc47d535d38dc5c760f43608a70c779ae400`), all 13 domain KAT outputs, multi-chunk `H_MSG` boundaries (`0/64/65/1024/1025` B), `CtxHash("example-context")`, HC16 Row-51 SHA-256 (`fb3b1372...`) and all 3 Hypercube Winternitz vectors (including non-palindromic `00..17`), all 3 full 12,272-byte end-to-end signatures (`vec_a`, `vec_b`, `vec_c`) matching exact `BLAKE3-256` and `SHA-256` hashes from §6.2, and all 33 core + 18 interface negative rejection checks across `signet`, `#![no_std]` `signet-verify`, freestanding `wasm32-unknown-unknown`, `reference/blincs.py`, and `reference/blincs.ts`.
