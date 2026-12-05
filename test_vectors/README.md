# Canonical `BLINCS-BLAKE3-q40-160-hc16-f14-7-7-7-7-14` (`BLINCS-144`, `PID = 0x5C`) Test Vectors

Canonical byte-for-byte test vectors for the **`BLINCS-BLAKE3-q40-160-hc16-f14-7-7-7-7-14`** (`PID = 0x5C`, Hypercube `HC16`) suite (`SPEC.md` / [`BLINCS144_SPEC.pdf`](https://github.com/servil-software-factory/blincs-paper/releases/download/v2026.12/BLINCS144_SPEC.pdf), `8,912` bytes, `q_s = 2^40`). Every vector below is independently cross-verified by Rust (`signet` & `#![no_std]` `signet-verify`), freestanding `wasm32-unknown-unknown`, pure-Python [`reference/blincs.py`](../reference/blincs.py), and Node 24 TypeScript [`reference/blincs.ts`](../reference/blincs.ts).

## Seed and SignetId

- `seed` (`32 B`): `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
- `SignetId` (`40 B`, `pk_seed || root`): `4a536f18e49f28d4f342d05d49e13bb498e5ed5e9fbfa8e28e23dff22b53a7f82fc6e734d42c545f`
- Derived `K_v` (`32 B`, `KDF_VK(P; root)`): `cd48871df9dbcf383311d2bca48f44d6cd0b3c5449258e1e46b87ad61f8ceda9`

## `reference-imprint-1.bin` (`8,912` bytes)

- `opt_rand` (`32 B`): `[0x07; 32]`
- `ctx`: `b"BLINCS-BLAKE3-q40-160-hc16-f14-7-7-7-7-14 reference vector v1"` (`61` bytes)
- `ctx32`: `4dd1de06023039263b599b3c646155f228d8561fbc15ce92bfbacc4d1ac25e3a`
- `msg`: `b"hello, BLINCS-144"` (`17` bytes)
- `SHA-256`: `b9eca9f184cecf3237a30ecae2da8eccd7546e9fcb0d49d497c222c379608ce4`
- `BLAKE3`: `89df6d871c4f6091f909f0558c73e71e11871dc814abebba9cd9b4c78f4805ff`
- Intermediate KATs:
  - `R`: `0605e914b0a29daf38fdd1425a30afa08164c737a3aa7c3dbf7ad96cffe0279a`
  - `K_1`: `59d2ad0cd289dc3470a3626bde905d49867acf327bf521049c63489ae287c1ea`
  - `mu`: `78fcb58f0bef209bdd963b274f97f4fc0d64264b0219b809ad1e908aee629cb6`
  - `X`: `9ea42663eaec44da45a5b155a4e02fc74c504913beda4c61682835869af92724`
  - `J`: `0xea6326a49e` (`42`-bit bottom address from `X[0..8]`)

## `edge-vectors.json`

- `SHA-256`: `82bafad06fbc73b508cc9051d9e68e810b0dec7a0b38a38c0009473642f3f853`
- `BLAKE3`: `6cf4f9d5498654607ae6f3a6f6f1cf3f540c1326f82b7e580d2911a7ecb749a5`
- Five boundary vectors (`empty`, `one-byte-zero`, `chunk-1024`, `stream-16385-high-leaf`, `raw-ctx32`).

## `blincs144_0x5c_kat.json` (`BLINCS144_SPEC.pdf` §6 conformance suite)

- Normative spec: [`BLINCS144_SPEC.pdf`](https://github.com/servil-software-factory/blincs-paper/releases/download/v2026.12/BLINCS144_SPEC.pdf) (release `v2026.12`)
- `SHA-256`: `b0664a725bc6ed15f442066b09a1fae283b9c61be350b47f6c6c17f0a76e81ba`
- `BLAKE3`: `2709a83c2af9a1b91e558d742144c7f37f3a409a47c87f4c9e3a2e39da6194aa`
- Verifies `KeyGen_internal(S, pk_seed)` (`root = f2225c9a65e275f069949245c119d25aa31b5e67`, `K_v = b88535c581d732e9ec0e72dc1938c1a07da5993c506f9406b6d7d2b06547fa61`), all 13 domain KAT outputs, multi-chunk `H_MSG` boundaries (`0/64/65/1024/1025` B), `CtxHash("example-context")`, HC16 Row-43 SHA-256 (`214e1e15...`) and all 3 Hypercube Winternitz vectors (including non-palindromic `00..13`), all 3 full 8,912-byte end-to-end signatures (`vec_a`, `vec_b`, `vec_c`) matching exact `BLAKE3-256` and `SHA-256` hashes from §6.2, and all 33 required negative rejection checks across `signet`, `#![no_std]` `signet-verify`, freestanding `wasm32-unknown-unknown`, `reference/blincs.py`, and `reference/blincs.ts`.
