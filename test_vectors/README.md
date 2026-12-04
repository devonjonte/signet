# Canonical `BLINCS-BLAKE3-q40-160-w32-7-7-7-7-14` (`BLINCS-144`, `PID = 0x57`) Test Vectors

Canonical byte-for-byte test vectors for the **`BLINCS-BLAKE3-q40-160-w32-7-7-7-7-14`** (`PID = 0x57`) suite (`SPEC.md` / [`BLINCS144_SPEC.pdf`](https://github.com/servil-software-factory/blincs-paper/releases/download/v2026.12/BLINCS144_SPEC.pdf), `8,712` bytes, `q_s = 2^40`). Every vector below is independently cross-verified by Rust (`signet` & `#![no_std]` `signet-verify`), freestanding `wasm32-unknown-unknown`, pure-Python [`reference/blincs.py`](../reference/blincs.py), and Node 24 TypeScript [`reference/blincs.ts`](../reference/blincs.ts).

## Seed and SignetId

- `seed` (`32 B`): `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
- `SignetId` (`40 B`, `pk_seed || root`): `3cec5191754c1b8dda487055ab1e81472595a8b830b68cdf5d4120e991a296a136d8bf43c34c4f36`
- Derived `K_v` (`32 B`, `KDF_VK(P; root)`): `b89aa26d005d71aff1378b9d54decabb5824cbdc78796c081b38b49672798f09`

## `reference-imprint-1.bin` (`8,712` bytes)

- `opt_rand` (`32 B`): `[0x07; 32]`
- `ctx`: `b"BLINCS-BLAKE3-q40-160-w32-7-7-7-7-14 reference vector v1"` (`56` bytes)
- `ctx32`: `5bcfab0b057416e1a6783d90de3ac64fd315a0d7ced84db99f3a197455e8dd32`
- `msg`: `b"hello, BLINCS-144"` (`17` bytes)
- `SHA-256`: `b4a8ce0f847d7f728456dc0140ddfb0a21e76bc09a9f2a29cc59da72cc337fea`
- `BLAKE3`: `cd6ccba7f59c3408ec6ea0b872abc11824cd47fa5320bbb612eba098c70cce6d`
- Intermediate KATs:
  - `R`: `6e6a47927d888b65707cdc76ad9efa6827f3e6bb3a7d2d0ed55b62d350a89da0`
  - `K_1`: `74667eb8e4d3ed45062474268167da75dee9f943aa1a71fd584a272fe19db129`
  - `mu`: `b66254bde2d8d033591c72539b59e2c1fcf0649b37bf709eb24b7aae3a03137a`
  - `J`: `0x0e2bd5462b6` (`42`-bit bottom address)
  - `K_J`: `658ca5ad06d9e683931c8b9c82771af7f7e5510d`
  - `X`: `ad57ac1c03fc4eeb7f52b5ed4e9140dd7b45466e1561adcb3ca196cc51ee0af0`

## `edge-vectors.json`

- `SHA-256`: `cc05f95b85d7998316d3eb259d8d1ec0a1fcd2a53b6a9e6318ff6cc06527fb29`
- `BLAKE3`: `4d2a09dbf3ae5fa459299eea6f3a0951d2de303179f9b506533515c83e6aab84`
- Five boundary vectors:
  1. `empty` (`0 B` msg, `Context::EMPTY` -> `ctx32 = 0^32`, `opt_rand = [0x12; 32]`, `J = 0x2001d23e147`)
  2. `one-byte-zero` (`1 B` `0x00` msg, `ctx = b"one-byte"`, `opt_rand = [0x22; 32]`, `J = 0x37e95f08ebd`)
  3. `chunk-1024` (`1,024 B` BLAKE3 chunk boundary, `255 B` max variable-length context, `opt_rand = [0x33; 32]`, `J = 0x3a02354f365`)
  4. `stream-16385-high-leaf` (`16,385 B` multi-chunk streaming boundary, `ctx = b"stream-16385"`, `J = 0x385891f30be`, bit 41 = `1`)
  5. `raw-ctx32` (`3 B` `00 80 ff` msg, raw normative `ctx32 = 48 49 ... 67` via `Context::from_ctx32`, `opt_rand = 28 29 ... 47`, `J = 0x3727b709f79`)

## `blincs144_0x57_kat.json` (`BLINCS144_SPEC.pdf` §6 conformance suite)

- Normative spec: [`BLINCS144_SPEC.pdf`](https://github.com/servil-software-factory/blincs-paper/releases/download/v2026.12/BLINCS144_SPEC.pdf) (`v2026.12`, SHA-256 `e5f885ba99e43f2317084859e1434642b5be27ee225829d4e9c1eac294db9a90`, BLAKE3 `797449d8227ac84efcc09c90825ec042b3085dadb303268a86a18d9bbe1c9f5c`)
- `SHA-256`: `95a9d820422e482c494c25206687c950ed195c8431a9205d6b5de4c7f26b1c86`
- `BLAKE3`: `9ab8795d4e30a1f26f6a852ddde62733469266f05332764b544c351e0feb2f32`
- Verifies `KeyGen_internal(S, pk_seed)` (`root = 601389c3d4a496640cb22ee115772487b1732384`, `K_v = c2f6b3f4cfc1c0d3ebe1224628fa893bd8733cd8b1504c1e6e3021638bb3645d`), all 14 domain KAT outputs, multi-chunk `H_MSG` boundaries (`0/64/65/1024/1025` B), `CtxHash("example-context")`, all 3 Winternitz vectors (including non-palindromic `00..13`), all 3 full 8,712-byte end-to-end signatures (`vec_a`, `vec_b`, `vec_c`) matching exact `BLAKE3-256` and `SHA-256` hashes from §6.2, and all 33 required negative rejection checks across `signet`, `#![no_std]` `signet-verify`, freestanding `wasm32-unknown-unknown`, `reference/blincs.py`, and `reference/blincs.ts`.
