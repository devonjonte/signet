# Canonical `BLINCS-BLAKE3-q1e12-160-hc16-f14-7-7-7-7-14` (`BLINCS-144`, `PID = 0x5C`) Test Vectors

Canonical byte-for-byte test vectors for the **`BLINCS-BLAKE3-q1e12-160-hc16-f14-7-7-7-7-14`** (`PID = 0x5C`, Hypercube `HC16`) suite (`SPEC.md` / [`BLINCS144_SPEC.pdf`](https://github.com/servil-software-factory/blincs-paper/releases/download/v2026.12/BLINCS144_SPEC.pdf), `8,912` bytes, `q_s = 10^12`). Every vector below is independently cross-verified by Rust (`signet` & `#![no_std]` `signet-verify`), pure-Python [`reference/blincs.py`](../reference/blincs.py), and Node 24 TypeScript [`reference/blincs.ts`](../reference/blincs.ts).

## Seed and SignetId

- `seed` (`32 B`): `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
- `SignetId` (`40 B`, `pk_seed || root`): `8c678e5b5dc2347854dad67ecdade301caa48e8ba4ea3ecc2779cec3f792b304f711b3ec04b986c8`
- Derived `K_v` (`32 B`, `KDF_VK(P; root)`): `b2ce8a4535aa5a667490bf24838f939ecbfdfb7a399f72ce3f25fe92631c6433`

## `reference-imprint-1.bin` (`8,912` bytes)

- `opt_rand` (`32 B`): `[0x07; 32]`
- `ctx`: `b"BLINCS-BLAKE3-q1e12-160-hc16-f14-7-7-7-7-14 reference vector v1"` (`63` bytes)
- `ctx32`: `6b3ab18eaa5eb88a9625ac7b46d02964b2f8de47668676707066b4b52f33174b`
- `msg`: `b"hello, BLINCS-144"` (`17` bytes)
- `SHA-256`: `f690cb891250242d4250733f81b718b50fb08a78dfe756da6e10b01995a52a68`
- `BLAKE3`: `8ede80058050524ce971769d2a09379f1c1e296c74e7abf12d99bf23c7e20152`
- Intermediate KATs:
  - `R`: `f1434660eead10a96e0e8ff9596d04af71c1a44ad00407e14ebf56b496827b48`
  - `K_1`: `c5b92289e27943611e0ff412f315535600f34f7dcb9e2f971f8ca778ee4e9960`
  - `mu`: `4aa6e2a9136664705ae688668962dd1638f7231268fb7e8961ab74a5426c249d`
  - `X`: `788852f44c9c8137ee621c71daad1535f7ef32e92d8a86105bae052d31f8b8a0`
  - `J`: `0x4cf4528878` (`42`-bit bottom address from `X[0..8]`)

## `edge-vectors.json`

- `SHA-256`: `8eae03628ee10c071262b59a014129730c665faea4bfd066633bfe916dec2345`
- `BLAKE3`: `d46126237615092a00da46bd2d5bf7f97c289dab368b3a372eb8dd5761a2fbed`
- Five boundary vectors (`empty`, `one-byte-zero`, `chunk-1024`, `stream-16385-high-leaf`, `raw-ctx32`).

## `blincs144_0x5c_kat.json` (`BLINCS144_SPEC.pdf` §6 conformance suite)

- Normative spec: [`BLINCS144_SPEC.pdf`](https://github.com/servil-software-factory/blincs-paper/releases/download/v2026.12/BLINCS144_SPEC.pdf) (release `v2026.12`)
- `SHA-256`: `d64968d572c57c68654afde4a83b65e736033c6b8a4ef37584d34bfe2b6a39fb`
- `BLAKE3`: `a248069a51383033feae26817892c71791e9f83ec638a9477318e1fcf6ec2116`
- Verifies `KeyGen_internal(S, pk_seed)` (`root = f2225c9a65e275f069949245c119d25aa31b5e67`, `K_v = b88535c581d732e9ec0e72dc1938c1a07da5993c506f9406b6d7d2b06547fa61`), all 13 domain KAT outputs, multi-chunk `H_MSG` boundaries (`0/64/65/1024/1025` B), `CtxHash("example-context")`, HC16 Row-43 SHA-256 (`214e1e15...`) and all 3 Hypercube Winternitz vectors (including non-palindromic `00..13`), all 3 full 8,912-byte end-to-end signatures (`vec_a`, `vec_b`, `vec_c`) matching exact `BLAKE3-256` and `SHA-256` hashes from §6.2, and all 33 required negative rejection checks across `signet`, `#![no_std]` `signet-verify`, `reference/blincs.py`, and `reference/blincs.ts`.
