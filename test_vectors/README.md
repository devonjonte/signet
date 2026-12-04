# Canonical `BLINCS-128-0x58` (`BLINCS-BLAKE3-q40-128-hc16-7-7-7-7-14`, `PID = 0x58`) Test Vectors

Canonical byte-for-byte test vectors for **`BLINCS-128-0x58`** (`BLINCS-BLAKE3-q40-128-hc16-7-7-7-7-14`, `PID = 0x58`, Hypercube `HC16`, `6,720` bytes, `q_s = 2^40`). Every vector below is independently cross-verified by Rust (`signet` & `#![no_std]` `signet-verify`), freestanding `wasm32-unknown-unknown`, pure-Python [`reference/blincs.py`](../reference/blincs.py), and Node 24 TypeScript [`reference/blincs.ts`](../reference/blincs.ts).

## Seed and SignetId

- `seed` (`32 B`): `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
- `SignetId` (`32 B`, `pk_seed || root`): `20a2b4bec47cac007e7e394ea590af988f8fcd8a9acb9fb0a62536098fa6253d`

## `reference-imprint-1.bin` (`6,720` bytes)

- `opt_rand` (`32 B`): `[0x07; 32]`
- `ctx`: `b"BLINCS-BLAKE3-q40-128-hc16-7-7-7-7-14 reference vector v1"` (`57` bytes)
- `ctx32`: `0a07ed93b81508a4d80e627fc0912b1feb8135879e52c853ecc4e71cdd1e3327`
- `msg`: `b"hello, BLINCS"` (`13` bytes)
- `SHA-256`: `91f4b7dd7d5f8611e14f5b4d63a150965027756aa886ac36e9a3d541a9d1dab2`
- `BLAKE3`: `84d4ecd43cb15c4471a03435d4f8e3627ec45f277e8272f8d8d63779c3fdb77f`
- Intermediate KATs:
  - `R`: `361e46604e63740219aaecdac52d8c56690d71f37dba494d8af19abce5ad798b`
  - `K_1`: `ceb0ec9c03fee6139bdc63fe878a3b5c6afa363152a3807d9f56841ae4b168ec`
  - `mu`: `8fa760f56497d326f351565957dbe68270f19ab5929946156a2f7458ee9898f4`
  - `J`: `0x364f560a78f` (`42`-bit bottom address)
  - `K_J`: `c74d242a739da83f35f77d838f4efb43`
  - `X`: `ac58ad17b0715ff84ba5729fe9d38605fe2f41434d7c654fa27b05065ad07a7e`

## `edge-vectors.json`

- `SHA-256`: `8c66867c06360639e16a230bc4c88990d0496211d349cd80c359c4e4a65a76e6`
- `BLAKE3`: `308e553a7598c1b6e37bf027b5a5785bc9f931388905774a20b7613aecd56e5e`
- Five boundary vectors (`empty`, `one-byte-zero`, `chunk-1024`, `stream-16385-high-leaf`, `raw-ctx32`).

## `blincs_0x58_kat.json` (`BLINCS_SPEC.pdf` §6 conformance suite)

- Normative spec: [`BLINCS_SPEC.pdf`](https://github.com/servil-software-factory/blincs-paper/releases/download/v2026.12/BLINCS_SPEC.pdf) (`PID = 0x58`, SHA-256 `41d7d5b21d373a4a0d46fda97dd0d10151dc39b4a76de89fbe0adda82b686ea8`, BLAKE3 `6ddf1e4427de60242d8d5b1d9b5742ef48facf3260548eb44a10f23b86bb37b6`)
- `SHA-256`: `74bbe247f8b4923deb8a1785d6e9463d386891cacfad9ee82439e0ad98b3788b`
- `BLAKE3`: `eda4057a2e17541c0b2bd0e33e363040a3cfea5e79345e9b509bdeef4b217b6f`
- Verifies `KeyGen_internal(S, pk_seed)` (`root = a97fc66dcbf3706d24ec9a6afebebe8c`), all 13 domain KAT outputs, multi-chunk `H_MSG` boundaries (`0/64/65/1024/1025` B), `CtxHash("example-context")`, HC16 Row-35 SHA-256 (`25c86f57...`) and all 3 Hypercube Winternitz vectors (including non-palindromic `00..0f`), all 3 full 6,720-byte end-to-end signatures (`vec_a`, `vec_b`, `vec_c`) matching exact `BLAKE3-256` and `SHA-256` hashes from §6.2, and all 33 required negative rejection checks across `signet`, `#![no_std]` `signet-verify`, freestanding `wasm32-unknown-unknown`, `reference/blincs.py`, and `reference/blincs.ts`.
