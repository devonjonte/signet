# Canonical `BLINCS-128-0x5B` (`BLINCS-BLAKE3-q1e12-128-hc16-f12-7-7-7-7-14`, `PID = 0x5B`) Test Vectors

Canonical byte-for-byte test vectors for **`BLINCS-128-0x5B`** (`BLINCS-BLAKE3-q1e12-128-hc16-f12-7-7-7-7-14`, `PID = 0x5B`, Hypercube `HC16`, `12 × 2^12` FORS, `6,080` bytes, `q_s = 10^12`). Every vector below is independently cross-verified by Rust (`signet` & `#![no_std]` `signet-verify`), pure-Python [`reference/blincs.py`](../reference/blincs.py), and Node 24 TypeScript [`reference/blincs.ts`](../reference/blincs.ts).

## Seed and SignetId

- `seed` (`32 B`): `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
- `SignetId` (`32 B`, `pk_seed || root`): `943fa5e12028cef2617d5fdc4aaad4f36c8ccfca80d76dfeffc33a10c7f88989`
- `K_v` (`32 B`, `0B KDF_VK(P; root)`): `26a0235f9fc82ea38a774fc9db7b5a2ce8cdef43553ff6b57e46aa92ffc85487`

## `reference-imprint-1.bin` (`6,080` bytes)

- `opt_rand` (`32 B`): `[0x07; 32]`
- `ctx`: `b"BLINCS-BLAKE3-q1e12-128-hc16-f12-7-7-7-7-14 reference vector v1"` (`63` bytes)
- `ctx32`: `6a64f48b6db2b11076ecd7756cfd930379a7f81c48fa160a9d2698a27298d26a`
- `msg`: `b"hello, BLINCS"` (`13` bytes)
- `SHA-256`: `812a23278a3ae0aff840c6d5af064e1acf5ec2858b0e8f0ce970e5bdaa90ae1d`
- `BLAKE3`: `4cf5447d5851240d61d13451f6747b10b0ae3959bca3472df0a9317d0c1ffb7a`
- Intermediate KATs:
  - `R`: `634b88b13341dda518e022566536264bebb2a780da2c99822444d449e03646bc`
  - `K_1`: `d588a3d4e02f7dbb09b938ba93b01f3dd3aebe228f2e15887f4f4e8a43595fdc`
  - `mu`: `2ff36965e4820ac5d019d5d0d885e28feb23bd077f0583a12a79453d79cc8f5f`
  - `X`: `5fa20a8986f5470074ad03edd222cd71595709dd65ccc121aa8556d18d6de678`
  - `J`: `0x186890aa25f` (`42`-bit bottom address from `X[0..8]`)

## `edge-vectors.json`

- `SHA-256`: `b59b5fc3d055a962746bdf6240ffb3e738607c8a54fb7300ea92e7faeff8d06e`
- `BLAKE3`: `44393bd5fbd8fd4018b4d46d31869ccfcc0816dcb91f7233e53422af514c28c0`
- Five boundary vectors (`empty`, `one-byte-zero`, `chunk-1024`, `stream-16385-high-leaf`, `raw-ctx32`).

## `blincs_0x5b_kat.json` (`BLINCS_SPEC.pdf` §6 conformance suite)

- Normative spec: [`BLINCS_SPEC.pdf`](https://github.com/servil-software-factory/blincs-paper/releases/download/v2026.12/BLINCS_SPEC.pdf) (`PID = 0x5B`, SHA-256 `ab7c1d5ee8e56c29c1facba241d2be353127a03ca484beca129f31c77f3486df`, BLAKE3 `ea186a60cfec3d21db1517e43d700f7b0d6333cba13f4160b83f82da53357d9a`)
- `SHA-256`: `c8838e397d38473cd1da3cc3f471d1dc8518bf03b297614c256ab07c54f4f33e`
- `BLAKE3`: `0a3bc8f99c378152b000a258dcfbad5c6749c10f43de457355221861977ebb57`
- Verifies `KeyGen_internal(S, pk_seed)` (`root = f4e142e8d3902e4576f3223b52f55db5`, `K_v = 80e9fbcf27cd2b7cf361ac589eb30a157b53e826c32218b03028f205c1120b30`), all 13 domain KAT outputs, multi-chunk `H_MSG` boundaries (`0/64/65/1024/1025` B), `CtxHash("example-context")`, HC16 Row-35 SHA-256 (`25c86f57...`) and all 3 Hypercube Winternitz vectors (including non-palindromic `00..0f`), all 3 full 6,080-byte end-to-end signatures (`vec_a`, `vec_b`, `vec_c`) matching exact `BLAKE3-256` and `SHA-256` hashes from §6.2, and all 51 required §6.2 negative rejection checks (all 17 per vector in Python and TypeScript; all 15 runtime checks plus static `&[u8; 32]` `ctx32` width enforcement in `signet` and `#![no_std]` `signet-verify`).
