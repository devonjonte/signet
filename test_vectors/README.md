# Canonical `BLINCS-128` (`BLINCS-BLAKE3-q1e10-128-hc8-f16a10-soa-t3-7-7-7-14`, `PID = 0x5F`) Test Vectors

Canonical byte-for-byte test vectors for **`BLINCS-128`** (`BLINCS-BLAKE3-q1e10-128-hc8-f16a10-soa-t3-7-7-7-14`, `PID = 0x5F`, Hypercube `HC8`, `16 × 2^10` level-major `SoA` FORS, unconditional 3-ary 64-byte `WOTS_OTK`/`H_COMMIT`, salt-first wire layout, `6,480` bytes, `q_s = 10^10`). Every vector below is independently 5-way cross-verified across Rust host `Signet`, `#![no_std]` `CompactSignet`, `#![no_std]` `signet-verify`, pure-Python [`reference/blincs.py`](../reference/blincs.py), and Node 24 TypeScript [`reference/blincs.ts`](../reference/blincs.ts).

## Seed and SignetId

- `seed` (`32 B`): `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
- `SignetId` (`32 B`, `pk_seed || root`): `3e3f9d117f96e384a922fe7274b29fc7c199a8947cf1455f3a7ee380ab75c5eb`
- `K_v` (`32 B`, `0B KDF_VK(P; root)`): `b821ffa8eeb45629af6886406eb22533f74845e18fabc864c936b917682e6f72`

## `reference-imprint-1.bin` (`6,480` bytes)

- `opt_rand` (`32 B`): `[0x07; 32]`
- `ctx`: `b"BLINCS-BLAKE3-q1e10-128-hc8-f16a10-soa-t3-7-7-7-14 reference vector v1"` (`70` bytes)
- `ctx32`: `40ce7122276e0a12bc2ff765c2fd39d7cf79b00d67911a15bc74d1db553c6957`
- `msg`: `b"hello, BLINCS"` (`13` bytes)
- `SHA-256`: `d8b239d3b176df7d1c3cde760558500fa805abff4791a97fb19212d0b853204a`
- `BLAKE3`: `4d913882bafd11820f32a7fc04e237fcdb082ce792c3b7a58de3d17b6b8bd096`
- Intermediate KATs:
  - `R`: `dcf03112f85a8c57b4e28a07c146b36ddf6d796ca83fb56611f56b13dc052271`
  - `K_1`: `fc02eab140683fa3b0d3af4fa7ea715684a2ca98f44afb5bbdbc3141803ac387`
  - `mu`: `d852fa1f9b15c6b01ebdabdfbb97d77d34fa07153e521fc42f9c6591c719d706`
  - `X`: `83bcd4142fc951bdb165ebbff03475c7f0155aa89b268103dd39cbcf2307c243`
  - `J`: `0x714d4bc83` (`35`-bit bottom address from `X[0..8]`)

## `edge-vectors.json`

- `SHA-256`: `7f09ffbcbe061acb3b1810cf5ae0b63a76afaaff367134ec637676cae9668370`
- `BLAKE3`: `2dd3bb3a72d5dfbcb41d4b51dff2d1477167891a7914af73c93051b1ad1088ab`
- Five boundary vectors (`empty`, `one-byte-zero`, `chunk-1024`, `stream-16385-high-leaf`, `raw-ctx32`).

## `blincs_0x5f_kat.json` (`BLINCS_SPEC` §6 conformance suite)

- Approved spec thread: [servil-software-factory/signet #12](https://github.com/servil-software-factory/signet/issues/12) (`PID = 0x5F`; awaiting official `blincs-paper` `0x5F` KAT JSON publication for external cross-check).
- `SHA-256`: `05b0c86c21732a693450b8cf2bba05731bc4e7e7ea9a2a46afe37d0cf4d03c93`
- `BLAKE3`: `766a2d02c54384a1b024c5d1d933361e4e02bf63d7cff5463e1b4d98259cc1a7`
- Verifies `KeyGen_internal(S, pk_seed)` (`root = 45b8358ad884584a03529eff427ab9c3`, `K_v = cd895461469b65c4791116df61424b833c483336bda06da21ec0fb9ab73ea1e8`, `leaf_0 = 00c572c492c788a33fec1b87db05e465`, `leaf_1 = be140da3a01dedd9a7cc0fb4294547ba`), all 15 domain KAT outputs (including 3-ary 64-byte `WOTS_OTK_NODE` and `H_COMMIT_NODE` plus their 48-byte root pairs), multi-chunk `H_MSG` boundaries (`0/64/65/1024/1025` B), `CtxHash("example-context")`, HC8 Row-47 SHA-256 (`0f670739695e914bdb885462f8ffc03e6882887e5e832cce9dd39515b7b5bb15`) and all 3 Hypercube Winternitz vectors (including non-palindromic `00..0f`), and all 3 full 6,480-byte end-to-end signatures (`vec_a`, `vec_b`, `vec_c`) with negative rejection checks across all 5 implementations.
