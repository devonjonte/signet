# Canonical `BLINCS-BLAKE3-q1e12-192-hc16-f16-7-7-7-7-14` (`BLINCS-160-0x5D`, `PID = 0x5D`) Test Vectors

Canonical byte-for-byte test vectors for the **`BLINCS-BLAKE3-q1e12-192-hc16-f16-7-7-7-7-14`** (`PID = 0x5D`, Hypercube `HC16`) suite (`SPEC.md` / [`BLINCS160_SPEC.pdf`](https://github.com/servil-software-factory/blincs-paper/releases/tag/v2026.12), `12,272` bytes, `q_s = 10^12`). Every vector below is independently cross-verified by Rust (`signet` & `#![no_std]` `signet-verify`), pure-Python [`reference/blincs.py`](../reference/blincs.py), and Node 24 TypeScript [`reference/blincs.ts`](../reference/blincs.ts).

## Seed and SignetId

- `seed` (`32 B`): `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`
- `SignetId` (`48 B`, `pk_seed || root`): `377da3ffb3a0f583518e159f5311a6cf5266ab215a8042c9cb53b14c689137d51d542fac8c61dae8e926f8d358fbb75c`
- Derived `K_v` (`32 B`, `KDF_VK(P; root)`): `b19b6703a31f0d297ef9f456cbf301a3e2a7d538c0573095caa1f6805d55e876`

## `reference-imprint-1.bin` (`12,272` bytes)

- `opt_rand` (`32 B`): `[0x07; 32]`
- `ctx`: `b"BLINCS-BLAKE3-q1e12-192-hc16-f16-7-7-7-7-14 reference vector v1"` (`63` bytes)
- `ctx32`: `0d18d574b2461402fb25a4c0ac8fa518967c8d512a38fcaaa87c5581bbf7e165`
- `msg`: `b"hello, BLINCS-160"` (`17` bytes)
- `SHA-256`: `7cabbf7deb29b3982b7ac0c0325c471d8d8fe1d67cc66787ec7cd01edbe9fae1`
- `BLAKE3`: `54fc8a51bc607152644704543e4915434d7b4c6dccedbd90c486890dfaec6036`
- Intermediate KATs:
  - `R`: `fa9412086158b2fbd8b36ad7b55d51dcdd23f1af389592bb149dc6c5c6c77571`
  - `K_1`: `bdd4f9a8925c6a6f9ece086854060cbf0bc7deb9dbe5380f282481639ee73327`
  - `mu`: `bd27d83087adc249b61db1142ddd2b2c3f4f2732814c3252d274afd88b233833`
  - `X`: `7adee36e7469e7fd6399ba2141c698a04127522cea1e5d8984f09d55b9513c8a`
  - `J`: `0x1746ee3de7a` (`42`-bit bottom address, `low_42(X[0..8])`)

## `edge-vectors.json`

- `SHA-256`: `70ffafb92ce1d6517fed7636b5ba341d6a6e83c3725b5f6e37f4fad020a2a764`
- `BLAKE3`: `65a43147fcd523e8b58f5412d1068bf70fd357e153f24c7579886e6af9b34c6f`
- Five boundary vectors (`empty`, `one-byte-zero`, `chunk-1024`, `stream-16385-high-leaf`, `raw-ctx32`).

## `blincs160_0x5d_kat.json` (`BLINCS160_SPEC.pdf` §6 conformance suite)

- Normative spec: [`BLINCS160_SPEC.pdf`](https://github.com/servil-software-factory/blincs-paper/releases/tag/v2026.12) (`blincs-paper` release `v2026.12`)
- `SHA-256`: `1ad2b66d8f33f43aad38c4d46c5087492ea690725c133b1da6199fa2410faccf`
- `BLAKE3`: `ab524342702cf0943c0ffbd3684493d62830a410f9f16b5274037a520f16bf03`
- Verifies `KeyGen_internal(S, pk_seed)` (`root = beaa8cc0d533ba302cf1afe33cfdda59a50dfa42d48cc264`, `K_v = f3bcc2ae9ef6c46f9f10b61b8a12fc47d535d38dc5c760f43608a70c779ae400`), all 13 domain KAT outputs, multi-chunk `H_MSG` boundaries (`0/64/65/1024/1025` B), `CtxHash("example-context")`, HC16 Row-51 SHA-256 (`fb3b1372...`) and all 3 Hypercube Winternitz vectors (including non-palindromic `00..17`), all 3 full 12,272-byte end-to-end signatures (`vec_a`, `vec_b`, `vec_c`) matching exact `BLAKE3-256` and `SHA-256` hashes from §6.2, and all 33 core + 18 interface negative rejection checks across `signet`, `#![no_std]` `signet-verify`, `reference/blincs.py`, and `reference/blincs.ts`.
