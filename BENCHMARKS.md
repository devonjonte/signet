# Benchmarks — Signet BLINCS-160-0x5D

Exact single-core counts and benchmark status for **`BLINCS-BLAKE3-q40-192-hc16-f16-7-7-7-7-14`** (**`BLINCS-160-0x5D`**, `PID = 0x5D`, `12,272`-byte imprints, `48`-byte `SignetId`, exact zero-variance `1,875` Verify compressions on 0–64 B messages), wired to native `N = 24` SIMD kernels (`hash_many_xof48`, `hash_chains_40_trunc24`, `hash_chains_varlen_40_trunc24`, `hash_pairs_24_trunc24`, and `hash_merkle_path_24`) in `blake3-servil-core`.

## 1. Exact BLAKE3 compression counts (`64 B` message)

| Operation | `BLINCS-128-0x5B` (`n = 16`, `L = 36`, `Sigma = 169`) | `BLINCS-144-0x5C` (`n = 20`, `L = 44`, `Sigma = 219`) | **`BLINCS-160-0x5D` (`n = 24`, `L = 52`, `Sigma = 270`)** |
|---|---:|---:|---:|
| KeyGen (16,384 leaves + layer-4 cache) | `9,732,095` | `11,894,783` | **`14,057,471`** |
| Sign (`64 B`, cached layer-4, core) | `427,993` | `516,263` | **`604,532`** |
| Sign (`64 B`, including mandatory self-verify) | `429,227` | `517,815` | **`606,407`** |
| Verify (`64 B`, exact zero-variance) | `1,234` | `1,552` | **`1,875`** |
| Signature wire size / `VK + Sig` | `6,080 B` / `6,112 B` | `8,912 B` / `8,952 B` | **`12,272 B`** / **`12,320 B`** |
| Layer-4 internal Merkle cache (`16,383` nodes) | `262,128 B` (`256 KiB`) | `327,660 B` (`320 KiB`) | **`393,192 B`** (`384 KiB`) |

## 2. Multi-host & embedded measurements

Multi-host single-core bare-metal and embedded measurements for `BLINCS-160-0x5D` on `blake3-servil-core 0.16.0` (including freestanding zero-import `wasm32-unknown-unknown`, bare-metal Cortex-M Flash/stack, and 7-host `bench-sigs` across Zen 5, Ice Lake, Zen 3, Apple M4/M6 SME2, and AmpereOne) will be recorded here and published to `https://devonjonte.github.io/bench-sigs/` once `blake3-servil-core 0.16.0` is released.
