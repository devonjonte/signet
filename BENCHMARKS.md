# Benchmarks — Signet BLINCS-144-0x5C

Single-core performance specification and measurement record for **`BLINCS-BLAKE3-q1e12-160-hc16-f14-7-7-7-7-14`** (`BLINCS-144-0x5C`, `PID = 0x5C`, `8,912`-byte imprints, `40`-byte `SignetId`, exact zero-variance `1,552` Verify compressions on 0–64 B messages), linked against `blake3-servil-core` (including `hash_merkle_path_20` and native `N = 20` SIMD kernels).

- **Interactive 7-host comparison map:** **[https://devonjonte.github.io/bench-sigs/](https://devonjonte.github.io/bench-sigs/)**
- **Printable PDF benchmark report (with full provenance appendix):** **[https://devonjonte.github.io/bench-sigs/bench-sigs-report.pdf](https://devonjonte.github.io/bench-sigs/bench-sigs-report.pdf)**

## 1. Exact BLAKE3 compression counts (`64 B` message)

| Operation | Exact formula (`c_M = c(\|M\|)`) | Exact (`64 B` msg) |
|---|---|---:|
| KeyGen (`16,384` leaves + layer-4 `320 KiB` cache) | `16,384 * 725 + 16,383` | **`11,894,783`** |
| Sign (`64 B`, cached layer-4, core) | `516,261 + 2*c_M` | **`516,263`** |
| Sign (`64 B`, including mandatory self-verify) | `517,812 + 3*c_M` | **`517,815`** |
| Verify (`64 B`) | `1,551 + c_M` | **`1,552`** |
| Wire size (`Imprint` / `VK + Sig`) | `32 + 14*260 + 4*1020 + 1160` | **`8,912 B` / `8,952 B`** |

## 2. Architecture & kept optimizations

- **Hypercube `HC16` (`coding.rs`):** compact reachable-band 3-tier `U160` / `u128` / `u64` DP table (`~102 KiB`, initialized once via `OnceLock`) with 2-level `4 × 4` parallel prefix-sum search (`signet`), paired with zero-ROM-table 3-tier narrowing peel on 64-bit targets and compact 32-bit peel on 32-bit MCUs (`signet-verify`).
- **Native `N = 20` SIMD + pruned Merkle path climb (`blake3-servil-core`):** `hash_many_xof40`, `hash_many_trunc20` (`Packed<56>`), `hash_pairs_20_trunc20`, `hash_merkle_path_20` (for all 42 HT Merkle climb levels plus trailing `WOTS_OTK_NODE` `3 -> 2 -> 1` and `H_COMMIT_NODE` `2 -> 1`), `hash_chains_36_trunc20`, and `hash_chains_varlen_36_trunc20`.
- **Zero-copy ping-pong & L2-resident tiling:** unified thread-local `WotsTileScratch` (`128`-leaf tiles) shared across FORS (`14 × 2^{12}`, handing off its `14 × 64` frontier at height 6 to a cross-tree SIMD sweep), lower-HT subtrees, and KeyGen.
- **7-host single-core sweep (`blake3-servil-core 0.16.0`):** pending final `0.16.0` tag; will populate exact 7-host medians (Apple M6, Apple M4, Ryzen 7 9700X, EPYC 9255, Xeon Gold 6330, 2× EPYC 7443, AmpereOne VM) and bare-metal Cortex-M Flash/stack measurements here once `0.16.0` is published.
