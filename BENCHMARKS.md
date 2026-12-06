# Benchmarks: `BLINCS-128` (`BLINCS-BLAKE3-q1e10-128-hc8-f16a10-soa-t3-7-7-7-14`, `PID = 0x5F`)

Signet runs strictly single-threaded on the calling thread via **`blake3-servil-core`** (requiring only the 1-token `Prepared` for `[[u8; 64]]` addition tracked in `BLAKE3 #635`, zero worker threads, zero background runtime).

- **Live interactive multi-host trade-off map:** **[https://devonjonte.github.io/bench-sigs/](https://devonjonte.github.io/bench-sigs/)**
- **Printable PDF benchmark report (with full BLAKE3 provenance appendix):** **[https://devonjonte.github.io/bench-sigs/bench-sigs-report.pdf](https://devonjonte.github.io/bench-sigs/bench-sigs-report.pdf)**

## Exact Zero-Variance BLAKE3 Compression Counts (`SPEC.md` §5.3)

Because Hypercube constant-sum Winternitz (`HC8`, `w = 8, len = 48, max_step = 7, Sigma = 108`) fixes the exact sum of every WOTS digit vector to `108` across all `4` hypertree layers and `0x5F` uses a `16 × 2¹⁰` level-major (`SoA`) FORS forest plus unconditional 3-ary 64-byte `WOTS_OTK_NODE` (`24` comps) and `H_COMMIT_NODE` (`8` comps) folding (`6,480 B` imprints, zero XOF), verification has **zero timing variance** from digit values (`752` compressions exact on `0–64 B` messages, or `751` with cached `K_v` inside `signet::SignetId`):

| Operation | Exact formula (`c_M = c(\|M\|)`) | `0` or `64 B` (exact) | `1 KiB` / `4 KiB` (exact) | Delta vs `0x5B` |
|---|---|---:|---:|---:|
| `Signet::from_seed` (`KeyGen`, `258 KiB` vEB cache) | `16,384 × 384 + 16,383` | `6,307,839` | `6,307,839` | **`-35.2%`** |
| `Signet::imprint` (cached, recomputing `K_v`) | `189,431 + 2·c_M` *(excl. self-verify)* | `189,433` | `189,463` / `189,565` | **`-55.7%`** |
| `Signet::imprint` (cached + pre-release self-verify) | `190,182 + 3·c_M` | `190,185` | `190,230` / `190,383` | **`-55.7%`** |
| `SignetId::verify` (zero-variance; `-1` cached `K_v`) | `751 + c_M` | `752` (`751` cached) | `767` / `818` | **`-39.1%`** |

## Real-Silicon 7-Host Measurements (`2026-12-06`, Single Core)

Measured via [`devonjonte/bench-sigs`](https://devonjonte.github.io/bench-sigs/) (`4` rotated rounds × `8` batches × `120 ms` + `12` cold idle batches with `--layout-pad 0,64,128,192` + `--when-quiet`; commit `47c94411` on minimal `blake3-servil-core` `287de469`, zero BLINCS-specific verify assembly; archived at `devonjonte/bench-hashes:data@67f7b9f5`):

| Host | KeyGen | Sign 64 B | Sign cold | Verify 64 B | Verify cold | Sign 1 MiB | Verify 1 MiB |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Apple M6** *(bare metal, SME2 + on-core NEON)* | `47.63 ms` | **`1.48 ms`** | `2.35 ms` | **`12.86 µs`** | `93.50 µs` | **`1.89 ms`** | **`150.48 µs`** |
| **Apple M4** *(bare metal, SME + on-core NEON)* | `53.16 ms` | **`1.69 ms`** | `2.60 ms` | **`14.74 µs`** | `102.73 µs` | **`2.16 ms`** | **`171.31 µs`** |
| **Ryzen 7 9700X** *(Zen 5 AVX-512)* | `18.04 ms` | **`562.1 µs`** | `807.1 µs` | **`7.99 µs`** | `13.17 µs` | **`746.7 µs`** | **`68.86 µs`** |
| **EPYC 9255** *(Zen 5 AVX-512)* | `22.53 ms` | **`703.4 µs`** | `705.2 µs` | **`10.26 µs`** | `11.80 µs` | **`934.9 µs`** | **`85.69 µs`** |
| **Xeon Gold 6330** *(Ice Lake AVX-512)* | `77.29 ms` | **`2.39 ms`** | `2.43 ms` | **`23.47 µs`** | `56.55 µs` | **`3.18 ms`** | **`281.74 µs`** |
| **2× EPYC 7443** *(Zen 3 AVX2)* | `77.83 ms` | **`2.39 ms`** | `2.93 ms` | **`17.62 µs`** | `41.75 µs` | **`3.01 ms`** | **`228.47 µs`** |
| **AmpereOne (VM)** *(ARM64 Linux VM)* | `209.79 ms` | **`6.47 ms`** | `6.48 ms` | **`36.25 µs`** | `45.51 µs` | **`8.57 ms`** | **`718.29 µs`** |

## Bare-Metal Arm Cortex-M33 & Cortex-M55 Footprint (`#![no_std]`, `-C opt-level=s`, `thumbv8m.main-none-eabihf`)

| Crate | Cortex-M33 `.text` | Cortex-M55 `.text` | `.data` / `.bss` | Notes |
|---|---:|---:|---:|---|
| **`CompactSignet`** (`signet --no-default-features`) | **`23,987 B`** | **`24,067 B`** | `0 B / 0 B` | `-3.3 KiB` smaller than `0x5B`, `<16 KiB` SRAM, `0.85 s` Sign M33 / `0.31 s` M55 |
| **`signet-verify`** (streaming `4×3` quads → `4` triples) | **`9,387 B`** | **`9,405 B`** | `0 B / 0 B` | `~2.8 KiB` peak stack, `0 B` static ROM table, `3.56 ms` Verify M33 / `1.33 ms` M55 |
