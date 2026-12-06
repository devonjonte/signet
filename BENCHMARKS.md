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

## Real-Silicon Measurements (`2026-12-06`, Single Core)

Measured via [`devonjonte/bench-sigs`](https://devonjonte.github.io/bench-sigs/) (`3` rotated rounds × `8` batches × `120 ms` + `8` cold idle batches with `--layout-pad 0,64,128` + `--when-quiet`; 7-host fleet sweep table updated with every website publication):

| Host | KeyGen | Sign 64 B | Verify 64 B | Sign 1 MiB | Verify 1 MiB |
|---|---:|---:|---:|---:|---:|
| **Ryzen 7 9700X** *(Zen 5 AVX-512)* | `18.04 ms` | **`561.5 µs`** | **`7.89 µs`** | **`748.7 µs`** | **`67.97 µs`** |
| **Apple M6** *(bare metal, SME2 + on-core NEON)* | `47.65 ms` | **`1.476 ms`** | **`12.82 µs`** | **`1.891 ms`** | **`150.42 µs`** |

## Bare-Metal Arm Cortex-M33 & Cortex-M55 Footprint (`#![no_std]`, `-C opt-level=s`, `thumbv8m.main-none-eabihf`)

| Crate | Cortex-M33 `.text` | Cortex-M55 `.text` | `.data` / `.bss` | Notes |
|---|---:|---:|---:|---|
| **`CompactSignet`** (`signet --no-default-features`) | **`23,818 B`** | **`23,898 B`** | `0 B / 0 B` | `-3,426 B` smaller than `0x5B` (`27,244 B`), `<16 KiB` SRAM |
| **`signet-verify`** (streaming `4×3` quads → `4` triples) | **`9,387 B`** | **`9,405 B`** | `0 B / 0 B` | `~2.8 KiB` peak stack (`< 3.36 KiB` `0x5B`), `0 B` static ROM table |
