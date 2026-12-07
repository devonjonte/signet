# Benchmarks: `BLINCS-128` (`PID = 0x60`)

`blincs` runs strictly single-threaded on the calling thread via **`blake3-servil-core`** (general-purpose Z3-proved counter-tweak single-block primitives across AVX-512, AVX2, Apple SME2, AArch64 NEON, and Arm Helium MVE; zero worker threads, zero background runtime).

- **Live interactive multi-host trade-off map:** **[https://devonjonte.github.io/bench-sigs/](https://devonjonte.github.io/bench-sigs/)**
- **Printable PDF benchmark report (with full provenance appendix):** **[https://devonjonte.github.io/bench-sigs/bench-sigs-report.pdf](https://devonjonte.github.io/bench-sigs/bench-sigs-report.pdf)**

## BLAKE3 Compression Counts (`0x60`, `[7, 8, 16]`, `6,240 B`)

Every internal compression in `0x60` processes at most 64 bytes (`flags = 27`, `t < 2^{58}`, bit-exact with standard BLAKE3 keyed XOF at byte seek `64 * t`). Zero-table `WOTS+C` (`w = 4, L = 64, σ = 68`) fixes total chain steps to `68` per hypertree layer, and 4-ary 64-byte single-block folds reduce `WOTS_OTK` to `21` compressions (`64 -> 16 -> 4 -> 1`) and `H_COMMIT` to `5` (`16 -> 4 -> 1`):

| Operation | Exact / Expected Compressions (`64 B` message) | Notes |
|---|---:|---|
| `Signet::from_seed` (`KeyGen`, `1.0 MiB` `TopCache`) | `16,121,857` | `65,536` leaves × `245` + `65,535` HT nodes + `2` KDF |
| `Signet::imprint` (cached, incl. `H_SUBSET` & `3×` `WOTS+C` grinding + self-verify) | `~145,500` *(expected)* | `94,080` L0/L1 WOTS + `24,560` FORS + `16,384` avg `H_SUBSET` + `9,372` avg `WOTS+C` + `510` Verify |
| `SignetId::verify` (zero-variance chain total, R1CS `9.18M` constraints) | **`510`** | `510` single-block compressions (`18.21M` witness-assisted ZK-Sign) |

## Real-Silicon 7-Host Measurements (`2026-12-07`, Single Core)

Measured via [`devonjonte/bench-sigs`](https://devonjonte.github.io/bench-sigs/) (`4` rotated rounds × `8` batches × `100 ms` + `12` cold idle batches with `--layout-pad 0,512,1024,1536` + `--when-quiet`; `bench-sigs@9cb89641`, `blincs@67506dc`, `blake3-servil-core@f05f016b5`, `394/394` Z3 proofs green):

| Host | KeyGen | Sign 64 B | Sign cold | Verify 64 B | Verify cold | Verify 1 MiB |
|---|---:|---:|---:|---:|---:|---:|
| **Ryzen 7 9700X** *(Zen 5 AVX-512)* | `44.23 ms` | **`405.54 µs`** | `569.78 µs` | **`3.20 µs`** | `4.74 µs` | **`63.75 µs`** |
| **EPYC 9255** *(Zen 5 AVX-512)* | `55.64 ms` | **`508.47 µs`** | `493.17 µs` | **`4.08 µs`** | `4.24 µs` | **`78.29 µs`** |
| **Apple M6** *(bare metal, SME2 + on-core NEON)* | `112.97 ms` | **`1.09 ms`** | `1.64 ms` | **`6.55 µs`** | `47.88 µs` | **`144.35 µs`** |
| **Apple M4** *(bare metal, SME + on-core NEON)* | `130.56 ms` | **`1.22 ms`** | `1.80 ms` | **`7.38 µs`** | `53.23 µs` | **`164.58 µs`** |
| **Xeon Gold 6330** *(Ice Lake AVX-512)* | `184.63 ms` | **`1.69 ms`** | `1.77 ms` | **`11.46 µs`** | `46.10 µs` | **`266.09 µs`** |
| **2× EPYC 7443** *(Zen 3 AVX2)* | `194.33 ms` | **`1.73 ms`** | `2.49 ms` | **`8.52 µs`** | `20.47 µs` | **`216.99 µs`** |
| **AmpereOne (VM)** *(ARM64 Linux VM)* | `495.51 ms` | **`4.39 ms`** | `4.29 ms` | **`19.79 µs`** | `25.44 µs` | **`673.78 µs`** |

Across all 7 hosts, `BLINCS-128 (0x60)` ranks **#1 of all 14 contenders on Verify 64 B** — faster than both **`RSA-2048 (VG)`** and **`ML-DSA-44 (VG)`** on every machine — and **#1 on Verify 1 MiB** on 6 of 7 hosts.

## Bare-Metal Arm Cortex-M33 & Cortex-M55 Helium MVE Footprint (`#![no_std]`)

Measured on standalone linked bare-metal ELFs (`thumbv8m.main-none-eabihf`, `opt-level = "s"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`, MPS2 AN505 `-C target-cpu=cortex-m33` and MPS3 AN547 `-C target-cpu=cortex-m55` with 4-lane Helium MVE; excluding test input fixtures):

| Target | Entry Point | `blincs` Own Code | Full Linked ELF Flash *(incl. BLAKE3 asm + `core`)* | Static RAM (`.data` + `.bss`, `0 B` tables) | Peak Call-Graph Stack *(incl. BLAKE3)* |
|---|---|---:|---:|---:|---:|
| **Cortex-M33** *(Thumb-2 scalar)* | `blincs_verify::SignetId::verify_streaming` | **`1.6 KiB`** (`1,628 B`) | `31.7 KiB` (`32,458 B`) | `4 B` | **`3.33 KiB`** (`3,412 B`) |
| **Cortex-M33** *(Thumb-2 scalar)* | `blincs_verify::SignetId::verify` | **`3.8 KiB`** (`3,870 B`) | `33.7 KiB` (`34,536 B`) | `4 B` | **`3.49 KiB`** (`3,572 B`) |
| **Cortex-M33** *(Thumb-2 scalar)* | `blincs::CompactSignet::from_seed` | **`1.6 KiB`** (`1,660 B`) | `30.7 KiB` (`31,404 B`) | `4 B` | **`2.13 KiB`** (`2,180 B`) |
| **Cortex-M33** *(Thumb-2 scalar)* | `blincs::CompactSignet::imprint_into` *(incl. self-verify)* | **`8.5 KiB`** (`8,740 B`) | `42.4 KiB` (`43,434 B`) | `4 B` | **`6.46 KiB`** (`6,616 B`) |
| **Cortex-M55** *(4-lane Helium MVE)* | `blincs_verify::SignetId::verify_streaming` | **`1.7 KiB`** (`1,696 B`) | `58.8 KiB` (`60,168 B`) | `4 B` | **`4.38 KiB`** (`4,488 B`) |
| **Cortex-M55** *(4-lane Helium MVE)* | `blincs_verify::SignetId::verify` | **`3.9 KiB`** (`3,966 B`) | `60.9 KiB` (`62,312 B`) | `4 B` | **`4.47 KiB`** (`4,576 B`) |
| **Cortex-M55** *(4-lane Helium MVE)* | `blincs::CompactSignet::from_seed` | **`3.3 KiB`** (`3,328 B`) | `59.1 KiB` (`60,510 B`) | `4 B` | **`3.47 KiB`** (`3,552 B`) |
| **Cortex-M55** *(4-lane Helium MVE)* | `blincs::CompactSignet::imprint_into` *(incl. self-verify)* | **`9.2 KiB`** (`9,430 B`) | `72.9 KiB` (`74,694 B`) | `4 B` | **`7.38 KiB`** (`7,552 B`) |

- On **Cortex-M55 Helium MVE**, `blake3-servil-core` links all four Z3-proved 4-lane MVE kernels (`24.1 KiB` unrolled assembly: `compress4_w4_mve`, `compress4_w8_mve`, `compress4_w12_mve`, `compress4_mve`) alongside the Thumb-2 scalar kernels (`16.0 KiB`).
- **`CompactSignet`** runs **`244 / 245` (`99.6%`)** of every WOTS public key leaf (`WOTS_PRF`, `WOTS_CHAIN`, `WOTS_OTK` levels `0` and `1`) and all `FORS_PRF`, `FORS_LEAF`, and `h = 1` FORS Merkle folds in 4-lane Helium MVE, writing the `6,240 B` signature directly into the caller's output buffer with zero heap allocation.
- **`blincs-verify`** streams `0 -> 6,240 B` in forward wave-major order (`0 B` signature buffer, `0 B` lookup tables, `0 B` heap) while batching WOTS chains (16-chain chunks), `WOTS_OTK` (4-quad `64 B` blocks), FORS leaves (16 lanes), and Merkle waves (16–20 lanes) onto 4-lane Helium MVE.
