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

Measured via [`devonjonte/bench-sigs`](https://devonjonte.github.io/bench-sigs/) (`4` rotated rounds × `8` batches × `100 ms` + `12` cold idle batches with `--layout-pad 0,512,1024,1536` + `--when-quiet`; `blincs` `feat/blincs-128-0x60` on `blake3-servil-core` `feat/tweak-counter@f05f016b5`, `394/394` Z3 proofs green):

| Host | KeyGen | Sign 64 B | Sign cold | Verify 64 B | Verify cold | Verify 1 MiB |
|---|---:|---:|---:|---:|---:|---:|
| **Ryzen 7 9700X** *(Zen 5 AVX-512)* | `44.24 ms` | **`405.1 µs`** | `554.2 µs` | **`3.20–3.59 µs`** | `5.02 µs` | **`64.06 µs`** |
| **EPYC 9255** *(Zen 5 AVX-512)* | `55.51 ms` | **`509.6 µs`** | `487.5 µs` | **`4.06 µs`** | `4.32 µs` | **`77.63 µs`** |
| **Apple M6** *(bare metal, SME2 + on-core NEON)* | `112.96 ms` | **`1.086 ms`** | `1.669 ms` | **`6.54 µs`** | `47.88 µs` | **`144.30 µs`** |
| **Apple M4** *(bare metal, SME + on-core NEON)* | `130.57 ms` | **`1.225 ms`** | `1.807 ms` | **`7.37 µs`** | `52.96 µs` | **`164.58 µs`** |
| **Xeon Gold 6330** *(Ice Lake AVX-512)* | `184.66 ms` | **`1.685 ms`** | `1.706 ms` | **`11.46 µs`** | `45.72 µs` | **`267.54 µs`** |
| **2× EPYC 7443** *(Zen 3 AVX2)* | `194.47 ms` | **`1.739 ms`** | `2.419 ms` | **`8.55 µs`** | `20.07 µs` | **`218.43 µs`** |
| **AmpereOne (VM)** *(ARM64 Linux VM)* | `495.94 ms` | **`4.443 ms`** | `4.450 ms` | **`19.82 µs`** | `25.21 µs` | **`681.09 µs`** |

Across all 7 hosts, `BLINCS-128 (0x60)` ranks **#1 of all 14 contenders on Verify 64 B** — faster than both **`RSA-2048 (VG)`** and **`ML-DSA-44 (VG)`** on every machine — and **#1 on Verify 1 MiB** on 6 of 7 hosts.

## Bare-Metal Arm Cortex-M55 Footprint (`#![no_std]`, `-C opt-level=s`, `thumbv8m.main-none-eabihf`)

- **`blincs-verify`:** **`7.1 KiB` Flash**, `0 B` static tables, `~2.2 KiB` peak verify stack, `0 B` heap.
