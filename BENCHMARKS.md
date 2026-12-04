# Benchmarks: `BLINCS-128-0x58` (`BLINCS-BLAKE3-q40-128-hc16-7-7-7-7-14`, `PID = 0x58`)

Signet runs strictly single-threaded on the calling thread via crates.io **`blake3-servil-core = "=0.15.0"`** (`0.15.0+17c33b53947bc29db51a058ec5f9ff304021626b`, zero worker threads, zero background runtime).

- **Live interactive multi-host trade-off map:** **[https://devonjonte.github.io/bench-sigs/](https://devonjonte.github.io/bench-sigs/)**
- **Raw TSV samples and dual checksums (`SHA256SUMS` + `BLAKE3SUMS`):** [`devonjonte/bench-sigs` `results/2026-12-04-blincs-pid58-pid59/`](https://github.com/devonjonte/bench-sigs/tree/main/results/2026-12-04-blincs-pid58-pid59) (benchmarking `devonjonte/signet:blincs-pid58` commit `05933b60d3bb2a51e3bc5757239d26e6d02600cc` on `blake3-servil-core = "=0.15.0"`).

## Exact Zero-Variance BLAKE3 Compression Counts (`BLINCS_SPEC.pdf` §4.4)

Because Hypercube constant-sum Winternitz (`HC16`, `w = 16, len = 36, max_step = 15, Sigma = 169`) fixes the exact sum of every WOTS digit vector to `169` across all `5` hypertree layers, verification has **zero timing variance** from digit values (`1,276` compressions exact for any message fitting in 1 BLAKE3 chunk):

| Operation | Exact formula (`c_M = c(\|M\|)`) | `0` or `64 B` (exact) | `1 KiB` / `4 KiB` (exact) |
|---|---|---:|---:|
| `Signet::from_seed` (`KeyGen`, `256 KiB` cache) | `16,384 × 593 + 16,383` | `9,732,095` | `9,732,095` |
| `Signet::imprint` (`256 KiB` cache, spec) | `458,711 + 3·c_M` *(excl. self-verify)* | `458,714` | `458,714` / `458,726` |
| `Signet::imprint` (`256 KiB` cache + pre-release self-verify) | `459,986 + 4·c_M` *(timed below)* | `459,990` | `459,990` / `460,006` |
| `SignetId::verify` (zero-variance) | `1,275 + c_M` | `1,276` | `1,276` / `1,280` |

## Multi-Host Single-Core Measurements (2026-12-04)

Measured via [`devonjonte/bench-sigs`](https://github.com/devonjonte/bench-sigs) using `bench-hashes`'s `clocks` crate (raw monotonic wall clock, core cycles, instructions, cache misses, clock speed, and quiet-host load gating; 4 alternating fresh-process layouts per host, multi-key pools, self-verified before timing, `n = 32` batches per cell).

**Scope:** The first 6 rows are **native bare-metal machines** (Apple Macs on AC power with `lowpowermode 0`; Linux x86-64 hosts on `performance` governor). The last row is a **Linux ARM64 cloud VM** (`AmpereOne (VM)`), listed separately for VM scope.

### Signet `BLINCS-128-0x58` (`6,720 B` sig, `32 B` VK) and Speedup vs `BLINCS-128-0x56` (`5,760 B`, same `0.15.0` backend)

| Machine | Architecture | KeyGen (`256 KiB` cache) | Sign `64 B` | Verify `64 B` | Verify `1 MiB` | Sign `16 MiB` |
|---|---|---:|---:|---:|---:|---:|
| **Apple M6** *(bare metal)* | ARM64 · SME2+NEON+SHA3 | **67.65 ms** (`-58.1%`) | **3.47 ms** (`-47.9%`) | **19.82 µs** (`-58.8%`) | **156.50 µs** (`-14.7%`) | **10.18 ms** (`-23.8%`) |
| **Apple M4** *(bare metal)* | ARM64 · SME+NEON+SHA3 | **76.21 ms** (`-57.7%`) | **4.00 ms** (`-47.2%`) | **22.33 µs** (`-58.1%`) | **177.26 µs** (`-14.0%`) | **12.07 ms** (`-23.0%`) |
| **Ryzen 7 9700X** *(bare metal)* | Zen 5 · AVX-512+VAES | **27.26 ms** (`-60.2%`) | **1.34 ms** (`-51.5%`) | **13.81 µs** (`-50.4%`) | **73.98 µs** (`-16.2%`) | **4.27 ms** (`-25.1%`) |
| **EPYC 9255** *(bare metal)* | Zen 5 · AVX-512+VAES | **34.05 ms** (`-60.4%`) | **1.68 ms** (`-51.5%`) | **17.48 µs** (`-50.5%`) | **92.45 µs** (`-15.5%`) | **5.31 ms** (`-25.4%`) |
| **Xeon Gold 6330** *(bare metal)* | Ice Lake · AVX-512+VAES | **119.39 ms** (`-59.9%`) | **5.83 ms** (`-51.3%`) | **38.55 µs** (`-51.4%`) | **297.21 µs** (`-12.0%`) | **18.55 ms** (`-24.8%`) |
| **2× EPYC 7443** *(bare metal)* | Zen 3 · AVX2+AES-NI | **121.13 ms** (`-61.1%`) | **5.85 ms** (`-51.6%`) | **26.34 µs** (`-54.2%`) | **236.51 µs** (`-11.6%`) | **16.13 ms** (`-27.7%`) |
| **AmpereOne (VM)** *(Linux VM)* | ARM64 · NEON+Crypto | **322.78 ms** (`-60.9%`) | **15.77 ms** (`-50.6%`) | **59.27 µs** (`-59.5%`) | **735.16 µs** (`-10.4%`) | **53.10 ms** (`-23.5%`) |

### Comparison Against `BLINCS-144-0x59`, `SLH-DSA-128s`, `ML-DSA-44`, and `FAEST-EM-128s` (Same Run)

Cell order: `BLINCS-128-0x58` (`6,720 B`) / `BLINCS-144-0x59` (`9,712 B`) / `SLH-DSA-128s` (`7,856 B`) / `ML-DSA-44` (`mldsa-native`, `2,420 B` + `1,312 B` VK) / `ML-DSA-44 (VG)` (`pyca/verified-garbage`) / `FAEST-EM-128s` (`3,466 B`).

| Machine | Verify `64 B` | Sign `64 B` | Verify `1 MiB` | Sign `16 MiB` |
|---|---|---|---|---|
| **Apple M6** *(bare metal)* | 19.8 / 23.4 / 246.8 / 12.7 / **9.2 µs** / 1.49 ms | 3.47 / 4.94 / 246.35 ms / 38.2 / **29.3 µs** / 1.82 ms | **156.5** / 159.9 µs / 1.81 / 1.26 ms / 846.5 µs / 2.21 ms | **10.18** / 11.65 / 296.86 / 20.14 / 13.43 / 13.96 ms |
| **Apple M4** *(bare metal)* | 22.3 / 26.4 / 280.9 / 13.9 / **10.5 µs** / 1.81 ms | 4.00 / 5.66 / 282.50 ms / 42.4 / **32.9 µs** / 2.20 ms | **177.3** / 180.4 µs / 1.97 / 1.34 ms / 965.2 µs / 2.63 ms | **12.07** / 13.74 / 338.69 / 21.28 / 15.32 / 15.63 ms |
| **Ryzen 7 9700X** *(bare metal)* | 13.8 / 15.7 / 118.5 / 11.4 / **11.1 µs** / 1.12 ms | 1.34 / 1.73 / 77.13 ms / **37.0** / 38.7 µs / 1.34 ms | **74.0** / 76.5 µs / 1.72 / 1.48 / 1.36 / 2.56 ms | **4.27** / 4.66 / 128.23 / 23.50 / 21.64 / 24.42 ms |
| **EPYC 9255** *(bare metal)* | 17.5 / 19.9 / 150.5 / 14.4 / **13.9 µs** / 1.41 ms | 1.68 / 2.16 / 97.55 ms / **46.7** / 48.9 µs / 1.68 ms | **92.5** / 94.7 µs / 2.18 / 1.86 / 1.71 / 3.23 ms | **5.31** / 5.81 / 161.90 / 29.67 / 27.26 / 30.76 ms |
| **Xeon Gold 6330** *(bare metal)* | 38.6 / 46.7 / 372.8 / **33.0** / 34.8 µs / 3.72 ms | 5.83 / 7.50 / 219.05 ms / **115.8** / 128.7 µs / 4.50 ms | **297.2** / 305.2 µs / 6.32 / 3.75 / 4.36 / 7.30 ms | **18.55** / 20.25 / 409.61 / 59.63 / 68.89 / 61.53 ms |
| **2× EPYC 7443** *(bare metal)* | 26.3 / 33.3 / 207.7 / **19.1** / **19.1 µs** / 2.44 ms | 5.85 / 7.18 / 136.69 ms / **64.2** / 65.3 µs / 3.04 ms | **236.5** / 242.8 µs / 2.82 / 1.98 / 2.09 / 4.41 ms | **16.13** / 17.41 / 220.37 / 31.45 / 33.11 / 34.14 ms |
| **AmpereOne (VM)** *(Linux VM)* | 59.3 / 71.2 / 586.0 / 41.9 / **28.4 µs** / 5.60 ms | 15.77 / 19.39 / 590.09 ms / 126.4 / **93.1 µs** / 7.24 ms | **735.2** / 742.9 µs / 3.86 / 3.25 / 2.06 / 9.13 ms | 53.10 / 57.07 / 698.14 / 52.77 / **32.90 ms** / 64.90 ms |

Summary takeaways:
- **Against `BLINCS-128-0x56` (`w = 64`):** `BLINCS-128-0x58` (`HC16`) is **`-57.7%` to `-61.1%` faster KeyGen**, **`-47.2%` to `-51.6%` faster Sign 64 B**, and **`-50.4%` to `-59.5%` faster Verify 64 B** across all 7 machines at `+960 B` signature size (`6,720 B` vs `5,760 B`), with strictly zero timing variance on verification.
- **Against hash-only `SLH-DSA-128s`:** `BLINCS-128-0x58` is **14.5% smaller** (`6,720 B` vs `7,856 B`), **7.9×–12.6× faster to verify** at `64 B`, **23.4×–71.0× faster to sign** at `64 B`, and **11.1×–23.3× faster to verify** at `1 MiB` across all 6 bare-metal machines.
- **Against lattice `ML-DSA-44` and AES/VOLE `FAEST-EM-128s`:** `BLINCS-128-0x58` verifies `64 B` within **`1.17×–1.21×` of `mldsa-native`** on AVX-512 x86-64 (`13.8 µs` vs `11.4 µs` on Ryzen 7 9700X, `38.6 µs` vs `33.0 µs` on Xeon Gold 6330) while verifying **`75×–96×` faster than `FAEST-EM-128s`** and matching `FAEST-EM-128s` `64 B` signing on Zen 5 (`1.34 ms` on 9700X, `1.68 ms` on EPYC 9255). On large inputs, `BLINCS-128-0x58` is **#1 fastest to verify at `1 MiB` on all 7 machines** (`74.0 µs` on 9700X, `20.0×` faster than `mldsa-native`) and **#1 fastest to sign at `16 MiB` on all 6 bare-metal machines** (`4.27 ms` on 9700X, `10.18 ms` on Apple M6).

## Reproducing

Multi-contender comparison (`devonjonte/bench-sigs`):

```sh
sh tools/fetch_deps.sh
BENCH_SIGS_DEPS="$PWD/deps" cargo build --release --locked
./target/release/bench-sigs --self-test
for c in signet signet144 slh_dsa_sha2_128s mldsa44 mldsa44_vg faest_em_128s; do
  ./target/release/bench-sigs --contender "$c" --when-quiet
done
```
