# Benchmarks: `BLINCS-BLAKE3-q40-7-7-7-7-14` (`PID = 0x56`)

Signet runs strictly single-threaded on the calling thread via `blake3-servil-core = "=0.13.0"` (zero worker threads, zero background runtime).

- **Live interactive multi-host trade-off map:** **[https://devonjonte.github.io/bench-sigs/](https://devonjonte.github.io/bench-sigs/)**
- **Raw TSV samples and dual checksums (`SHA256SUMS` + `BLAKE3SUMS`):** [`devonjonte/bench-sigs` `results/2026-12-03/`](https://github.com/devonjonte/bench-sigs/tree/main/results/2026-12-03) (`bec79c7c79bcad2f7b86f1ad17deb6f11a618386`, benchmarking `signet` commit `2c5d999e84254dc60527aa4c615b0a14e216643a`).

## Exact BLAKE3 Compression Counts (`BLINCS_SPEC.pdf` §4.3)

| Operation | Exact formula (`c_M = c(\|M\|)`) | Min / mean / max (`0` or `64 B`) | Mean (`1 KiB` / `4 KiB`) |
|---|---|---:|---:|
| `Signet::from_seed` (`KeyGen`, `256 KiB` cache) | `16,384 * 1,547 + 16,383` | `25,362,431` (exact) | `25,362,431` |
| `Signet::imprint` (`256 KiB` cache + self-verify) | `949,619 + 3*c_M + sum_{l=0}^3 V_l` *(spec)* | `949,874` / `952,443.2` / `955,166` | `952,488.2` / `952,641.2` |
| `SignetId::verify` (zero heap alloc) | `370 + c_M + sum_{l=0}^4 V_l` | `686` / `3,897.5` / `7,301` | `3,912.5` / `3,963.5` |

## Multi-Host Single-Core Measurements (2026-12-03)

Measured via [`devonjonte/bench-sigs`](https://github.com/devonjonte/bench-sigs) using `bench-hashes`'s `clocks` crate (raw monotonic wall clock, core cycles, instructions, cache misses, clock speed, and quiet-host load gating; 4 alternating fresh-process layouts per host, multi-key pools, self-verified before timing).

**Scope:** The first 6 rows are **native bare-metal machines** (Apple Macs on AC power with `lowpowermode 0`; Linux x86-64 hosts on `performance` governor). The last row is a **Linux ARM64 cloud VM** (`AmpereOne (VM)`), listed separately for VM scope.

### Signet (`BLINCS-BLAKE3-q40-7-7-7-7-14`, `5,760 B` sig, `32 B` VK)

| Machine | Architecture | KeyGen (`256 KiB` cache) | Sign `64 B` | Verify `64 B` | Verify `1 MiB` | Sign `16 MiB` |
|---|---|---:|---:|---:|---:|---:|
| **Apple M6** *(bare metal)* | ARM64 · SME2+NEON+SHA3 | 166.42 ms | 6.83 ms | 48.3 µs | 184.2 µs | 13.53 ms |
| **Apple M4** *(bare metal)* | ARM64 · SME+NEON+SHA3 | 189.55 ms | 7.88 ms | 53.9 µs | 205.1 µs | 15.98 ms |
| **Ryzen 7 9700X** *(bare metal)* | Zen 5 · AVX-512+VAES | 105.67 ms | 4.17 ms | 32.9 µs | 92.9 µs | 7.11 ms |
| **EPYC 9255** *(bare metal)* | Zen 5 · AVX-512+VAES | 133.63 ms | 5.26 ms | 41.8 µs | 116.1 µs | 8.90 ms |
| **Xeon Gold 6330** *(bare metal)* | Ice Lake · AVX-512+VAES | 317.53 ms | 12.91 ms | 90.3 µs | 348.9 µs | 25.66 ms |
| **2× EPYC 7443** *(bare metal)* | Zen 3 · AVX2+AES-NI | 310.35 ms | 12.08 ms | 62.0 µs | 271.7 µs | 22.35 ms |
| **AmpereOne (VM)** *(Linux VM)* | ARM64 · NEON+Crypto | 825.40 ms | 32.03 ms | 146.2 µs | 827.6 µs | 69.33 ms |

### Comparison Against SLH-DSA-128s, ML-DSA-44, and FAEST-EM-128s (Same Run)

Cell order: `Signet (BLINCS-q40)` / `SLH-DSA-128s` (`7,856 B`) / `ML-DSA-44` (`mldsa-native`, `2,420 B` + `1,312 B` VK) / `ML-DSA-44 (VG)` (`pyca/verified-garbage`) / `FAEST-EM-128s` (`3,466 B`).

| Machine | Verify `64 B` | Sign `64 B` | Verify `1 MiB` | Sign `16 MiB` |
|---|---|---|---|---|
| **Apple M6** *(bare metal)* | 48.3 µs / 246.8 µs / 12.7 µs / **9.2 µs** / 1.49 ms | 6.83 ms / 246.35 ms / 38.2 µs / **29.3 µs** / 1.82 ms | **184.2 µs** / 1.81 ms / 1.26 ms / 846.5 µs / 2.21 ms | 13.53 ms / 296.86 ms / 20.14 ms / **13.43 ms** / 13.96 ms |
| **Apple M4** *(bare metal)* | 53.9 µs / 280.9 µs / 13.9 µs / **10.5 µs** / 1.81 ms | 7.88 ms / 282.50 ms / 42.4 µs / **32.9 µs** / 2.20 ms | **205.1 µs** / 1.97 ms / 1.34 ms / 965.2 µs / 2.63 ms | 15.98 ms / 338.69 ms / 21.28 ms / **15.32 ms** / 15.63 ms |
| **Ryzen 7 9700X** *(bare metal)* | 32.9 µs / 118.5 µs / 11.4 µs / **11.1 µs** / 1.12 ms | 4.17 ms / 77.13 ms / **37.0 µs** / 38.7 µs / 1.34 ms | **92.9 µs** / 1.72 ms / 1.48 ms / 1.36 ms / 2.56 ms | **7.11 ms** / 128.23 ms / 23.50 ms / 21.64 ms / 24.42 ms |
| **EPYC 9255** *(bare metal)* | 41.8 µs / 150.5 µs / 14.4 µs / **13.9 µs** / 1.41 ms | 5.26 ms / 97.55 ms / **46.7 µs** / 48.9 µs / 1.68 ms | **116.1 µs** / 2.18 ms / 1.86 ms / 1.71 ms / 3.23 ms | **8.90 ms** / 161.90 ms / 29.67 ms / 27.26 ms / 30.76 ms |
| **Xeon Gold 6330** *(bare metal)* | 90.3 µs / 372.8 µs / **33.0 µs** / 34.8 µs / 3.72 ms | 12.91 ms / 219.05 ms / **115.8 µs** / 128.7 µs / 4.50 ms | **348.9 µs** / 6.32 ms / 3.75 ms / 4.36 ms / 7.30 ms | **25.66 ms** / 409.61 ms / 59.63 ms / 68.89 ms / 61.53 ms |
| **2× EPYC 7443** *(bare metal)* | 62.0 µs / 207.7 µs / **19.1 µs** / **19.1 µs** / 2.44 ms | 12.08 ms / 136.69 ms / **64.2 µs** / 65.3 µs / 3.04 ms | **271.7 µs** / 2.82 ms / 1.98 ms / 2.09 ms / 4.41 ms | **22.35 ms** / 220.37 ms / 31.45 ms / 33.11 ms / 34.14 ms |
| **AmpereOne (VM)** *(Linux VM)* | 146.2 µs / 586.0 µs / 41.9 µs / **28.4 µs** / 5.60 ms | 32.03 ms / 590.09 ms / 126.4 µs / **93.1 µs** / 7.24 ms | **827.6 µs** / 3.86 ms / 3.25 ms / 2.06 ms / 9.13 ms | 69.33 ms / 698.14 ms / 52.77 ms / **32.90 ms** / 64.90 ms |

Summary takeaways:
- **Against hash-only SLH-DSA-128s:** Signet is **26.7% smaller** (`5,760 B` vs `7,856 B`), **3.3×–5.2× faster to verify** at `64 B`, **11×–36× faster to sign** at `64 B`, and **4.7×–18.5× faster to verify** at `1 MiB`.
- **Against lattice ML-DSA-44 and AES/VOLE FAEST-EM-128s:** ML-DSA-44 dominates short-message (`64 B`) signing and verifying latency, while Signet's BLAKE3 message hashing makes `1 MiB` verification **4.6×–16.0× faster than both ML-DSA-44 implementations** across all 6 bare-metal machines and `16 MiB` signing **1.4×–3.0× faster** across all 4 x86-64 machines (matching ML-DSA-44 (VG) on Apple M6).

## Reproducing

Local standalone benchmark (`bench/`):

```sh
cd bench && cargo run --release --locked
```

Multi-contender comparison (`devonjonte/bench-sigs`):

```sh
sh tools/fetch_deps.sh
BENCH_SIGS_DEPS="$PWD/deps" cargo build --release --locked
./target/release/bench-sigs --self-test
for c in signet slh_dsa_sha2_128s mldsa44 mldsa44_vg faest_em_128s; do
  ./target/release/bench-sigs --contender "$c" --when-quiet
done
```
