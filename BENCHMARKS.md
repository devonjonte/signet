# Benchmarks: `BLINCS-128-0x58` (`BLINCS-BLAKE3-q40-128-hc16-7-7-7-7-14`, `PID = 0x58`)

Signet runs strictly single-threaded on the calling thread via crates.io **`blake3-servil-core = "=0.15.0"`** (`0.15.0+17c33b53947bc29db51a058ec5f9ff304021626b`, zero worker threads, zero background runtime).

- **Live interactive multi-host trade-off map:** **[https://devonjonte.github.io/bench-sigs/](https://devonjonte.github.io/bench-sigs/)**
- **Printable PDF benchmark report (with full BLAKE3 provenance appendix):** **[https://devonjonte.github.io/bench-sigs/bench-sigs-report.pdf](https://devonjonte.github.io/bench-sigs/bench-sigs-report.pdf)**
- **Raw TSV samples, `PROVENANCE.json`, `SHA256SUMS` & `BLAKE3SUMS`:** [`devonjonte/bench-sigs` `results/2026-12-04-opt-bonsai-cortexm/`](https://github.com/devonjonte/bench-sigs/tree/main/results/2026-12-04-opt-bonsai-cortexm) (and [`devonjonte/bench-hashes:data` @ `d8ae8acc55bf`](https://github.com/devonjonte/bench-hashes/tree/d8ae8acc55bf81c8199485e6eb7014213668343d/2026-12-04/blincs-opt-bonsai-cortexm-7host)).
- **Bare-metal Cortex-M (`thumbv7em-none-eabihf`, `opt-level="z"`, LTO, `--gc-sections`, 0 B `.data`/`.bss`):** `signet-verify` links to **15,499 B Flash** and **11,220 B peak stack**.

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

### Comparison Against Modern Hash-Only & Lattice Schemes (2026-12-04, with `blake3-servil-core` pure-Rust HC16 verify opt)

With the pending pure-Rust `blake3-servil-core` small-batch dispatch + 1-block scalar fast path (`opt/hc16-verify-dispatch-and-1block`, `5fd97bca`), `BLINCS-128-0x58` Verify 64 B drops a further **`-7.0%`** on Ryzen 7 9700X (`13.81 → 12.85 µs`) and **`-8.4%`** on EPYC 9255 (`17.48 → 16.01 µs`), and `-0.4%` on Xeon Gold 6330 (`38.55 → 38.42 µs`):

| Machine | `BLINCS-128-0x58` (6,720 B) Ver 64 B / Sign 64 B | `BLINCS-144-0x59` (9,712 B) Ver 64 B / Sign 64 B | `Bonsai Reg` (PR #14/#15, 7,812 B) Ver 64 B / Sign 64 B | `SLH-DSA-128f` (17,088 B) Ver 64 B / Sign 64 B | `SLH-DSA-128s` (7,856 B) Ver 64 B / Sign 64 B | `FN-DSA-512` (666 B) / `ML-DSA-44` (2,420 B) Ver 64 B |
|---|---|---|---|---|---|---|
| **Apple M6** *(bare metal)* | **19.7 µs** / **3.47 ms** | 23.4 µs / 4.94 ms | 34.7 µs / 18.42 ms | 713.5 µs / 11.87 ms | 246.8 µs / 246.35 ms | 11.8 / 12.7 µs (VG 9.2 µs) |
| **Apple M4** *(bare metal)* | **22.3 µs** / **3.99 ms** | 26.5 µs / 5.64 ms | 40.1 µs / 19.87 ms | 826.5 µs / 13.82 ms | 280.9 µs / 282.50 ms | 14.6 / 13.9 µs (VG 10.5 µs) |
| **Ryzen 7 9700X** *(Zen 5)* | **12.85 µs** / **1.35 ms** | 14.44 µs / 1.72 ms | 58.6 µs / 8.45 ms | 316.0 µs / 3.76 ms | 118.5 µs / 77.13 ms | 20.4 / 11.5 µs (VG 11.1 µs) |
| **EPYC 9255** *(Zen 5)* | **16.01 µs** / **1.68 ms** | 18.18 µs / 2.14 ms | 73.4 µs / 10.64 ms | 396.2 µs / 4.72 ms | 150.5 µs / 97.55 ms | 25.7 / 14.4 µs (VG 13.9 µs) |
| **Xeon Gold 6330** *(Ice Lake)* | **38.42 µs** / **5.84 ms** | 46.45 µs / 7.49 ms | 187.8 µs / 29.43 ms | 952.4 µs / 10.68 ms | 372.8 µs / 219.05 ms | 72.6 / 33.0 µs (VG 34.8 µs) |
| **2× EPYC 7443** *(Zen 3)* | **26.34 µs** / **5.85 ms** | 33.24 µs / 7.19 ms | 97.2 µs / 13.38 ms | 551.5 µs / 6.68 ms | 207.7 µs / 136.69 ms | 34.9 / 19.2 µs (VG 19.1 µs) |
| **AmpereOne (VM)** *(ARM64)* | **59.23 µs** / **15.76 ms** | 71.72 µs / 19.37 ms | 87.0 µs / 40.55 ms | 1.70 ms / 28.47 ms | 586.0 µs / 590.09 ms | 35.7 / 41.9 µs (VG 28.4 µs) |

Summary takeaways:
- **Against `Bonsai` (latest PR #14/#15 `db950b52`):** `BLINCS-128-0x58` is **1,100 B smaller** (`6,752 B` vs `7,852 B` VK+Sig), signs 64 B **2.3×–6.3× faster** than Bonsai Regular (`2.9×–8.6×` faster than Custody), verifies 64 B **1.5×–4.9× faster**, verifies 1 MiB **1.6×–13.4× faster** (`73.0 µs` vs `977.2 µs` on Ryzen 7 9700X), and supports $2^{40}$ signatures (vs $2^{21}$/$2^{28}$).
- **Against `SLH-DSA-128s` and `SLH-DSA-128f`:** `BLINCS-128-0x58` is **14.5% smaller than `128s`** and **60.7% smaller than `128f`**, signs 64 B **23×–71× faster than `128s`** and **1.14×–3.5× faster than `128f`**, and verifies 64 B **7.9×–12.6× faster than `128s`** and **21×–37× faster than `128f`**.
- **Against lattice `FN-DSA-512` and `ML-DSA-44`:** On Ryzen 7 9700X (`12.85 µs`) and EPYC 9255 (`16.01 µs`), `BLINCS-128-0x58` verifies 64 B **faster than `FN-DSA-512`** (`20.4 / 25.7 µs`) and within **`1.11×–1.16×` of `ML-DSA-44`**. At 1 MiB, `BLINCS-128-0x58` is **#1 fastest verifier on all 7 machines** (`73.0 µs` on 9700X, **18.6× faster than ML-DSA-44 VG**).

## Reproducing

Multi-contender comparison (`devonjonte/bench-sigs` @ `b7316736e101e0efb255eade8114105a27132dda`):

```sh
sh tools/fetch_deps.sh
BENCH_SIGS_DEPS="$PWD/deps" cargo build --release --locked
./target/release/bench-sigs --self-test
for c in signet signet144 bonsai_regular bonsai_custody slh_dsa_sha2_128s slh_dsa_sha2_128f fndsa512 mldsa44 mldsa44_vg faest_em_128s; do
  ./target/release/bench-sigs --contender "$c" --when-quiet
done
```

### Appendix: Source Provenance (URLs, commits & BLAKE3 `git archive | b3sum` hashes)

Full provenance table (all 10 contenders + supporting artifacts) lives in [`devonjonte/bench-sigs/results/2026-12-04-opt-bonsai-cortexm/PROVENANCE.json`](https://github.com/devonjonte/bench-sigs/blob/main/results/2026-12-04-opt-bonsai-cortexm/PROVENANCE.json) and the Appendix of [`bench-sigs-report.pdf`](https://devonjonte.github.io/bench-sigs/bench-sigs-report.pdf):
- `BLINCS-128-0x58`: `devonjonte/signet` (`blincs-pid58`) @ `982d657311fdea47a0cd66d46df1190901cbbe8d` (`b3_tar = 4b8c13e9175b3114e8dbd0f1a43a4d87213578567daf88ccce1da95632c44181`)
- `blake3-servil-core`: crates.io `0.15.0` (`17c33b53`) + optional pure-Rust `opt/hc16-verify-dispatch-and-1block` (`5fd97bca50d1de53824ae62e1ea7034d5b43d44a`, `b3_tar = 8bf3ce3dfe6e017fc522ef7c1fe8a1ed9b4f18df69f0876054f1b8e2ab9451c6`)
- `valargroup/bonsai`: PR #14/#15 @ `db950b52933c726dc52ad6c4ae324eba922e8c7d` (`b3_tar = 94b4d0075f7757a353bd46c43ce3d9aead3b65dbb76b1b3ab55fc3ba9facc52a`)
