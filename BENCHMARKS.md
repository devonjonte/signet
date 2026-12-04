# Benchmarks: BLINCS-144 (`BLINCS-BLAKE3-q40-160-w32-7-7-7-7-14`, `PID = 0x57`)

Signet runs strictly single-threaded on the calling thread via `blake3-servil-core` (`servil-software-factory/BLAKE3` `next` @ `bc7fa8f8e7a9d8476821a68ad45804d1e05c76d1`, zero worker threads, zero background runtime), using all five native `N = 20` SIMD kernels from PRs #618 and #619:
- `hash_many_xof40` (`PRF_PAIR` `16 B -> 40 B` XOF)
- `hash_chains_36_trunc20` (`31`-step WOTS bulk chains and `1`-step `FORS_LEAF`)
- `hash_chains_varlen_36_trunc20` (LPT continuous-refill active and verification WOTS chains)
- `hash_pairs_20_trunc20` (zero-copy Merkle pair folding: top cache, FORS heights `0..6`, single-leaf `WOTS_OTK_NODE`, `H_COMMIT_NODE`)
- `hash_many_trunc20` (`Packed<56>` direct loads for bulk `WOTS_OTK_NODE`, upper FORS heights `6..12`, lower-HT heights `0..7`, `fors_verify`)

## Exact BLAKE3 Compression Counts (`BLINCS144_SPEC.pdf` §4.4)

| Operation | Exact formula (`c_M = c(\|M\|)`) | BLINCS-144 (`0x57`, `w=32`) | BLINCS-128 (`0x56`, `w=64`) | Ratio (`144 / 128`) |
|---|---|---:|---:|---:|
| `Signet::from_seed` (`KeyGen`, `320 KiB` cache) | `16,384 * 1,104 + 16,383` | `18,104,319` | `25,362,431` | **`0.714×`** (`-28.6%`) |
| `Signet::imprint` (`64 B`, mean, `320 KiB` cache) | `742,467 + 3*c_M + sum_{l=0}^3 V_l` | `744,576` | `~951,000` | **`0.783×`** (`-21.7%`) |
| `SignetId::verify` (`64 B`, mean, zero alloc) | `449 + c_M + sum_{l=0}^4 V_l` | `3,083` | `~4,147` | **`0.743×`** (`-25.7%`) |

*(Signet caches `K_v = KDF_VK(P; root)` inside `SignetId`, saving 1 compression on Sign and Verify.)*

## Measured Single-Core Performance — 7 Hosts (`N = 20` Kernels, `bench-sigs`, `clocks`)

Measured on December 4, 2026 on `blincs144-pid57-n20` (`500b9a669ee9`) + `BLAKE3` `bc7fa8f8e7a9` via `devonjonte/bench-sigs` (`results/2026-12-04-blincs144/`, 4 alternating fresh-process layouts, 16-key pools, quiet-host load gating, self-verified before timing):

| Host | CPU / ISA | `KeyGen` | `Sign 64 B` | `Verify 64 B` | `Verify 1 MiB` | `Sign 16 MiB` |
|---|---|---:|---:|---:|---:|---:|
| **Apple M6** *(bare metal)* | ARM64 SME2 + NEON | `122.62 ms` | `6.04 ms` | `40.2 µs` | **`176.1 µs`** | **`12.77 ms`** |
| **Apple M4** *(bare metal)* | ARM64 SME + NEON | `138.52 ms` | `6.84 ms` | `44.8 µs` | **`197.0 µs`** | **`14.97 ms`** |
| **Ryzen 7 9700X** *(bare metal)* | Zen 5 AVX-512 (5.45 GHz) | **`50.78 ms`** | **`2.35 ms`** | **`21.7 µs`** | **`81.0 µs`** | **`5.21 ms`** |
| **EPYC 9255** *(bare metal)* | Zen 5 AVX-512 (4.33 GHz) | `63.23 ms` | `2.93 ms` | `27.4 µs` | **`101.7 µs`** | **`6.47 ms`** |
| **Xeon Gold 6330** *(bare metal)* | Ice Lake AVX-512 (2.00 GHz) | `220.49 ms` | `10.14 ms` | `59.6 µs` | **`317.0 µs`** | **`22.45 ms`** |
| **2× EPYC 7443** *(bare metal)* | Zen 3 AVX2 (3.87 GHz) | `226.26 ms` | `10.05 ms` | `48.7 µs` | **`258.2 µs`** | **`19.85 ms`** |
| **AmpereOne (VM)** *(Linux VM)* | ARM64 NEON (no PMU) | `606.99 ms` | `26.08 ms` | `121.0 µs` | **`803.1 µs`** | `63.56 ms` |

## Speedup from `N = 20` Kernels (`blake3-servil-core 0.14.0` → `BLAKE3 bc7fa8f8`)

Comparing `blincs144-pid57` (`e2c494f9865b` on `0.14.0`, without `N = 20` kernels) against `blincs144-pid57-n20` (`500b9a669ee9` on `bc7fa8f8`):

| Host | `KeyGen` | `Sign 64 B` | `Verify 64 B` |
|---|---:|---:|---:|
| `x86-9700x` (Zen 5 AVX-512) | `145.10 → 50.78 ms` (**`-65.0%` faster**, `2.86×`) | `9.07 → 2.35 ms` (**`-74.1%` faster**, `3.86×`) | `40.9 → 21.7 µs` (**`-46.9%` faster**, `1.88×`) |
| `x86-epyc-9255` (Zen 5 AVX-512) | `181.81 → 63.23 ms` (**`-65.2%` faster**, `2.88×`) | `11.31 → 2.93 ms` (**`-74.1%` faster**, `3.86×`) | `47.8 → 27.4 µs` (**`-42.7%` faster**, `1.74×`) |
| `x86-icelake` (Ice Lake AVX-512) | `528.15 → 220.49 ms` (**`-58.3%` faster**, `2.40×`) | `27.99 → 10.14 ms` (**`-63.8%` faster**, `2.76×`) | `123.2 → 59.6 µs` (**`-51.6%` faster**, `2.07×`) |
| `x86-avx2` (Zen 3 AVX2) | `378.40 → 226.26 ms` (**`-40.2%` faster**, `1.67×`) | `19.06 → 10.05 ms` (**`-47.3%` faster**, `1.90×`) | `77.7 → 48.7 µs` (**`-37.3%` faster**, `1.60×`) |
| `arm-vm` (AmpereOne NEON) | `964.38 → 606.99 ms` (**`-37.1%` faster**, `1.59×`) | `47.43 → 26.08 ms` (**`-45.0%` faster**, `1.82×`) | `176.5 → 121.0 µs` (**`-31.4%` faster**, `1.46×`) |

## Apples-to-Apples vs BLINCS-128 (`PID = 0x56`, Same `BLAKE3 bc7fa8f8`)

| Host | `KeyGen` (`0x56` → `0x57`) | `Sign 64 B` (`0x56` → `0x57`) | `Verify 64 B` (`0x56` → `0x57`) |
|---|---:|---:|---:|
| **Apple M6** | `161.34 → 122.62 ms` (**`-24.0%` faster**) | `6.66 → 6.04 ms` (**`-9.3%` faster**) | `48.1 → 40.2 µs` (**`-16.4%` faster**) |
| **Apple M4** | `180.30 → 138.52 ms` (**`-23.2%` faster**) | `7.57 → 6.84 ms` (**`-9.6%` faster**) | `53.3 → 44.8 µs` (**`-15.9%` faster**) |
| **Ryzen 7 9700X** | `68.48 → 50.78 ms` (**`-25.8%` faster**) | `2.77 → 2.35 ms` (**`-15.2%` faster**) | `27.8 → 21.7 µs` (**`-21.9%` faster**) |
| **EPYC 9255** | `85.90 → 63.23 ms` (**`-26.4%` faster**) | `3.47 → 2.93 ms` (**`-15.6%` faster**) | `35.3 → 27.4 µs` (**`-22.4%` faster**) |
| **Xeon Gold 6330** | `297.60 → 220.49 ms` (**`-25.9%` faster**) | `11.98 → 10.14 ms` (**`-15.4%` faster**) | `79.3 → 59.6 µs` (**`-24.8%` faster**) |
| **2× EPYC 7443** | `311.61 → 226.26 ms` (**`-27.4%` faster**) | `12.10 → 10.05 ms` (**`-16.9%` faster**) | `57.5 → 48.7 µs` (**`-15.3%` faster**) |
| **AmpereOne (VM)** | `826.20 → 606.99 ms` (**`-26.5%` faster**) | `31.91 → 26.08 ms` (**`-18.3%` faster**) | `146.5 → 121.0 µs` (**`-17.4%` faster**) |

On Ryzen 7 9700X, hardware PMU cycle ratios (`0.740×` KeyGen, `0.823×` Sign 64 B, `0.779×` Verify 64 B, `IPC = 3.35` / `3.32` / `2.17`) closely track the exact `w = 32` vs `w = 64` compression ratios (`0.714×` / `0.783×` / `0.743×`).

## Reproducing

Run the standalone `clocks`-based single-core benchmark on a quiet measurement host:

```sh
cd bench && cargo run --release --locked
```

Or run the full 6-scheme comparison via [`devonjonte/bench-sigs`](https://github.com/devonjonte/bench-sigs).
