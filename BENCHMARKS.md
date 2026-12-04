# Benchmarks — Signet BLINCS-144 v2.0 Hypercube (`PID = 0x59`)

Exact single-core measurements of **`BLINCS-BLAKE3-q40-160-hc16-7-7-7-7-14`** (`PID = 0x59`, `9,712`-byte imprints, `40`-byte `SignetId`, exact zero-variance `1,595` Verify compressions on 0–64 B messages) linked against crates.io **`blake3-servil-core = "=0.15.0"`** (`0.15.0+17c33b53947bc29db51a058ec5f9ff304021626b`), measured via [`devonjonte/bench-sigs`](https://github.com/devonjonte/bench-sigs) (`d56a26702ced`, `signet` @ `26514a9fcd0d878b9277cb4d377e31018e5278e9`).

- **Interactive 7-host comparison map:** **[https://devonjonte.github.io/bench-sigs/](https://devonjonte.github.io/bench-sigs/)**
- **Archived raw samples & probes (with `SHA256SUMS` + `BLAKE3SUMS`):** [`devonjonte/bench-hashes:data` @ `8289fdda61ab` (`2026-12-04/blincs144-pid59-hc16-7host`)](https://github.com/devonjonte/bench-hashes/tree/8289fdda61ab044ba636a95aadc580a8789da0c1/2026-12-04/blincs144-pid59-hc16-7host)

## 1. Exact BLAKE3 compression counts (`64 B` message)

| Operation | `PID = 0x57` (`w = 32`, mean) | **`PID = 0x59` (`HC16`, exact zero-variance)** | Change |
|---|---:|---:|---:|
| KeyGen (16,384 leaves + layer-4 cache) | `18,104,319` | **`11,894,783`** | **`-34.3%`** |
| Sign (`64 B`, cached layer-4, core) | `741,493.5` | **`546,985`** | **`-26.2%`** |
| Sign (`64 B`, including mandatory self-verify) | `744,576.1` | **`548,580`** | **`-26.3%`** |
| Verify (`64 B`) | `3,082.6` | **`1,595`** | **`-48.3%`** |
| Signature wire size / `VK + Sig` | `8,712 B` / `8,752 B` | **`9,712 B`** / **`9,752 B`** | `+1,000 B` |

## 2. 7-host single-core medians (`26514a9fcd0d` + `blake3-servil-core =0.15.0`)

Protocol: 4 alternating fresh-process layout-padded rounds × 8 timed batches × 120 ms per host on quiet hosts (`performance` governor on Linux; AC power, `lowpowermode 0` on Apple Silicon; `AmpereOne (VM)` shown separately for VM scope). Every signature includes mandatory pre-release self-verification.

| Machine | Arch | KeyGen | Sign `64 B` | Sign `16 MiB` | Verify `64 B` | Verify `1 MiB` |
|---|---|---:|---:|---:|---:|---:|
| **Apple M6** *(bare metal)* | ARM64 SME2+NEON | **`87.59 ms`** (`-28.6%` vs `0x57`) | **`4.94 ms`** (`-18.2%`) | **`11.65 ms`** (**#1**) | **`23.39 µs`** (`-41.8%`) | **`159.90 µs`** (**#1**) |
| **Apple M4** *(bare metal)* | ARM64 SME+NEON | **`99.75 ms`** (`-28.0%` vs `0x57`) | **`5.66 ms`** (`-17.3%`) | **`13.74 ms`** (**#1**) | **`26.44 µs`** (`-41.0%`) | **`180.44 µs`** (**#1**) |
| **Ryzen 7 9700X** *(bare metal)* | Zen 5 AVX-512 | **`34.44 ms`** (`-32.2%` vs `0x57`) | **`1.73 ms`** (`-26.4%`) | **`4.66 ms`** (**#1**) | **`15.71 µs`** (`-27.6%`) | **`76.45 µs`** (**#1**) |
| **EPYC 9255** *(bare metal)* | Zen 5 AVX-512 | **`43.04 ms`** (`-31.9%` vs `0x57`) | **`2.16 ms`** (`-26.2%`) | **`5.81 ms`** (**#1**) | **`19.85 µs`** (`-27.6%`) | **`94.74 µs`** (**#1**) |
| **Xeon Gold 6330** *(bare metal)* | Ice Lake AVX-512 | **`153.05 ms`** (`-30.6%` vs `0x57`) | **`7.50 ms`** (`-26.1%`) | **`20.25 ms`** (**#1**) | **`46.71 µs`** (`-21.7%`) | **`305.16 µs`** (**#1**) |
| **2× EPYC 7443** *(bare metal)* | Zen 3 AVX2 | **`150.03 ms`** (`-33.7%` vs `0x57`) | **`7.18 ms`** (`-28.5%`) | **`17.41 ms`** (**#1**) | **`33.31 µs`** (`-31.6%`) | **`242.83 µs`** (**#1**) |
| **AmpereOne (VM)** *(Linux VM)* | ARM64 NEON | **`403.71 ms`** (`-33.5%` vs `0x57`) | **`19.39 ms`** (`-25.6%`) | **`57.07 ms`** | **`71.19 µs`** (`-41.2%`) | **`742.93 µs`** (**#1**) |

Cumulative speedup on the 5 Linux hosts relative to the initial `PID = 0x57` + `blake3-servil-core 0.14.0` baseline (`e2c494f9865b`):
- **Ryzen 7 9700X:** KeyGen `-76.3%` (`4.2×`), Sign 64 B `-80.9%` (`5.2×`), Verify 64 B `-61.6%` (`2.6×`).
- **EPYC 9255:** KeyGen `-76.3%` (`4.2×`), Sign 64 B `-80.9%` (`5.2×`), Verify 64 B `-58.5%` (`2.4×`).
- **Xeon Gold 6330:** KeyGen `-71.0%` (`3.5×`), Sign 64 B `-73.2%` (`3.7×`), Verify 64 B `-62.1%` (`2.6×`).
- **2× EPYC 7443:** KeyGen `-60.4%` (`2.5×`), Sign 64 B `-62.3%` (`2.7×`), Verify 64 B `-57.1%` (`2.3×`).
- **AmpereOne (VM):** KeyGen `-58.1%` (`2.4×`), Sign 64 B `-59.1%` (`2.4×`), Verify 64 B `-59.7%` (`2.5×`).

## 3. Verify `64 B` stage breakdown & optimization decisions (`x86-9700x`)

Measured over 20,000 iterations (`15,617.8 ns` mean on Ryzen 7 9700X, `5.5 GHz` Zen 5 AVX-512):

| Stage | Time | Share | Notes |
|---|---:|---:|---|
| `5 × encode_wots` (`HC16` unranking) | `518.9 ns` | `3.3%` | **`103.8 ns` / layer** via tiered `U160`/`u128`/`u64` linear `T` scan |
| `5 × hash_chains_varlen` (`1,095` comps) | `5,621.4 ns` | `36.0%` | ~93% of theoretical AVX-512 x32 chain latency |
| `5 × WOTS fold + header prep` (`215` comps) | `3,379.4 ns` | `21.6%` | `44 -> 22 -> 11 -> 6 -> 3 -> 2 -> 1` via `hash_pairs_20` |
| `42 × serial HT NODE climb` (`42` comps) | `3,024.4 ns` | `19.4%` | `72.0 ns` / serial 56-byte BLAKE3 compression |
| `fors_verify` (`238` comps) | `2,563.5 ns` | `16.4%` | `17`-wide `hash_fors_leaves` + `hash_many_56` + `h_commit` |
| Preamble (`KDF_MSG`, `H_MSG`, `H_SUBSET`) | `510.2 ns` | `3.3%` | Fixed stack buffers |

Optimization probes tested on quiet silicon (`x86-9700x` & `apple-m6`):
- **Kept:** tiered `U160`/`u128`/`u64` `OnceLock` DP table (`103.8 ns`/unrank, zero ROM bloat, `iter().rev().enumerate()` + `s_rem == 0` early exit); unified teardown-safe per-thread `WotsTileScratch` (`~728 KiB`, zero warm Sign/KeyGen allocations, `-0.44%` Apple M6 Sign, `-0.29%` Apple M6 KeyGen); zero-copy `hash_pairs_20` upper FORS (`h = 6..12`); direct even-level writes in `WOTS_OTK_NODE` fold; direct `hash_short_n` on `parents == 1`; pre-filled `domain_prefix12` in `verify_layer`.
- **Rejected:** 4-step branchless binary search over prefix-sum `Q` (`+8.42%` slower Verify 64 B on 9700X); fixed-15 parallel `Q` compare (`+6.76%` slower Verify 64 B); pre-filtering `v_c == 0` with `nz_pos`/`nz_out` scatter in `verify_layer` (`+0.61%` slower 9700X / `+0.28%` slower Apple M6, since `hash_chains_varlen_36_trunc20` already skips `steps == 0`).
