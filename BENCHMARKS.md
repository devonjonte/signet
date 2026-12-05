# Benchmarks: `BLINCS-128-0x5B` (`BLINCS-BLAKE3-q40-128-hc16-f12-7-7-7-7-14`, `PID = 0x5B`)

Signet runs strictly single-threaded on the calling thread via crates.io **`blake3-servil-core = "=0.15.0"`** (`0.15.0+17c33b53947bc29db51a058ec5f9ff304021626b`, zero worker threads, zero background runtime).

- **Live interactive multi-host trade-off map:** **[https://devonjonte.github.io/bench-sigs/](https://devonjonte.github.io/bench-sigs/)**
- **Printable PDF benchmark report (with full BLAKE3 provenance appendix):** **[https://devonjonte.github.io/bench-sigs/bench-sigs-report.pdf](https://devonjonte.github.io/bench-sigs/bench-sigs-report.pdf)**

## Exact Zero-Variance BLAKE3 Compression Counts (`BLINCS_SPEC.pdf` §4.4)

Because Hypercube constant-sum Winternitz (`HC16`, `w = 16, len = 36, max_step = 15, Sigma = 169`) fixes the exact sum of every WOTS digit vector to `169` across all `5` hypertree layers and `0x5B` trims FORS from `15 × 2¹²` (`6,720 B`) to `12 × 2¹²` (`6,080 B`, `-640 B`, dropping per-slot `K_J` and adding `0B KDF_VK`), verification has **zero timing variance** from digit values (`1,234` compressions exact on `0–64 B` messages, or `1,233` with cached `K_v` inside `signet::SignetId`):

| Operation | Exact formula (`c_M = c(\|M\|)`) | `0` or `64 B` (exact) | `1 KiB` / `4 KiB` (exact) | Delta vs `BLINCS-128-0x58` (`64 B`) |
|---|---|---:|---:|---:|
| `Signet::from_seed` (`KeyGen`, `256 KiB` cache) | `16,384 × 593 + 16,383` | `9,732,095` | `9,732,095` | `0.0%` |
| `Signet::imprint` (`256 KiB` cache, recomputing `K_v`) | `427,991 + 2·c_M` *(excl. self-verify)* | `427,993` | `428,023` / `428,125` | **`-6.7%`** (`-30,721` comps) |
| `Signet::imprint` (`256 KiB` cache + pre-release self-verify) | `429,224 + 3·c_M` | `429,227` | `429,272` / `429,425` | **`-6.7%`** (`-30,763` comps) |
| `SignetId::verify` (zero-variance; `-1` cached `K_v`) | `1,233 + c_M` | `1,234` (`1,233` cached) | `1,249` / `1,300` | **`-3.3%`** (`-42` comps) |

## Multi-Host Timing Status

Dedicated 7-host bare-metal/VM timing measurements for **`BLINCS-128-0x5B`** (`6,080 B`, `PID = 0x5B`) via [`devonjonte/bench-sigs`](https://github.com/devonjonte/bench-sigs) are pending a fresh sweep (and follow-on refresh on `blake3-servil-core 0.16.0`). For historical reference, the preceding `BLINCS-128-0x58` (`6,720 B`) 7-host sweep and raw TSV provenance live at [`devonjonte/bench-sigs` `results/2026-12-04-opt-bonsai-cortexm/`](https://github.com/devonjonte/bench-sigs/tree/main/results/2026-12-04-opt-bonsai-cortexm) (Ryzen 7 9700X `Verify 64 B = 12.85 µs` / `Sign 64 B = 1.35 ms`, Apple M6 `19.7 µs` / `3.47 ms`). `BLINCS-128-0x5B` executes `6.7%` fewer signing compressions and `3.3%` fewer verification compressions than `0x58`, and trims signature wire size by `640 B` (`-9.5%`, `6,720 B -> 6,080 B`).
