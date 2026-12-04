# Benchmarks: BLINCS-144 (`BLINCS-BLAKE3-q40-160-w32-7-7-7-7-14`, `PID = 0x57`)

Signet runs strictly single-threaded on the calling thread via `blake3-servil-core = "=0.14.0"` (`0.14.0+e639307ba389f1531b964764405094269eee6373`, zero worker threads, zero background runtime).

## Exact BLAKE3 Compression Counts (`BLINCS144_SPEC.pdf` §4.4)

| Operation | Exact formula (`c_M = c(\|M\|)`) | Min / mean / max (`0` or `64 B`) | Mean (`1 KiB` / `4 KiB`) |
|---|---|---:|---:|
| `Signet::from_seed` (`KeyGen`, `320 KiB` cache) | `16,384 * 1,104 + 16,383` | `18,104,319` (exact) | `18,104,319` |
| `Signet::imprint` (`320 KiB` cache + self-verify) | `742,467 + 3*c_M + sum_{l=0}^3 V_l` *(spec)* | `742,594` / `744,576.1` / `746,438` | `744,621.1` / `744,774.1` |
| `SignetId::verify` (zero heap alloc) | `449 + c_M + sum_{l=0}^4 V_l` | `605` / `3,082.6` / `5,410` | `3,097.6` / `3,148.6` |

*(Signet caches `K_v = KDF_VK(P; root)` inside `SignetId`, saving 1 compression on Sign and Verify.)*

## Measured Single-Core Performance (5 Hosts, `clocks`, `rustc 1.99.1`)

Measured on December 4, 2026 on commit `e2c494f9865b2ca4a6356c67751a06d028524d1f` using `bench/` (`clocks::measure` with `CLOCK_MONOTONIC_RAW` and hardware PMU counters on bare-metal x86-64; wall time only on the `arm-vm` guest, which exposes no cycle counters).

| Host | CPU / ISA | `from_seed` (`KeyGen`) | `imprint` (`64 B`) | `verify` (`64 B`) | `imprint` (`1 MiB`) | `verify` (`1 MiB`) | `imprint` (`100 MiB`) | `verify` (`100 MiB`) |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `x86-9700x` (bare metal) | AMD Ryzen 7 9700X (Zen 5, AVX-512, 5.45 GHz) | `145.10 ms` (`791.6M` cyc) | `9.07 ms` (`49.64M` cyc) | `40.9 µs` (`224.2k` cyc) | `9.47 ms` (`111 MB/s`) | `97.6 µs` (`10,749 MB/s`) | `34.92 ms` (`3,003 MB/s`) | `8.57 ms` (`12,235 MB/s`) |
| `x86-epyc-9255` (bare metal) | AMD EPYC 9255 (Zen 5, AVX-512, 4.33 GHz) | `181.81 ms` (`787.2M` cyc) | `11.31 ms` (`48.96M` cyc) | `47.8 µs` (`207.1k` cyc) | `11.80 ms` (`89 MB/s`) | `123.4 µs` (`8,495 MB/s`) | `37.73 ms` (`2,779 MB/s`) | `8.86 ms` (`11,833 MB/s`) |
| `x86-icelake` (bare metal) | Intel Xeon Gold 6330 (Ice Lake, AVX-512, 2.00 GHz) | `528.15 ms` (`1,053.2M` cyc) | `27.99 ms` (`55.78M` cyc) | `123.2 µs` (`245.7k` cyc) | `29.73 ms` (`35 MB/s`) | `374.1 µs` (`2,803 MB/s`) | `110.97 ms` (`945 MB/s`) | `27.72 ms` (`3,782 MB/s`) |
| `x86-avx2` (bare metal) | AMD EPYC 7443 (Zen 3, AVX2, 3.87 GHz) | `378.40 ms` (`1,465.3M` cyc) | `19.06 ms` (`73.82M` cyc) | `77.7 µs` (`301.1k` cyc) | `20.64 ms` (`51 MB/s`) | `292.5 µs` (`3,585 MB/s`) | `96.02 ms` (`1,092 MB/s`) | `25.53 ms` (`4,107 MB/s`) |
| `arm-vm` (VM guest) | AmpereOne (`Ampere-1a`, NEON, no PMU) | `964.38 ms` | `47.43 ms` | `176.5 µs` | `49.02 ms` (`21 MB/s`) | `846.7 µs` (`1,238 MB/s`) | `282.56 ms` (`371 MB/s`) | `78.79 ms` (`1,331 MB/s`) |

### Streaming (`imprint_with` / `verify_with`)

- `verify_with` is single-pass and zero-allocation (`40.6 µs` at `64 B` on `x86-9700x`).
- `imprint_with` invokes the producer twice (`H_SALT` + `H_MSG`) and computes an independent plain BLAKE3 check digest on each pass to enforce `BLINCS144_SPEC.pdf` §5.4 fail-closed against mutating producers. This adds negligible cost on short messages (`9.08 ms` vs `9.07 ms` at `64 B`, `9.65 ms` vs `9.47 ms` at `1 MiB` on `x86-9700x`) and ~2 extra plain-BLAKE3 streaming passes on large streams (`53.70 ms` vs `34.92 ms` at `100 MiB` on `x86-9700x`).

## Apples-to-Apples vs BLINCS-128 (`PID = 0x56`, Same `blake3-servil-core 0.14.0`)

Comparing `BLINCS-144` (`e2c494f9865b`, `8,712 B` sig, `40 B` vk, `144`-bit classical / `72`-bit quantum security) against `BLINCS-128` (`f49f09ca4729` patched to `blake3-servil-core = "=0.14.0"`, `5,760 B` sig, `32 B` vk, `128`-bit classical / `64`-bit quantum security) on the exact same hosts and turns:

| Host | `KeyGen` (`0x56` -> `0x57`) | `Sign 64 B` (`0x56` -> `0x57`) | `Verify 64 B` (`0x56` -> `0x57`) |
|---|---:|---:|---:|
| `x86-9700x` (Zen 5 AVX-512) | `68.92 -> 145.10 ms` (`2.11×`) | `2.91 -> 9.07 ms` (`3.12×`) | `29.1 -> 40.9 µs` (`1.41×`) |
| `x86-epyc-9255` (Zen 5 AVX-512) | `85.88 -> 181.81 ms` (`2.12×`) | `3.63 -> 11.31 ms` (`3.12×`) | `35.6 -> 47.8 µs` (`1.34×`) |
| `x86-icelake` (Ice Lake AVX-512) | `298.44 -> 528.15 ms` (`1.77×`) | `12.63 -> 27.99 ms` (`2.22×`) | `77.1 -> 123.2 µs` (`1.60×`) |
| `x86-avx2` (Zen 3 AVX2) | `311.37 -> 378.40 ms` (`1.22×`) | `12.72 -> 19.06 ms` (`1.50×`) | `57.7 -> 77.7 µs` (`1.35×`) |
| `arm-vm` (AmpereOne NEON) | `827.56 -> 964.38 ms` (`1.17×`) | `32.02 -> 47.43 ms` (`1.48×`) | `140.2 -> 176.5 µs` (`1.26×`) |

### Why the Ratio Exceeds the `1.09×–1.13×` Compression Ratio

By compression count alone, `BLINCS-144` does only `1.092×` (`KeyGen`), `1.125×` (`Sign`), and `1.131×` (`Verify`) the work of `BLINCS-128`. The measured gap above `1.13×` comes strictly from `blake3-servil-core 0.14.0` currently having specialized kernels only for `N = 16` (`32 B` chains, `48 B` pairs, `32 B` standard output):

1. **Scalar `PRF_PAIR` (`40 B` XOF):** `Sign` runs `52,258` and `KeyGen` runs `278,528` 40-byte single-block XOF calls through scalar `convenience::hash_xof` (explaining most of the `1.48×–1.50×` gap on AVX2/NEON and ~40% of Sign time on AVX-512).
2. **`36 B` `CHAIN_STEP` (`16 B + 20 B`):** `Sign` (`540,702` compressions) and `KeyGen` (`17.27M`) use 16-lane `Batch::from_blocks_with(..., 36, ...)` + `hash_many` with a per-step Rust copy instead of a 32-lane in-register `hash_chains_36_trunc20` / `hash_chains_varlen_36_trunc20` kernel.
3. **`56 B` internal nodes (`16 B + 20 B + 20 B`):** `NODE`, `WOTS_OTK_NODE`, and `H_COMMIT_NODE` use `Batch::from_blocks_with(..., 56, ...)` instead of `hash_pairs_20_trunc20`.

If BLINCS-144 is selected as the long-term Signet parameter set, adding those `N = 20` batched kernels to `blake3-servil-core` would bring `BLINCS-144` back down near the `1.09×–1.13×` compression ratio (`~75 ms` KeyGen, `~3.3 ms` Sign, `~33 µs` Verify on Ryzen 7 9700X).

## Reproducing

Run the standalone `clocks`-based single-core benchmark on a quiet measurement host:

```sh
cd bench && cargo run --release --locked
```
