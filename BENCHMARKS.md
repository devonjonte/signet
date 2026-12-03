# Benchmarks: `BLINCS-BLAKE3-q40-7-7-7-7-14` (`PID = 0x56`)

Signet runs strictly single-threaded on the calling thread via `blake3-servil-core = "=0.12.0"` (zero worker threads, zero background runtime).

## Exact BLAKE3 Compression Counts (`BLINCS_SPEC.pdf` §4.3)

| Operation | Exact formula (`c_M = c(\|M\|)`) | Min / mean / max (`0` or `64 B`) | Mean (`1 KiB` / `4 KiB`) |
|---|---|---:|---:|
| `Signet::from_seed` (`KeyGen`, `256 KiB` cache) | `16,384 * 1,547 + 16,383` | `25,362,431` (exact) | `25,362,431` |
| `Signet::imprint` (`256 KiB` cache + self-verify) | `949,619 + 3*c_M + sum_{l=0}^3 V_l` *(spec)* | `949,874` / `952,443.2` / `955,166` | `952,488.2` / `952,641.2` |
| `SignetId::verify` (zero heap alloc) | `370 + c_M + sum_{l=0}^4 V_l` | `686` / `3,897.5` / `7,301` | `3,912.5` / `3,963.5` |

## Multi-host bare-metal measurements (`bench-sigs`)

Multi-host single-core bare-metal measurements for `BLINCS-BLAKE3-q40-7-7-7-7-14` (`PID = 0x56`) via [`devonjonte/bench-sigs`](https://github.com/devonjonte/bench-sigs) (`clocks` crate: wall time, core cycles, instructions, cache misses, clock speed, and quiet-host load gating) are being collected and will be recorded here once the fleet run completes.

## Reproducing

Local standalone benchmark (`bench/`):

```sh
cd bench && cargo run --release --locked
```

Multi-contender bare-metal comparison (`devonjonte/bench-sigs`):

```sh
sh tools/fetch_deps.sh
BENCH_SIGS_DEPS="$PWD/deps" cargo build --release
./target/release/bench-sigs --self-test
./target/release/bench-sigs --contender signet --when-quiet
```
