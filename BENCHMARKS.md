# Benchmarks: `BLINCS-128` (`PID = 0x62`)

`blincs` runs strictly single-threaded on the calling thread via **`blake3-servil-core`** (general-purpose Z3-proved counter-tweak single-block primitives across AVX-512, AVX2, Apple SME2, AArch64 NEON, and Arm Helium MVE; zero worker threads, zero background runtime).

To avoid bitrot from copying numbers into hand-maintained prose, this file points directly to the authoritative, automatically generated and reproducible sources for every benchmark and footprint figure:

## 1. Exact BLAKE3 Compression Counts & BitZ/BEEP $\mathbb{F}_2$-R1CS

- **Verifier count (exact, zero variance):** see [`SPEC.md` §5](SPEC.md) for the closed-form compression breakdown (`511` compressions on 0–64 B messages, `5.26M` BitZ/BEEP $\mathbb{F}_2$-R1CS hash-core constraints, zero lookup tables).
- **Exact-rational QROM/ITSR security & compression budget:** tracked in [`servil-software-factory/blincs#22`](https://github.com/servil-software-factory/blincs/issues/22) and [`servil-software-factory/blincs-paper`](https://github.com/servil-software-factory/blincs-paper).

## 2. Multi-Host Real-Silicon Timings (Single Core, Including Empirical p99 Sign)

All multi-host measurements across 7 CPU families (`Ryzen 7 9700X`, `EPYC 9255`, `Apple M6`, `Apple M4`, `Xeon Gold 6330`, `2× EPYC 7443`, `AmpereOne`) and 14 signature schemes are generated directly from pinned raw TSVs (`--when-quiet --layout-pad 0,512,1024,1536`, with full source commit and `git archive | b3sum` provenance):

- **Live interactive multi-host trade-off map:** **[https://devonjonte.github.io/bench-sigs/](https://devonjonte.github.io/bench-sigs/)**
- **Generated printable PDF report (with full provenance appendix):** **[https://devonjonte.github.io/bench-sigs/bench-sigs-report.pdf](https://devonjonte.github.io/bench-sigs/bench-sigs-report.pdf)**
- **Raw measurement TSVs, `SHA256SUMS`, `BLAKE3SUMS`, and reproduction harness:** [`devonjonte/bench-sigs`](https://github.com/devonjonte/bench-sigs) (latest dataset under `results/`)
- **Local microbenchmark crate:** run `cargo run --release --manifest-path bench/Cargo.toml` on a quiet dedicated machine.

## 3. Bare-Metal Arm Cortex-M33 & Cortex-M55 Helium MVE Footprint (`#![no_std]`)

Exact linked ELF Flash size, static RAM (`0 B` lookup tables), and full call-graph peak stack (via `-Z emit-stack-sizes` + disassembly call-graph traversal on `thumbv8m.main-none-eabihf`, `opt-level = "s"`, `lto = true`, `panic = "abort"`, `-C target-cpu=cortex-m33` and `-C target-cpu=cortex-m55`) are reported in Section 6 of the generated [`bench-sigs` map](https://devonjonte.github.io/bench-sigs/) and [PDF report](https://devonjonte.github.io/bench-sigs/bench-sigs-report.pdf).

Cross-compile and verify both `#![no_std]` bare-metal targets locally with:

```sh
cargo clippy --target thumbv8m.main-none-eabihf --no-default-features --lib -- -D warnings
cargo clippy -p blincs-verify --target thumbv8m.main-none-eabihf --lib -- -D warnings
RUSTFLAGS="-C target-cpu=cortex-m55" cargo clippy --target thumbv8m.main-none-eabihf --no-default-features --lib -- -D warnings
RUSTFLAGS="-C target-cpu=cortex-m55" cargo clippy -p blincs-verify --target thumbv8m.main-none-eabihf --lib -- -D warnings
```
