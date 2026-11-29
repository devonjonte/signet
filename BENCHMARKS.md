# Benchmarks: Single-core Apple M6 & QEMU Cortex-M33 (`BLINCS-48-X`)

*Thanks to [Project 11](https://research.projecteleven.com/) — specifically **Conor Deegan** and **julienif** on [PQC Suite B (`PQC-Suite-B/signatures`)](https://github.com/PQC-Suite-B/signatures) (building on the **RustCrypto** `slh-dsa` crate) — for publishing the SLH-DSA-B implementation and benchmark harness reproduced here, and to **Servil Software Factory** for [`blake3-servil-core`](https://github.com/servil-software-factory/BLAKE3) and [`bench-hashes`](https://github.com/servil-software-factory/bench-hashes) (`clocks`).*

All desktop measurements below ran on an **Apple M6** (macOS arm64, Rust 1.100.0). **Signet runs strictly single-threaded** on the calling thread via `blake3-servil-core = "=0.11.0"` (zero worker threads, zero background runtime).

## 1. Single-core comparison: OpenSSL 4.1.0 & Project 11 SLH-DSA-B vs. Signet (`BLINCS-48-X`)

Sources reproduced on the same Apple M6 host (single-threaded, 1 core vs. 1 core):
- **OpenSSL 4.1.0:** ARMv8 SHA2/SHA3 hardware extensions, uncached (`64 B` msg).
- **FAEST (`faest-sign/faest-arch-opt` v3.0.0, `1d833097`):** ARMv8.2-A hardware AES + XKCP SHAKE, `-O3`, uncached (`76 B` msg; both NIST Round 2 v2 and v3 parameter sets).
- **PQC Suite B (`PQC-Suite-B/signatures`):** branch `b3`, commit `b392fe82d2d9770142477a576a758a233888bc0a`, `RAYON_NUM_THREADS=1`, uncached (`64 B` msg).
- **Signet (`BLINCS-48-X`):** `13+7×5` hypertree, `3,990 B`, power-of-two stretched `WOTS+C(n=21, w=64, z=2, S=823)` + single-digest `U-PORS(n=3, w=24, S=42, C=376, A=11, k=9, m_max=45)`, `19,584`-chain SIMD super-wave, `256 KiB` cached top tree, framed `Context`, full verification self-check enabled, `blake3-servil-core = "=0.11.0"`, measured via `bench/` (`clocks`, `0–1%` E-cores, `64 B` msg).

| Scheme (Apple M6, **1 core**) | Sig bytes | Per-key budget | Verify | Sign (warm) | Sign 1 MiB | Sign 100 MiB |
|---|---:|---:|---:|---:|---:|---:|
| ML-DSA-44 (OpenSSL 4.1, lattice) | 2,420 B | — | 31.0 µs | 0.15 ms | — | — |
| FAEST-128s (v2, NIST R2, VOLE-ZK) | 4,506 B | — | 1,945 µs | 2.69 ms | — | — |
| FAEST-128s (v3, AES VOLE-ZK) | 4,066 B | — | 1,967 µs | 2.81 ms | — | — |
| FAEST-EM-128s (v3, Even–Mansour) | 3,466 B | — | 1,530 µs | 2.12 ms | — | — |
| FAEST-128f (v3, AES VOLE-ZK) | 5,170 B | — | 281.8 µs | 0.42 ms | — | — |
| SLH-DSA-SHAKE-128s (OpenSSL 4.1) | 7,856 B | $2^{64}$ | 278.0 µs | 274.5 ms | — | — |
| SLH-DSA-SHA2-128s (OpenSSL 4.1) | 7,856 B | $2^{64}$ | 50.0 µs | 52.4 ms | — | — |
| SLH-DSA-BLAKE3-128s (PQC Suite B, 1c) | 7,856 B | $2^{64}$ | 126.6 µs | 121.7 ms | 122.1 ms | 222.8 ms |
| SLH-DSA-BLAKE3-128f (PQC Suite B, 1c) | 17,088 B | $2^{64}$ | 353.7 µs | 5.81 ms | 6.26 ms | 89.1 ms |
| **Signet (`BLINCS-48-X`, `blake3-servil-core 0.11.0`)** | **3,990 B** | **$2^{48}$** | **50.2 µs** | **8.96 ms** | **9.09 ms** | **24.02 ms** |

Key takeaways on 1 Apple M6 core:

- **Size:** `BLINCS-48-X` (**3,990 B**, **5,320 B** Base64) is **49.2% smaller** (`3,866 B` saved) than `SLH-DSA-128s` (`7,856 B`) and **4.28× smaller** than `SLH-DSA-128f` (`17,088 B`).
- **Signing (64 B, 1 core, warm):** Signet (**8.96 ms**, `112 / s`, `20`-key `1,000`-sig `p99 = 9.57 ms` with 95% CI `[9.50, 9.70] ms`, **`p99 / mean = 1.067×`**) is **13.6× faster** than `SLH-DSA-BLAKE3-128s` (`121.7 ms`) and **5.8× faster** than hardware-accelerated OpenSSL `SLH-DSA-SHA2-128s` (`52.4 ms`).
- **Verification (64 B, 1 core, zero heap alloc):** Signet (**50.2 µs**, `19,920 / s`, `7.52 IPC`, `3,400` compressions in `clocks`; `48.53 µs` mean / `IQR [47.92, 48.75] µs` across 1,000 distinct multi-key signatures in LTO standalone harness) is **2.5× faster** than `SLH-DSA-BLAKE3-128s` (`126.6 µs`) and **7.0× faster** than `SLH-DSA-BLAKE3-128f` (`353.7 µs`), within `0.2 µs` of hardware-accelerated OpenSSL `SLH-DSA-SHA2-128s` (`50.0 µs`).
- **Key load (`Signet::from_seed`):** **88.23 ms** (`11.3 / s`, builds the `256 KiB` cached height-13 top Merkle heap — no disk cache needed).
- **Signing (100 MiB, 1 core):** Signet (**24.02 ms** slice / **35.34 ms** `imprint_with` streaming) hashes the message in a single salted BLAKE3 pass (**4,365 MB/s** signing, **6,944 MB/s** verifying on 1 core).

## 2. Wall time, core cycles, and IPC (`bench/`, `clocks` crate)

Measured on a quiet Apple M6 (`bench/`, `blake3-servil-core = "=0.11.0"`, single-threaded, `0–1% E-cores`):

| Operation (1 core) | Wall time | Core cycles | Instructions | IPC | Clock | Throughput |
|---|---:|---:|---:|---:|---:|---:|
| `Signet::from_seed` (`256 KiB` height-13 top tree) | **88.23 ms** | 392.93M | 492.33M | 1.25 | 4,456 MHz | **11.3 / s** |
| `Signet::imprint` 64 B | **8.96 ms** | 39.09M | 52.86M | 1.35 | 4,363 MHz | **112 / s** |
| `Signet::imprint_with` 64 B | **8.96 ms** | 39.08M | 52.86M | 1.35 | 4,364 MHz | **112 / s** |
| `SignetId::verify` 64 B | **50.2 µs** | 231.6k | 1.74M | **7.52** | 4,612 MHz | **19,920 / s** |
| `SignetId::verify_with` 64 B | **50.1 µs** | 231.1k | 1.74M | **7.54** | 4,617 MHz | **19,960 / s** |
| `SignetId::verify` 1 KiB | 51.3 µs | 236.7k | 1.78M | 7.50 | 4,614 MHz | — |
| `SignetId::verify` 64 KiB | 62.6 µs | 275.8k | 1.79M | 6.50 | 4,411 MHz | 1,048 MB/s |
| `SignetId::verify` 256 KiB | 85.2 µs | 382.9k | 2.13M | 5.57 | 4,497 MHz | 3,078 MB/s |
| `Signet::imprint` 1 MiB | **9.09 ms** | 39.63M | 55.05M | 1.39 | 4,364 MHz | 115 MB/s |
| `SignetId::verify` 1 MiB | 185.9 µs | 833.7k | 4.04M | 4.85 | 4,487 MHz | 5,641 MB/s |
| `Signet::imprint` 16 MiB | **11.28 ms** | 49.17M | 90.33M | 1.84 | 4,362 MHz | **1,488 MB/s** |
| `SignetId::verify` 16 MiB | **2.30 ms** | 10.04M | 38.94M | 3.88 | 4,375 MHz | **7,308 MB/s** |
| `Signet::imprint` 100 MiB | **24.02 ms** | 105.00M | 285.57M | 2.72 | 4,373 MHz | **4,365 MB/s** |
| `Signet::imprint_with` 100 MiB (`Sink` / `io::copy`) | 35.34 ms | 145.34M | 225.63M | 1.55 | 4,115 MHz | 2,967 MB/s |
| `SignetId::verify` 100 MiB | **15.10 ms** | 66.14M | 234.38M | 3.54 | 4,382 MHz | **6,944 MB/s** |
| `SignetId::verify_with` 100 MiB (`Sink` / `io::copy`) | 26.59 ms | 107.35M | 174.60M | 1.63 | 4,040 MHz | 3,944 MB/s |
| `Randomness::initialize` (lock-free atomic file) | **94.2 µs** | 422.1k | 2.19M | 5.18 | 4,539 MHz | — |

## 3. Bare-metal QEMU ARM Cortex-M33 emulation (NOT silicon measurements)

Measured LIVE on Draft `0.6.0` under bare-metal `thumbv8m.main-none-eabihf` on `qemu-system-arm 11.1.3 -machine mps2-an505 -cpu cortex-m33` with a custom TCG Thumb-2 instruction counter and `0xA5A5A5A5` SRAM sentinel stack watermark probing. **Physical Cortex-M33 silicon has not been measured; 160 MHz cycle/time figures are Arm Cortex-M33 TRM 0-wait-state models only, and Cortex-M is not a supported platform of this crate.**

- **Complete Draft `0.6.0` coding layer (`6× decode_wots_c` + `parse_select_digest` with 7-limb `u32` base-376 extraction + `9× hex_unrank`):** **`3,228` Thumb-2 instructions total** (`0.11%` of single-block verify), with **zero** `64/128`-bit division intrinsics (`llvm-objdump -t`).
- **Unmodified shipped `#![no_std]` `crates/signet-verify` (`blake3 = 1.8.7` pure Rust, all 5 Draft `0.6.0` vectors + negative check):** **`18.7 KiB`** (`-O3`) / **`12.5 KiB`** (`-Os`) `.text` Flash, `0 B` `.data`/`.bss`, **`4,082,853`** (`-O3`) / `4,351,535` (`-Os`) Thumb-2 instructions, **`6,620 B`** one-shot / `6,588 B` streaming observed sentinel stack watermark at `-O3` (`6,468 B` / `6,452 B` at `-Os`, dominated by `blake3::Hasher`'s `1,728 B` `cv_stack`).
- **Specialized single-block pure-Rust Draft `0.6.0` verifier (unrolled 7-round `compress_chain32`, zero `cv_stack`):** **`14.9 KiB`** `.text` Flash, **`2,917,848`** Thumb-2 instructions (`-6.5%` vs Draft `0.5.0`'s `3.12M`), **`1,656 B`** observed sentinel stack watermark.
- **Hand-written Thumb-2+FPU `32 B` `CHAIN` kernel:** `653.2` Thumb-2 instructions/compression (`1.83×` fewer instructions than stock general-purpose `blake3::keyed_hash`'s `1,193.4` instructions; TRM-modeled `~655` vs. `~1,459` 0-wait cycles). On the TRM 160 MHz model with a `16 KiB` depth-10 partial top cache, Draft `0.6.0` warm signing models at `~4.73 s` mean / `~5.15 s` `p99` (with ASM on `CHAIN` only and stock `blake3` elsewhere; `~4.38 s` mean / `~4.57 s` `p99` with ASM throughout) and short-message verification models at `~14.7 ms` (`-9.6%` compressions vs Draft `0.5.0`).

## 4. Reproducing

```sh
cd bench && cargo run --release --locked
```

x86-64 and non-Apple ARM measurements have not yet been published here.
