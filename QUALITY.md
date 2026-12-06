# How Signet BLINCS-160-0x5D (`BLINCS-BLAKE3-q1e12-192-hc16-f16-7-7-7-7-14`, `PID = 0x5D`) protects your results

Signet implements the normative **`BLINCS-BLAKE3-q1e12-192-hc16-f16-7-7-7-7-14` (`BLINCS-160-0x5D`, `PID = 0x5D`)** specification ([`SPEC.md`](SPEC.md) / [`BLINCS160_SPEC.pdf`](https://github.com/servil-software-factory/blincs-paper/releases/tag/v2026.12), `blincs-paper` release `v2026.12`) with zero `unsafe` Rust and minimal runtime dependencies (`blake3-servil-core`, `constant_time_eq = "=0.4.2"`, and `getrandom = "=0.4.3"`, strictly single-threaded with zero background worker threads), paired with standalone `#![no_std]` zero-alloc, zero-ROM-table verifier crate `crates/signet-verify` (running `blake3-servil-core` exclusively across `x86_64`, `aarch64`, `riscv64`, and Arm Cortex-M33/M55 `thumbv8m.main-none-eabi{,hf}`; unsupported targets fail at compile time).

## What we check

- **Normative §6 conformance vectors:** All 13 Section 6.1 domain KAT outputs (including both halves of 48-byte XOF `PRF_PAIR`), `CtxHash("")` and `CtxHash("example-context")`, 5 multi-chunk raw-message KATs (`0/64/65/1024/1025` B), HC16 Row-51 SHA-256 (`fb3b1372695352b6135c207f098f204913bd2fcf40b31a400c8c44ce8ff83654`), KeyGen leaf 0/1/root/`K_v`, all 3 end-to-end 12,272-byte deterministic transcripts (Vectors A, B, C matching exact `BLAKE3-256` and `SHA-256` digests in `blincs160_0x5d_kat.json`), all 33 required negative rejection checks, and all 3 HC16 Winternitz boundary/endianness vectors (`0^24`, `ff^24`, `00..17`) verified across **three implementations**: Rust `signet` and `#![no_std]` `signet-verify` (sharing `blake3-servil-core`, plus scalar differential tests and bare-metal Cortex-M33/M55 builds), pure-Python `reference/blincs.py` (with from-spec `reference/blake3.py` passing all 35 official BLAKE3 XOF vectors), and Node 24 TypeScript `reference/blincs.ts` (all matching the upstream C11 `gen_kat.c` transcript JSON byte-for-byte).
- **Exact parameter & compression-count self-check (`tools/optimize.py --check`):** verifies the exact `12,272`-byte wire layout, `393,192`-byte internal cache size, exact constant-sum `V = 270` (`T[52, 270] > 2^{192} > T[52, 269]`), and every compression count in `BLINCS160_SPEC.pdf` §4.4 (`KeyGen = 14,057,471`, `Sign = 604,532`, `Sign(cache+ver) = 606,407`, `Verify = 1,875` exact).
- **Static & dynamic domain separation (`tools/domain_sep.py`):** enforces exact 1-to-1 equality across all `8` `CTX_*` strings and all `10` numbered `DomainTag` variants (`0x01, 0x03..=0x0B`) between `SPEC.md`, `src/params.rs`, and `crates/signet-verify/src/lib.rs`, enforces the `SecretKey` boundary, self-tests with 5 planted faults, and dynamically traces `reference/blincs.py` to confirm zero duplicate verification prefixes (`1,871` unique `P` / `2` `K_v` / `0` `S`).
- **Shipped-code safety counts (`tools/counts.py`):** enforces `0` `unsafe`, `0` `debug_assert!`, `0` truncation allows, `0` print macros, and `0` explicit `Drop` impls across `signet` and `signet-verify`.
- **25 planted-fault controls (`tools/controls.py`) + 45 isolated `cargo-nextest` tests (including fresh-process `blake3-servil-core` initialization tests and 128 KiB stack-budget tests for both `signet` and `signet-verify`) + full `tools/land.py` gate.**

## Reproduction commands

```sh
python3 tools/land.py
```
