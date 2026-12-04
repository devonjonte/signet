# How Signet BLINCS-144 (`BLINCS-BLAKE3-q40-160-w32-7-7-7-7-14`, `PID = 0x57`) protects your results

Signet implements the normative **`BLINCS-BLAKE3-q40-160-w32-7-7-7-7-14` (`BLINCS-144`, `PID = 0x57`)** specification ([`SPEC.md`](SPEC.md) / [`BLINCS144_SPEC.pdf`](https://github.com/servil-software-factory/blincs-paper/releases/download/v2026.12/BLINCS144_SPEC.pdf)) with zero `unsafe` Rust and minimal runtime dependencies (`blake3-servil-core = "=0.14.0"`, `constant_time_eq = "=0.4.2"`, and `getrandom = "=0.4.3"`, strictly single-threaded with zero background worker threads), paired with standalone `#![no_std]` zero-alloc, zero-table verifier crate `crates/signet-verify`.

## What we check

- **Normative §6 conformance vectors:** All 14 Section 6.1 domain KAT outputs (including both halves of 40-byte XOF `PRF_PAIR`), `CtxHash("")` and `CtxHash("example-context")`, 5 multi-chunk raw-message KATs (`0/64/65/1024/1025` B), KeyGen leaf 0/1/root/`K_v`, all 3 end-to-end 8,712-byte deterministic transcripts (Vectors A, B, C matching exact `BLAKE3-256` and `SHA-256` digests in `BLINCS144_SPEC.pdf` §6.2), all 33 required negative rejection checks, and all 3 Winternitz boundary/endianness vectors (`0^20`, `ff^20`, `00..13`) verified across **four independent implementations**: Rust `signet`, `#![no_std]` `signet-verify` (host + freestanding **`23.7 KiB` zero-import `wasm32-unknown-unknown`**), pure-Python `reference/blincs.py` (with from-spec `reference/blake3.py` passing all 35 official BLAKE3 XOF vectors), and Node 24 TypeScript `reference/blincs.ts`.
- **Exact parameter & compression-count self-check (`tools/optimize.py --check`):** verifies the exact `8,712`-byte wire layout, `327,660`-byte internal cache size, exact rational `E[V] = 33,697 / 64 = 526.515625` via exact integer DP over all $2^{160}$ targets, and every compression count in `BLINCS144_SPEC.pdf` §4.4 (`KeyGen = 18,104,319`, `Sign(cache+ver) = 742,594 / 744,576.1 / 746,438`, `Verify = 605 / 3,082.6 / 5,410`).
- **Static & dynamic domain separation (`tools/domain_sep.py`):** enforces exact 1-to-1 equality across all `8` `CTX_*` strings and all `11` numbered `DomainTag` variants (`0x01..=0x0B`) between `SPEC.md`, `src/params.rs`, and `crates/signet-verify/src/lib.rs`, enforces the `SecretKey` boundary, self-tests with 5 planted faults, and dynamically traces `reference/blincs.py` to confirm zero duplicate verification prefixes (`3,112` unique `P` / `2` `K_v` / `0` `S`).
- **Shipped-code safety counts (`tools/counts.py`):** enforces `0` `unsafe`, `0` `debug_assert!`, `0` truncation allows, `0` print macros, and `0` explicit `Drop` impls across `signet` and `signet-verify`.
- **22 planted-fault controls (`tools/controls.py`) + 36 isolated `cargo-nextest` tests + 128 KiB stack-budget test + full `tools/land.py` gate.**

## Reproduction commands

```sh
python3 tools/land.py
```
