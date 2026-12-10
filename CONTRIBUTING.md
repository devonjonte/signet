# Contributing to `blincs` (`BLINCS`, `PID = 0x67`)

**`blincs`** implements **BLINCS** (`SLINCS-128[BLAKE3]`, `PID = 0x67`, frozen wire spec `93f0411`) stateless post-quantum digital signatures on literal unmodified standard BLAKE3 (`t = 0`), accompanied by standalone `#![no_std]` verifier crate `crates/blincs-verify` and independent pure-Python reference `reference/blincs.py`, following the Servil Software Factory Manual ([Chapter 1: Philosophy, Strategy, Style](https://github.com/servil-software-factory/.github/blob/main/manual/01-philosophy.md) and [Chapter 2: Causal Testing](https://github.com/servil-software-factory/.github/blob/main/manual/02-causal-testing.md)).

## Repository layout

```text
SPEC.md                 Normative byte-level specification for BLINCS (PID = 0x67)
DESIGN.md               Architectural rationale ([7,7,8,12] hypertree, FORS 15×2^10, w=4 L=68, 64 B VK, BinFold, t=0)
BENCHMARKS.md           Pointers to reproducible compression counts, 7-host silicon benchmarks, and Cortex-M footprint
QUALITY.md              Verification layers, Causal Testing, and reproduction commands
SECURITY.md             Threat model, operational boundaries, and verified KAT digests
src/
  lib.rs                Public API (Signet, SignetId, Imprint, VerifySink, InvalidImprint, ImprintError)
  params.rs             Suite constants (PID = 0x67), 6 KDF contexts, 12 addr_8 domains (0x0, 0x2..=0xC), SecretKey, PublicKey
  content.rs            Three-call H_msg (0x3 -> keyed_hash(K_msg, M) -> 0x2) and PRF_msg for slices & streaming VerifySink
  few_time.rs           15×2^10 FORS forest signer (thread-local scratch host + low-RAM compact) and binary BinFold (0x7)
  one_time.rs           4-layer [7,7,8,12] hypertree, 64 KiB host TopCache (h=1..=12), standard checksummed WOTS+ (w=4, L=68)
  compact.rs            Zero-allocation #![no_std] CompactSignet (4 KiB Flash cache h=5..=12)
  randomness.rs         Atomic 32-byte state file (create, initialize), OS CSPRNG FFI, and fast-key-erasure ratcheting opt_rand
  test.rs               Unit tests, 12 domain checks, E2E KATs (5-way parity), 20 negative tamper checks, streaming & stack tests
crates/
  blincs-verify/        Standalone #![no_std], #![forbid(unsafe_code)], zero-alloc, zero-table verifier (slice + streaming)
tests/
  integration.rs        Public API tests and cross-crate blincs / blincs-verify verification
reference/
  blake3.py             From-spec pure-Python BLAKE3 (35 official test vectors)
  blincs.py             Independent pure-Python reference oracle (literal standard BLAKE3 keyed_hash at t = 0)
test_vectors/           Checked-in canonical 7,632-byte BLINCS (0x67) KAT vectors (SHA-256 + BLAKE3 recorded)
tools/
  require_nextest.rs    Sentinel test failing plain `cargo test`
  cargo_lock_hashsets.py BLAKE3 + SHA-256 hashset verification over Cargo.lock
  controls.py           12 handcrafted planted-fault positive controls (executed inside a disposable copy)
  counts.py             Shipped-code safety counts (0 unsafe outside src/randomness.rs, 0 debug_assert!, 0 truncation allows, 0 Drop)
  domain_sep.py         Static SPEC-table & key-role boundary check (6 CTX_* + 12 DOM_* 0x0, 0x2..=0xC)
  land.py               Exact-commit landing gate
  test_land.py          Unit check verifying tools/land.py stays decoupled from retired local causal_check.py
bench/                  Standalone benchmark crate using bench-hashes' `clocks`
audits/                 Unedited cross-family review reports
```

## Engineering practices

- **Simplicity & immediate deletion:** prefer one clear mechanism with the fewest runtime cases and fewest new concepts. Finish changes in one landing and delete superseded code immediately.
- **Types carry their rules:** keep invariants behind private fields, checked constructors, and purpose-built newtypes so invalid states are unwriteable; fail stop in release builds on broken invariants.
- **Crash-only:** zero explicit `Drop` implementations and no shutdown hooks; verification uses only stack buffers (zero heap allocation, zero lookup tables).
- **Minimal audited `unsafe` / zero third-party deps:** root `blincs` enforces `#![deny(unsafe_code)]` (allowing only the audited Linux `getrandom(2)` / macOS `getentropy(2)` FFI wrapper in `src/randomness.rs`, checked by `tools/counts.py`), while `crates/blincs-verify` enforces `#![forbid(unsafe_code)]`. Neither crate has any third-party dependencies beyond `blake3-servil-core`.
- **Causal Testing (SSF Manual Ch. 2):** deterministic `RED -> GREEN` split checks via [`cargo-causal`](https://github.com/servil-software-factory/cargo-causal) plus single-round cross-family AI semantic fault planting (Rule 2) and handcrafted planted-fault controls (`tools/controls.py`). Declare a `Causal-Mode:` commit trailer (or PR-body line) when a commit is not a standard bug fix (`fix`, `api`, `perf`, `refactor`).
- **Terminology:** the algorithm is **BLINCS** (`SLINCS-128[BLAKE3]`, `PID = 0x67`, frozen spec `93f0411`); the crates are **`blincs`** and **`blincs-verify`**; the Rust types are **`Signet`** / **`CompactSignet`** (signing key), **`SignetId`** (64-byte verifying key `P || root32`), **`Imprint`** (7,632-byte signature), **`VerifySink`**, and **`Randomness`**.
- **Two hashes:** whenever recording or checking a file digest, record both SHA-256 and BLAKE3.
- **Measurement:** time changes with `bench/` or [`devonjonte/bench-sigs`](https://github.com/devonjonte/bench-sigs) (`clocks`: wall time, core cycles, clock speed, empirical p99 Sign, and background load together) on quiet dedicated hardware.

## Gates before landing a commit

Install [`cargo-nextest`](https://nexte.st), then run:

```sh
python3 tools/land.py
cargo causal --base origin/main --locked
```
