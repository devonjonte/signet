# Contributing to Signet (`BLINCS-BLAKE3-q1e12-128-hc16-f12-7-7-7-7-14`, `BLINCS-128-0x5B`, `PID = 0x5B`)

**Signet** (`signet` crate) is a Rust implementation of **BLINCS-128-0x5B** (`BLINCS-BLAKE3-q1e12-128-hc16-f12-7-7-7-7-14`, `PID = 0x5B`) stateless hash-based signatures on BLAKE3, accompanied by standalone `#![no_std]` verifier crate `crates/signet-verify` and independent Python and TypeScript references, following the Servil Software Factory Manual ([Chapter 1: Philosophy, Strategy, Style](https://github.com/servil-software-factory/.github/blob/main/manual/01-philosophy.md) and [Chapter 2: Causal Testing](https://github.com/servil-software-factory/.github/blob/main/manual/02-causal-testing.md)).

## Repository layout

```text
SPEC.md                 Normative byte-level specification for BLINCS-BLAKE3-q1e12-128-hc16-f12-7-7-7-7-14 (PID = 0x5B)
DESIGN.md               Rationale for every design decision (`12×2^12` FORS + `(7,7,7,7,14)` HC16 Winternitz)
BENCHMARKS.md           Multi-host single-core bare-metal measurements (bench-sigs / clocks)
QUALITY.md              Verification layers, Causal Testing, reproduction commands, and known gaps
SECURITY.md             Threat model, operational boundaries, and reporting
src/
  lib.rs                Public API (Signet, SignetId, Imprint, Context, Sink, InvalidImprint, VerifyError)
  params.rs             Suite constants (PID = 0x5B), 8 KDF contexts, 10 DomainTag variants, BottomAddr, Layer, SecretKey, PublicKey
  engine.rs             Internal BLAKE3 engine isolating all blake3-servil-core single-block, batch, chain, pair, and Merkle-path primitives
  coding.rs             2-tier OnceLock HC16 Winternitz encoder (w=16, len=36, Sigma=169) & 12-bit FORS index extractor
  content.rs            Raw keyed-BLAKE3 message hashing (H_SALT, H_MSG) for slices & invariant HRTB streaming Sink
  few_time.rs           12×2^12 FORS forest signer, H_COMMIT_NODE fold, and zero-alloc stack-batched verifier
  one_time.rs           5-layer (7,7,7,7,14) Winternitz hypertree, 256 KiB layer-4 internal cache, SIMD super-wave, zero-alloc verify
  randomness.rs         Atomic 32-byte state file (create, initialize), direct OS CSPRNG FFI, and fast-key-erasure ratcheting opt_rand draws
  test.rs               Unit tests, 13 Section 6 KATs, intermediate KATs, reference/edge vector checks, fuzzing, negative tests
crates/
  signet-verify/        Standalone #![no_std], zero-alloc, zero-ROM-table verifier
tests/
  integration.rs        Public API tests and live Python & signet-verify cross-verification
reference/
  blake3.py             From-spec pure-Python BLAKE3 (35 official test vectors)
  blincs.py             Independent pure-Python reference implementation (13 Section 6 KATs + Sign/Verify)
  blincs.ts             Educational spec-only TypeScript verifier (live-verified under Node 24)
test_vectors/           Checked-in primary, edge-case & §6 KAT 6,080-byte reference imprints (SHA-256 + BLAKE3 recorded)
tools/
  require_nextest.rs    Sentinel test failing plain `cargo test`
  cargo_lock_hashsets.py BLAKE3 + SHA-256 hashset verification over Cargo.lock
  causal_check.py       Causal Testing Half 1: deterministic RED->GREEN test/code diff split check
  test_causal_check.py  7 planted-fault self-tests for causal_check.py
  controls.py           31 handcrafted planted-fault controls (executed inside a disposable copy)
  counts.py             Shipped-code safety counts (0 unsafe outside src/randomness.rs, 0 debug_assert!, 0 truncation allows, 0 Drop)
  domain_sep.py         Static SPEC-table & dynamic domain-separation / prefix-uniqueness check
  optimize.py           Exact parameter, wire-layout, HC16 table & compression-count checker
  land.py               Exact-commit landing gate
bench/                  Standalone benchmark crate using bench-hashes' `clocks`
audits/                 Unedited cross-family review reports
```

## Engineering practices

- **Simplicity & immediate deletion:** prefer one clear mechanism with the fewest runtime cases and fewest new concepts. Finish changes in one landing and delete superseded code immediately.
- **Types carry their rules:** keep invariants behind private fields, checked constructors, and purpose-built newtypes so invalid states are unwriteable; fail stop in release builds on broken invariants.
- **Crash-only:** zero explicit `Drop` implementations and no shutdown hooks; verification uses only stack buffers (zero heap allocation after one-time table init).
- **Minimal audited `unsafe` / zero third-party deps:** root `signet` enforces `#![deny(unsafe_code)]` (allowing only the audited Linux `getrandom(2)` / macOS `getentropy(2)` FFI wrapper in `src/randomness.rs`, checked by `tools/counts.py`), while `crates/signet-verify` enforces `#![forbid(unsafe_code)]`. Neither crate has any third-party dependencies beyond `blake3-servil-core`.
- **Causal Testing (SSF Manual Ch. 2):** deterministic `RED -> GREEN` split checks (`tools/causal_check.py`) plus single-round cross-family AI semantic fault planting (Rule 2) and handcrafted planted-fault controls (`tools/controls.py`). Declare a `Causal-Mode:` commit trailer when a commit is not a standard bug fix (`fix`, `api`, `perf`, `refactor`).
- **Terminology:** the algorithm is **BLINCS-128-0x5B (`BLINCS-BLAKE3-q1e12-128-hc16-f12-7-7-7-7-14`, `PID = 0x5B`)**; this codebase/crate is **Signet (`signet`)**; call the 32-byte secret bearer object a **signet** (`Signet`), its 32-byte self-certifying identifier a **signet ID** (`SignetId`), and the 6,080-byte proof an **imprint** (`Imprint`).
- **Two hashes:** whenever recording or checking a file digest, record both SHA-256 and BLAKE3.
- **Measurement:** time changes with `bench/` or `bench-sigs` (`clocks`: wall time, core cycles, clock speed, and background load together) on quiet dedicated hardware.

## Gates before landing a commit

Install [`cargo-nextest`](https://nexte.st) and Node 24+, then run:

```sh
python3 tools/land.py
python3 tools/causal_check.py --base origin/main
```
