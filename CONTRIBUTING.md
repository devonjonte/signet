# Contributing to `blincs` (`BLINCS-128`, `PID = 0x62`)

**`blincs`** implements **BLINCS-128** (`BLINCS-BLAKE3-q1e9-128-w4c72-f16a11-t4-7-7-14`, `PID = 0x62`, tracked in [`servil-software-factory/blincs#22`](https://github.com/servil-software-factory/blincs/issues/22)) stateless post-quantum digital signatures on standard BLAKE3, accompanied by standalone `#![no_std]` verifier crate `crates/blincs-verify` and independent pure-Python reference `reference/blincs.py`, following the Servil Software Factory Manual ([Chapter 1: Philosophy, Strategy, Style](https://github.com/servil-software-factory/.github/blob/main/manual/01-philosophy.md) and [Chapter 2: Causal Testing](https://github.com/servil-software-factory/.github/blob/main/manual/02-causal-testing.md)).

## Repository layout

```text
SPEC.md                 Normative byte-level specification for BLINCS-128 (PID = 0x62)
DESIGN.md               Architectural rationale (FORS 16×2^11, [7,7,14] hypertree, 32 B vk=K_V, 64 B XOF PRF, WOTS+C σ=72)
BENCHMARKS.md           Pointers to reproducible compression counts, 7-host silicon benchmarks, and Cortex-M footprint
QUALITY.md              Verification layers, Causal Testing, and reproduction commands
SECURITY.md             Threat model, operational boundaries, and verified KAT digests
src/
  lib.rs                Public API (Signet, SignetId, Imprint, Sink, InvalidImprint, VerifyError, ImprintError)
  params.rs             Suite constants (PID = 0x62), 7 KDF contexts, 13 counter-tweak domains (0x1..=0xD), SecretKey, PublicKey
  engine.rs             Internal BLAKE3 engine wrapping blake3-servil-core counter-tweak primitives
  coding.rs             Zero-table WOTS+C (w=4, L=64, σ=72, ctr_w < 2^21) and 8-bit ground H_SUBSET codec
  content.rs            Raw keyed-BLAKE3 message hashing (H_SALT, H_MSG) for slices & invariant HRTB streaming Sink
  few_time.rs           16×2^11 FORS forest signer (silicon-tuned host + 4-leaf compact) and 4-ary H_COMMIT fold
  one_time.rs           3-layer [7,7,14] hypertree, 512 KiB host TopCache (h=0..=14), fused L0/L1 top-4, ping-pong verify_core
  compact.rs            Zero-allocation #![no_std] CompactSignet (4 KiB Flash cache h=7..=14)
  randomness.rs         Atomic 32-byte state file (create, initialize), OS CSPRNG FFI, and fast-key-erasure ratcheting opt_rand
  test.rs               Unit tests, 13 domain KATs, 5 chunk KATs, 3 E2E KATs, 78 negative conformance checks, streaming & stack tests
crates/
  blincs-verify/        Standalone #![no_std], #![forbid(unsafe_code)], zero-alloc, zero-table verifier (slice + streaming)
tests/
  integration.rs        Public API tests and cross-crate blincs / blincs-verify verification
reference/
  blake3.py             From-spec pure-Python BLAKE3 (35 official test vectors including 64 B / 128 B XOF)
  blincs.py             Independent pure-Python reference oracle (standard BLAKE3 keyed XOF at seek 64*t)
test_vectors/           Checked-in canonical 6,728-byte BLINCS-128 (0x62) KAT vectors (SHA-256 + BLAKE3 recorded)
tools/
  require_nextest.rs    Sentinel test failing plain `cargo test`
  cargo_lock_hashsets.py BLAKE3 + SHA-256 hashset verification over Cargo.lock
  causal_check.py       Causal Testing Half 1: deterministic RED->GREEN test/code diff split check
  test_causal_check.py  Planted-fault self-tests for causal_check.py
  controls.py           19 handcrafted planted-fault positive controls (executed inside a disposable copy)
  counts.py             Shipped-code safety counts (0 unsafe outside src/randomness.rs, 0 debug_assert!, 0 truncation allows, 0 Drop)
  domain_sep.py         Static SPEC-table & key-role boundary check (7 CTX_* + 13 DOM_* 0x1..=0xD)
  land.py               Exact-commit landing gate
bench/                  Standalone benchmark crate using bench-hashes' `clocks`
audits/                 Unedited cross-family review reports
```

## Engineering practices

- **Simplicity & immediate deletion:** prefer one clear mechanism with the fewest runtime cases and fewest new concepts. Finish changes in one landing and delete superseded code immediately.
- **Types carry their rules:** keep invariants behind private fields, checked constructors, and purpose-built newtypes so invalid states are unwriteable; fail stop in release builds on broken invariants.
- **Crash-only:** zero explicit `Drop` implementations and no shutdown hooks; verification uses only stack buffers (zero heap allocation, zero lookup tables).
- **Minimal audited `unsafe` / zero third-party deps:** root `blincs` enforces `#![deny(unsafe_code)]` (allowing only the audited Linux `getrandom(2)` / macOS `getentropy(2)` FFI wrapper in `src/randomness.rs`, checked by `tools/counts.py`), while `crates/blincs-verify` enforces `#![forbid(unsafe_code)]`. Neither crate has any third-party dependencies beyond `blake3-servil-core`.
- **Causal Testing (SSF Manual Ch. 2):** deterministic `RED -> GREEN` split checks (`tools/causal_check.py`) plus single-round cross-family AI semantic fault planting (Rule 2) and handcrafted planted-fault controls (`tools/controls.py`). Declare a `Causal-Mode:` commit trailer when a commit is not a standard bug fix (`fix`, `api`, `perf`, `refactor`).
- **Terminology:** the algorithm is **BLINCS-128** (`PID = 0x62`, suite `BLINCS-BLAKE3-q1e9-128-w4c72-f16a11-t4-7-7-14`); the crates are **`blincs`** and **`blincs-verify`**; the Rust types are **`Signet`** / **`CompactSignet`** (signing key), **`SignetId`** (32-byte verifying key `vk = K_V`), **`Imprint`** (6,728-byte signature), **`Sink`**, and **`Randomness`**.
- **Two hashes:** whenever recording or checking a file digest, record both SHA-256 and BLAKE3.
- **Measurement:** time changes with `bench/` or [`devonjonte/bench-sigs`](https://github.com/devonjonte/bench-sigs) (`clocks`: wall time, core cycles, clock speed, empirical p99 Sign, and background load together) on quiet dedicated hardware.

## Gates before landing a commit

Install [`cargo-nextest`](https://nexte.st), then run:

```sh
python3 tools/land.py
python3 tools/causal_check.py --base origin/main
```
