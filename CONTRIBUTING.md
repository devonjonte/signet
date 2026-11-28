# Contributing to Signet (`BLINCS-48-X`)

**Signet** (`signet` crate) is a Rust implementation of the **BLINCS** (`BLINCS-48-X`) stateless hash-based signature algorithm on BLAKE3, accompanied by standalone `#![no_std]` verifier crate `crates/signet-verify` and independent Python and TypeScript references, following the Servil Software Factory Manual ([Chapter 1: Philosophy, Strategy, Style](https://github.com/servil-software-factory/.github/blob/main/manual/01-philosophy.md) and [Chapter 2: Causal Testing](https://github.com/servil-software-factory/.github/blob/main/manual/02-causal-testing.md)).

## Repository layout

```text
SPEC.md                 Normative byte-level specification for BLINCS-48-X
DESIGN.md               Rationale for every design decision (`13+7×5` packed WOTS+C + chained U-PORS Octopus)
BENCHMARKS.md           SLH-DSA comparison, Signet measurements, and clocks wall/cycle tables
QUALITY.md              Verification layers, Causal Testing, reproduction commands, and known gaps
SECURITY.md             Threat model, operational boundaries, and reporting
src/
  lib.rs                Public API (Signet, SignetId, Imprint, ImprintRef, Context, Sink, InvalidImprint, VerifyError, StreamVerifyError)
  params.rs             Suite constants (BLINCS-48-X), 11 contexts, 7 tweak kinds, LeafAddr, Layer, SecretKey, PublicKey
  engine.rs             Internal BLAKE3 engine isolating all blake3-servil-core batch, chain, counter, and single-block calls
  coding.rs             24-row arithmetic U-PORS hexagon unranking (L_42(3, 24)) & direct 6-bit WOTS+C decoding (L_823(21, 64), zero range check)
  content.rs            Single-pass salted BLAKE3 content hashing (framed Context, slices & invariant HRTB streaming Sink)
  few_time.rs           Single-digest U-PORS Octopus few-time signatures (height-11 tree, k=9, m_max=45, zero FEW_CODE, zero-alloc verify)
  one_time.rs           Stretched WOTS+C (n=21, w=64, S=823, z=2, u24 LE counter, 500 verify steps/layer), 256 KiB top tree, 19,584-chain SIMD super-wave, zero-alloc verify
  randomness.rs         Lock-free atomic 32-byte state file (create, initialize) and in-memory draws
  test.rs               Unit tests, intermediate KATs, reference/edge vector checks, fuzzing, negative tests
crates/
  signet-verify/        Standalone #![no_std], zero-alloc, zero-table verifier (SWAR WOTS+C + 24-row hexagon unranking)
wasm-test/              Freestanding wasm32-unknown-unknown verification harness (0 imports, Node 24)
tests/
  integration.rs        Public API tests and live Python cross-verification
reference/
  blake3.py             From-spec pure-Python BLAKE3 (35 official test vectors)
  blincs.py             Independent pure-Python reference implementation (educational / vectors only)
  blincs.ts             Educational spec-only TypeScript verifier (live-verified under Node 24)
test_vectors/           Checked-in primary & edge-case 3,990-byte reference imprints (SHA-256 + BLAKE3 recorded)
tools/
  require_nextest.rs    Sentinel test failing plain `cargo test`
  cargo_lock_hashsets.py BLAKE3 + SHA-256 hashset verification over Cargo.lock
  causal_check.py       Causal Testing Half 1: deterministic RED->GREEN test/code diff split check
  test_causal_check.py  7 planted-fault self-tests for causal_check.py
  controls.py           20 handcrafted planted-fault controls (executed inside a disposable copy)
  counts.py             Shipped-code safety counts (0 unsafe, 0 debug_assert!, 0 truncation allows, 0 Drop)
  domain_sep.py         Static SPEC-table & dynamic domain-separation / tweak-uniqueness check
  optimize.py           Reproducible exact combinatorial & hypergeometric DP security checker
  land.py               Exact-commit landing gate
bench/                  Standalone benchmark crate using bench-hashes' `clocks`
audits/                 Unedited cross-family review reports
```

## Engineering practices

- **Simplicity & immediate deletion:** prefer one clear mechanism with the fewest runtime cases and fewest new concepts. Finish changes in one landing and delete superseded code immediately.
- **Types carry their rules:** keep invariants behind private fields, checked constructors, and purpose-built newtypes so invalid states are unwriteable; fail stop in release builds on broken invariants.
- **Crash-only:** zero explicit `Drop` implementations and no shutdown hooks; verification uses only stack buffers (zero heap allocation).
- **Zero `unsafe`:** both `signet` and `signet-verify` enforce `#![forbid(unsafe_code)]`.
- **Causal Testing (SSF Manual Ch. 2):** replace blind automated mutation lists with deterministic `RED -> GREEN` split checks (`tools/causal_check.py`) plus single-round cross-family AI semantic fault planting (Rule 2) and handcrafted planted-fault controls (`tools/controls.py`). Write regression tests against the public API where possible so `BASE + test_diff` compiles cleanly and fails at runtime on `BASE`. Declare a `Causal-Mode:` commit trailer when a commit is not a standard bug fix:
  - `Causal-Mode: fix` (default) — affected tests must fail at runtime on `BASE` and pass on `HEAD`
  - `Causal-Mode: api` — new public API (compile error on `BASE` allowed; verify semantically via Rule 2 fault planting)
  - `Causal-Mode: perf` — pure optimization (existing/new tests stay green; pair with work counters or `bench/` timing)
  - `Causal-Mode: refactor` — pure cleanup, deletion, docs, or tooling change
- **Terminology:** the algorithm is **BLINCS (`BLINCS-48-X`)**; this codebase/crate is **Signet (`signet`)**; call the 32-byte secret bearer object a **signet** (`Signet`), its 32-byte self-certifying identifier a **signet ID** (`SignetId`), and the 3,990-byte proof an **imprint** (`Imprint`).
- **Two hashes:** whenever recording or checking a file digest, record both SHA-256 and BLAKE3.
- **Measurement:** time changes with `bench/` (`clocks`: wall time, core cycles, clock speed, and background load together) on quiet dedicated hardware.

## Gates before landing a commit

Install [`cargo-nextest`](https://nexte.st) and Node 24+, then run:

```sh
python3 tools/land.py
python3 tools/causal_check.py --base origin/main
```

`tools/land.py` checks a clean working tree, `reference/blake3.py`, `tools/optimize.py --check`, `tools/counts.py`, `tools/domain_sep.py`, checked-in test vector SHA-256 and BLAKE3 digests + Python `-O` validation + live Node 24 `reference/blincs.ts` verification, `Cargo.lock` hashsets, `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked`, `cargo nextest run --workspace --locked`, `cargo test --workspace --doc --locked`, `cargo package --locked` for both `signet` and `signet-verify`, freestanding `wasm32-unknown-unknown` build & execution (`wasm-test/run_wasm.mjs`), all 20 planted-fault controls in `tools/controls.py`, and all 7 planted-fault self-tests in `tools/test_causal_check.py`.
