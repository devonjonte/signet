# How `blincs` (`BLINCS-128`, `PID = 0x60`) Protects Your Results

`blincs` implements the **`BLINCS-128`** (`PID = 0x60`) specification ([`SPEC.md`](SPEC.md), locked in [`servil-software-factory/blincs#17`](https://github.com/servil-software-factory/blincs/issues/17)) with **zero third-party runtime dependencies** (`blake3-servil-core` only, strictly single-threaded with zero background worker threads), paired with standalone `#![no_std]` zero-alloc, zero-table verifier crate `crates/blincs-verify` (`#![forbid(unsafe_code)]`, depending exclusively on `blake3-servil-core` across `x86_64`, `aarch64`, `riscv64`, and Arm Cortex-M33/M55 `thumbv8m.main-none-eabi{,hf}`). Verification is fail-closed (`Result<(), InvalidImprint>` / `Result<(), VerifyError>` / `Result<(), StreamVerifyError>`), and when an internal self-check detects a broken invariant, the call panics rather than returning a silently broken signature.

## What we check

| Layer | How we check it | What remains outside it |
|---|---|---|
| Byte-level specification conformance, KATs & 5-way parity | Rust tests (`src/test.rs`, `tests/integration.rs`, `crates/blincs-verify/tests/vectors.rs`) and independent pure-Python [`reference/blincs.py`](reference/blincs.py) (with its own from-spec [`reference/blake3.py`](reference/blake3.py), verified against all 35 official BLAKE3 test vectors) verify `test_vectors/blincs_0x60_kat.json` (`6,240 B`, SHA-256 `9e21c2eb...`, BLAKE3 `00860a44...`) across **5 independent paths**: host `Signet`, `#![no_std]` `CompactSignet`, `#![no_std]` `blincs-verify` slice, `#![no_std]` `blincs-verify` streaming `Verifier`, and pure-Python `reference/blincs.py`. Every counter-tweak compression is verified bit-exact with standard BLAKE3 keyed XOF at byte seek `64 * t` (`t < 2^{58}`). | Shared assumptions present in the BLINCS `0x60` specification itself or in the BLAKE3 standard; independent human cryptographic audit. |
| Static domain separation & key isolation | [`tools/domain_sep.py`](tools/domain_sep.py) parses the exact `SPEC.md` `Key-Derivation Contexts` and `Keyed BLAKE3 Counter-Tweak Domains` tables (rejecting duplicates), verifies 1-to-1 equality across all `7` `CTX_*` strings and `13` numbered domains (`0x1..=0xD`) against `src/params.rs` and `crates/blincs-verify/src/lib.rs` (10 public domains), enforces the structural `SecretKey` boundary (secret domains `DOM_FORS_PRF`, `DOM_WOTS_PRF`, `DOM_KDF_SALT` appear exclusively inside `SecretKey` in `src/params.rs`), and self-tests with 3 planted faults. | Compiler-level dataflow analysis and collision/preimage resistance of BLAKE3 itself. |
| Memory safety, lints, counts & minimal base | `#![deny(unsafe_code)]` in root `blincs` (only the audited Linux `getrandom(2)` / macOS `getentropy(2)` wrapper in `src/randomness.rs`) and `#![forbid(unsafe_code)]` in `crates/blincs-verify`; `[workspace.lints]` denies `unused_must_use`, `unreachable_patterns`, `clippy::cast_possible_truncation`, `cast_sign_loss`, and `cast_possible_wrap`; bare-metal Cortex-M33 and Cortex-M55 `clippy -D warnings` gates run on both crates. [`tools/counts.py`](tools/counts.py) (with `--self-test` catching 5/5 planted violations) enforces `0` `unsafe` outside `src/randomness.rs`, `0` `debug_assert!`s, `0` truncation allows, `0` print macros, and `0` explicit `Drop` implementations. | Safety and correctness of `blake3-servil-core`, OS CSPRNG syscalls, and standard-library destructors. |
| Verifier checks, tamper resistance & planted-fault controls | Unit tests verify all `13` counter domains stay `< 2^{58}` and are pairwise disjoint, `wots_digit_sum` matches `decode_wots_digits` across samples, exhaustive negative tamper and SUF-CMA checks (every section of the `6,240`-byte imprint: `R`, `ctr_f`, `ctr_w`, checkpoints, FORS leaves & siblings, WOTS chains, HT siblings, plus non-minimal `ctr_f`/`ctr_w` and `ctr_w >= 2^{21}` rejection), streaming `imprint_with`/`verify_with` mutation & overflow rejection, `Randomness` ratchet & hostile-file fail-closed checks, and bounded **128 KiB thread-stack** execution. [`tools/controls.py`](tools/controls.py) verifies planted-fault positive controls in a disposable copy. | Predicates not listed in `tools/controls.py`; unseeded long-running coverage-guided fuzzing. |
| Self-check & glitch hardening | `Signet::imprint` runs full pre-release `Verify` before returning and panics on mismatch. Streaming `Signet::imprint_with` verifies pass-2 keyed `H_SALT` equality and `verify_mu`. Opt-in Cargo feature `glitch-hardening` runs two independent signing passes and checks constant-time equality before pre-release `Verify`. | On the streaming `imprint_with` path, faults in `K_1` or `H_MSG` before `verify_mu` are not re-hashed by a third stream pass. |
| Formal assembly proofs & 7-host silicon benchmarks | All counter-tweak SIMD kernels in `blake3-servil-core` are formally Z3-proved (`234/234` x86 + `160/160` AArch64 = `394/394` cases). [`devonjonte/bench-sigs`](https://devonjonte.github.io/bench-sigs/) measures wall time, cycles, instructions, clock frequency, and load across 7 real-silicon hosts (`--when-quiet --layout-pad 0/512/1024/1536`). | Machines other than those explicitly reported; thermal or host interference on non-dedicated hardware. |

## Reproduction commands

```sh
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --target thumbv8m.main-none-eabihf --no-default-features --lib -- -D warnings
cargo clippy -p blincs-verify --target thumbv8m.main-none-eabihf --lib -- -D warnings
RUSTFLAGS="-C target-cpu=cortex-m55" cargo clippy --target thumbv8m.main-none-eabihf --no-default-features --lib -- -D warnings
cargo test --workspace
cargo test --features glitch-hardening
python3 reference/blake3.py
python3 reference/blincs.py test_vectors/blincs_0x60_kat.json
python3 tools/counts.py
python3 tools/domain_sep.py
python3 tools/controls.py
```
