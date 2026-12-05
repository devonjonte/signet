# BLINCS-128-0x58 (`BLINCS-BLAKE3-q40-128-hc16-7-7-7-7-14`, `PID = 0x58`) and Signet design rationale

This document records why **`BLINCS-128-0x58`** (`BLINCS-BLAKE3-q40-128-hc16-7-7-7-7-14`, `PID = 0x58`) and Signet are structured the way they are: the 128-bit classical security target, 16-byte tree nodes, the `15 × 2^{12}` FORS + 5-layer `(7, 7, 7, 7, 14)` Hypercube constant-sum Winternitz (`HC16`, `w = 16, len = 36, Sigma = 169`, `6,720` bytes, zero checksum chains, zero grinding, zero-variance verification), single-compression 32/48-byte public tree domains, direct 32-byte verifying key `v = pk_seed || root`, hedged message randomization with single-pass verification, the lock-free state file, and crash-only engineering choices. For the normative byte-level specification, see [`SPEC.md`](SPEC.md) and [`BLINCS_SPEC.pdf`](https://github.com/servil-software-factory/blincs-paper/releases/download/v2026.12/BLINCS_SPEC.pdf).

---

## 1. Goals and threat model

BLINCS-128-0x58 targets 128-bit classical EU-CMA/SUF-CMA security and bounded-query post-quantum security at up to $q_s = 2^{40}$ signatures per key pair while keeping every public tree and subset call inside a single 64-byte BLAKE3 compression:

- **Pure BLAKE3 (`KEYED_HASH` + `DERIVE_KEY`, zero XOF):** security rests strictly on BLAKE3 and this SPHINCS-family hash-based signature construction.
- **Direct 32-byte verifying key (`v = pk_seed || root`):** `SignetId` fits directly inside BLAKE3's 32-byte key for `KDF_MSG` and `H_SUBSET`; every public hash (`32 B` for `FORS_LEAF`/`CHAIN_STEP`, `48 B` for `WOTS_OTK_NODE`/`NODE`/`H_COMMIT_NODE`, `60 B` for `H_SUBSET`) executes in **1 BLAKE3 compression**.
- **Single-compression secret pair extraction (`PRF_PAIR`):** `16 B -> 32 B` keyed BLAKE3 splits evenly into two independent 16-byte secrets (zero wasted half-outputs because both `61,440` FORS leaves and `36` WOTS chains are even).
- **Hypercube constant-sum Winternitz (`HC16`: `w = 16, len = 36, max steps = 15, Sigma = 169`):** maps every 128-bit target injectively onto the constant-sum slice `S_{36, 16, 169}` (`T[36, 169] > 2^{128}`). Constant sum makes every pair of codewords incomparable without checksum chains or counter grinding, cuts chain length from `63` to `15` steps (`-61.6%` fewer KeyGen compressions, `-51.6%` fewer Sign compressions, and `-69.2%` fewer Verify compressions than `BLINCS-128-0x56`), and yields exact zero-variance verification (`1,276` compressions on 0–64 B messages).
- **Power-of-two `H_COMMIT_NODE` + trailing-singleton `WOTS_OTK_NODE`:** `H_COMMIT_NODE` folds `(K_J, root_0..14)` as a complete 16-leaf binary tree (`15` calls), and `WOTS_OTK_NODE` folds `36 -> 18 -> 9 -> 5 -> 3 -> 2 -> 1` (`35` calls).

---

## 2. Single-threaded SIMD architecture and crash-only engineering

- **Strictly single-threaded (`blake3-servil-core = "=0.15.0"`):** zero background worker threads and zero global pools; all hashing runs strictly on the calling thread via native `N = 16` kernels (`hash_counter_range`, `hash_many` `Packed<16>`, `hash_many_trunc16` `Packed<32>`/`Packed<48>`, `hash_pairs_16_trunc16`, `hash_chains_32_trunc16`, and `hash_chains_varlen_32_trunc16`).
- **2-tier `OnceLock` HC16 table + reusable per-thread signing scratch:** `signet` builds the `~73.4 KiB` native `u128`/`u64` HC16 DP table once on the heap (zero binary ROM bloat, zero `U160`) and reuses a teardown-safe, re-entrant `~508 KiB` L2-resident thread-local `WotsTileScratch` (`Cell::take`/`set`) across FORS, lower-HT tiling, and KeyGen (zero warm per-signature heap allocations; see `SECURITY.md` for memory-retention semantics).
- **Zero-allocation verification:** `SignetId::verify` and `verify_with` use fixed stack buffers on `TreeHasher::on_this_core()` (after one-time `OnceLock` table init). Standalone `#![no_std]` crate `crates/signet-verify` runs strictly single-threaded `blake3-servil-core = "=0.15.0"` (`default-features = false`, using `hash_chains_varlen_32_trunc16` and `hash_pairs_16_trunc16`) on 64-bit little-endian `x86_64`/`aarch64`/`riscv64` targets (Linux GNU/musl, macOS `aarch64`, bare-metal `none`), and pure-Rust `blake3 = "=1.8.7"` on all other targets (including freestanding `27.4 KiB` zero-import `wasm32-unknown-unknown` and `thumbv7em-none-eabihf`), with zero allocator and zero static ROM tables (deriving `T[35, 0..=169]` in-place on the stack in `2,720 B` and peeling rows by inverse recurrence).
- **Pure crash-only lifecycle:** `#![forbid(unsafe_code)]`, zero `Drop` implementations, zero `debug_assert!`s, and mandatory self-verification before releasing any imprint.
