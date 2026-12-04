# BLINCS-144 (`BLINCS-BLAKE3-q40-160-w32-7-7-7-7-14`, `PID = 0x57`) and Signet design rationale

This document records why **`BLINCS-BLAKE3-q40-160-w32-7-7-7-7-14` (`PID = 0x57`)** and this Signet variant are structured the way they are: the >= 144-bit classical security target, 20-byte (`5 × u32`) native word-aligned tree nodes, the `17 × 2^{12}` FORS + 5-layer `(7, 7, 7, 7, 14)` base-32 Winternitz hypertree (`8,712` bytes, zero grinding, zero lookup tables), single-compression 36/56-byte public tree domains, `K_v = KDF_VK(P; root)` derivation, hedged message randomization with single-pass verification, the lock-free state file, and crash-only engineering choices. For the normative byte-level specification, see [`SPEC.md`](SPEC.md) and [`BLINCS144_SPEC.pdf`](https://github.com/servil-software-factory/blincs-paper/releases/download/v2026.12/BLINCS144_SPEC.pdf).

---

## 1. Goals and threat model

BLINCS-144 targets **at least 144-bit whole-scheme classical EU-CMA/SUF-CMA security** (`147.36`-bit direct ideal-compression bound and `147.36`-bit FORS occupancy floor) at up to $q_s = 2^{40}$ signatures per key pair while keeping every public tree and subset call inside a single 64-byte BLAKE3 compression:

- **Pure BLAKE3 (`KEYED_HASH` + single-block 40-byte XOF for `PRF_PAIR` + `DERIVE_KEY`):** security rests strictly on BLAKE3 and this SPHINCS-family hash-based signature construction.
- **Native 32-bit word alignment (`n = 20 B = 5 × u32`):** every public node, chain state, FORS secret, and subset key is 20 bytes (`160` bits); all public hashes (`36 B` for `FORS_LEAF`/`CHAIN_STEP`/`KDF_VK`, `56 B` for `WOTS_OTK_NODE`/`NODE`/`H_COMMIT_NODE`, `64 B` exact for `H_SUBSET`) execute in **1 BLAKE3 compression**.
- **Derived verifying-key compression key `K_v = KDF_VK(P; root)`:** because the verifying key `v = pk_seed || root` is 40 bytes (larger than BLAKE3's 32-byte key), domain `0x0B KDF_VK` compresses `root` under `P = pk_seed || 0^12` once per `SignetId` handle to obtain the 32-byte key `K_v` for `KDF_MSG` and `H_SUBSET`.
- **Single-compression secret pair extraction (`PRF_PAIR`):** `16 B -> 40 B` in BLAKE3 XOF mode executes one root compression with counter `0` and splits evenly into two independent 20-byte secrets (zero wasted half-outputs because both `69,632` FORS leaves and `34` WOTS chains are even).
- **Base-32 Winternitz (`w = 32`, `len = 34`, `max steps = 31`):** `32 × 5 = 160` bits exactly (zero partial top digit) and cuts chain steps in half compared to `w = 64`, lowering total compression counts by 21%–29% across KeyGen, Sign, and Verify relative to `PID = 0x56`.
- **Unified odd-promotion binary fold:** both `H_COMMIT_NODE` (`18 -> 9 -> 5 -> 3 -> 2 -> 1`, 17 calls) and `WOTS_OTK_NODE` (`34 -> 17 -> 9 -> 5 -> 3 -> 2 -> 1`, 33 calls) share the same trailing-singleton promotion rule.

---

## 2. Single-threaded SIMD architecture and crash-only engineering

- **Strictly single-threaded (`blake3-servil-core = "=0.14.0"`):** zero background worker threads, zero global pools, zero `thread_local!` state.
- **Thin engine boundary (`src/engine.rs`):** uses 64-byte-aligned `Batch::from_blocks_with` for `36 B` (`FORS_LEAF`, `CHAIN_STEP`) and `56 B` (`WOTS_OTK_NODE`, `NODE`, `H_COMMIT_NODE`) lockstep SIMD waves (`17,442` chains in Sign; `8,704`-chain L2-resident tiles in KeyGen; stack-compacted varlen waves for `170` active Sign chains and `34` per-layer Verify chains).
- **Zero-allocation verification:** `SignetId::verify` and `verify_with` use fixed stack buffers on `TreeHasher::on_this_core()`. Standalone `#![no_std]` crate `crates/signet-verify` runs pure-Rust `blake3` with zero allocator and compiles to a freestanding `23.7 KiB` zero-import `wasm32-unknown-unknown` module.
- **Pure crash-only lifecycle:** `#![forbid(unsafe_code)]`, zero `Drop` implementations, zero `debug_assert!`s, and mandatory self-verification before releasing any imprint.
