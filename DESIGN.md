# BLINCS-144-0x5C (`BLINCS-BLAKE3-q40-160-hc16-f14-7-7-7-7-14`, `PID = 0x5C`) and Signet design rationale

This document records why **`BLINCS-BLAKE3-q40-160-hc16-f14-7-7-7-7-14` (`PID = 0x5C`)** and this Signet variant are structured the way they are: the >= 144-bit classical security target, 20-byte (`5 × u32`) native word-aligned tree nodes, the `14 × 2^{12}` FORS + 5-layer `(7, 7, 7, 7, 14)` Hypercube constant-sum Winternitz (`HC16`, `w = 16, len = 44, Sigma = 219`, `8,912` bytes, zero checksum chains, zero grinding, zero-variance verification), joint `(J, x_0..x_13)` derivation in a single 64-byte `H_SUBSET` compression, single-compression 36/56-byte public tree domains, `K_v = KDF_VK(P; root)` derivation, hedged message randomization with single-pass verification, the lock-free state file, and crash-only engineering choices. For the normative byte-level specification, see [`SPEC.md`](SPEC.md) and [`BLINCS144_SPEC.pdf`](https://github.com/servil-software-factory/blincs-paper/releases/download/v2026.12/BLINCS144_SPEC.pdf).

---

## 1. Goals and threat model

BLINCS-144-0x5C targets **at least 144-bit whole-scheme classical EU-CMA/SUF-CMA security** at up to $q_s = 2^{40}$ signatures per key pair while keeping every public tree and subset call inside a single 64-byte BLAKE3 compression:

- **Pure BLAKE3 (`KEYED_HASH` + single-block 40-byte XOF for `PRF_PAIR` + `DERIVE_KEY`):** security rests strictly on BLAKE3 and this SPHINCS-family hash-based signature construction.
- **Native 32-bit word alignment (`n = 20 B = 5 × u32`):** every public node, chain state, and FORS secret is 20 bytes (`160` bits); all public hashes (`36 B` for `FORS_LEAF`/`CHAIN_STEP`/`KDF_VK`, `56 B` for `WOTS_OTK_NODE`/`NODE`/`H_COMMIT_NODE`, `64 B` exact for `H_SUBSET`) execute in **1 BLAKE3 compression**.
- **Derived verifying-key compression key `K_v = KDF_VK(P; root)`:** because the verifying key `v = pk_seed || root` is 40 bytes (larger than BLAKE3's 32-byte key), domain `0x0B KDF_VK` compresses `root` under `P = pk_seed || 0^12` once per `SignetId` handle to obtain the 32-byte key `K_v` for `KDF_MSG` and `H_SUBSET`.
- **Joint address & subset derivation (`H_SUBSET(K_v; mu)`):** one 64-byte compression outputs 32 bytes whose low 42 bits (`X[0..8]`) give the hypertree bottom address `J` and whose next 168 bits (`X[8..29]`) give all 14 12-bit FORS leaf indices `(x_0, ..., x_13)`.
- **Single-compression secret pair extraction (`PRF_PAIR`):** `16 B -> 40 B` in BLAKE3 XOF mode executes one root compression with counter `0` and splits evenly into two independent 20-byte secrets (zero wasted half-outputs because both `57,344` FORS leaves and `44` WOTS chains are even).
- **Hypercube constant-sum Winternitz (`HC16`: `w = 16, len = 44, max steps = 15, Sigma = 219`):** maps every 160-bit target injectively onto the constant-sum slice `S_{44, 16, 219}` (`T[44, 219] > 2^{160}`). Constant sum makes every pair of codewords incomparable without checksum chains or counter grinding, cuts chain length to `15` steps, and yields exact zero-variance verification (`1,552` compressions on 0–64 B messages).
- **Unified odd-promotion binary fold:** both `H_COMMIT_NODE` (`14 -> 7 -> 4 -> 2 -> 1`, 13 calls) and `WOTS_OTK_NODE` (`44 -> 22 -> 11 -> 6 -> 3 -> 2 -> 1`, 43 calls) share the same trailing-singleton promotion rule.

---

## 2. Single-threaded SIMD architecture and crash-only engineering

- **Strictly single-threaded (`blake3-servil-core`):** zero background worker threads and zero global pools; all hashing runs strictly on the calling thread via native `N = 20` kernels (`hash_many_xof40`, `hash_many_trunc20` `Packed<56>`, `hash_pairs_20_trunc20`, `hash_merkle_path_20`, `hash_chains_36_trunc20`, and `hash_chains_varlen_36_trunc20`).
- **Tiered `OnceLock` HC16 table + reusable per-thread signing scratch:** `signet` builds the `~102 KiB` compact reachable-band tiered `U160`/`u128`/`u64` HC16 DP table once on the heap (zero binary ROM bloat) and reuses a teardown-safe, re-entrant thread-local `WotsTileScratch` (`Cell::take`/`set`) across FORS, lower-HT tiling, and KeyGen (zero warm per-signature heap allocations; see `SECURITY.md` for memory-retention semantics).
- **Zero-allocation verification:** `SignetId::verify` and `verify_with` use fixed stack buffers on `TreeHasher::on_this_core()` (after one-time `OnceLock` table init, unranking HC16 digits via a 2-level `4 × 4` prefix-sum search and climbing hypertree paths via `hash_merkle_path_20`). Standalone `#![no_std]` crate `crates/signet-verify` runs strictly single-threaded `blake3-servil-core` (`default-features = false`) on supported native targets and pure-Rust `blake3 = "=1.8.7"` on freestanding `wasm32-unknown-unknown` and other targets, with zero allocator and zero static ROM tables (deriving `T[43, 0..=219]` once on the stack, reusing it across all 5 hypertree layers on 64-bit targets via 3-tier narrowing `U160 -> u128 -> u64`, and using a compact 32-bit peel on 32-bit MCUs for `< 6 KiB` peak stack).
- **Pure crash-only lifecycle:** `#![forbid(unsafe_code)]`, zero `Drop` implementations, zero `debug_assert!`s, and mandatory self-verification before releasing any imprint.
