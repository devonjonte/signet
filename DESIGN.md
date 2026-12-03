# BLINCS (`BLINCS-BLAKE3-q40-7-7-7-7-14`, `PID = 0x56`) and Signet design rationale

This document records why **`BLINCS-BLAKE3-q40-7-7-7-7-14` (`PID = 0x56`)** and its Rust implementation **Signet** (`servil-software-factory/signet`) are structured the way they are: the threat model, the $2^{40}$ lifetime signing budget, the clean `15 × 2^{12}` FORS + 5-layer `(7, 7, 7, 7, 14)` base-64 Winternitz hypertree (`5,760` bytes, zero grinding, zero lookup tables), single-compression 32/48-byte public tree domains, hedged message randomization with single-pass verification, the lock-free state file, and crash-only engineering choices. For the normative byte-level specification, see [`SPEC.md`](SPEC.md) and [`BLINCS_SPEC.pdf`](https://github.com/jasonhadler25/blincs-paper/releases/download/v2026.12/BLINCS_SPEC.pdf).

---

## 1. Goals and threat model

BLINCS is designed for a dishonest submitter who does **not** hold the signing key, interacting with an honest signer and honest verifiers. The attacker may:

- observe up to $2^{40}$ signatures and trigger the honest signer to sign messages the signer approves,
- possess a structural weakness in BLAKE3 that produces **collisions** cheaply without yielding **second preimages**, and
- spend classical or quantum compute against the 128-bit security target of BLAKE3 and the SPHINCS-family construction.

Design goals:

- **Pure BLAKE3 (`KEYED_HASH` + `DERIVE_KEY`, zero XOF):** security rests strictly on BLAKE3 and this SPHINCS-family hash-based signature construction — no lattices, pairings, elliptic curves, AES, or factoring.
- **100% pure stateless:** no synchronized one-time signing state or monotonic counter across machines, backups, or short-lived processes (`git commit`).
- **Compact verifying key (`32` bytes):** `v = pk_seed || root`, small enough to embed directly in identifiers or repository metadata.
- **Fixed `5,760`-byte (`5.625 KiB`) signatures with zero grinding and zero padding bits:** `26.7%` smaller than `SLH-DSA-128s` (`7,856 B`) and `2.97×` smaller than `SLH-DSA-128f` (`17,088 B`), with **zero** counter-grinding loops, **zero** variable-length Octopus padding, and **zero** static coding tables.
- **Every 128-bit public hash fits in ONE BLAKE3 compression:** all five public compression domains (`06 FORS_LEAF` 32 B, `07 CHAIN_STEP` 32 B, `08 WOTS_OTK_NODE` 48 B, `09 NODE` 48 B, `0A H_COMMIT_NODE` 48 B) execute a single 64-byte BLAKE3 compression (`CHUNK_START | CHUNK_END | ROOT | KEYED_HASH = 27`).
- **Hedged randomization with single-pass verification:** signing derives `K_salt = KDF_SALT(S; v, opt_rand, ctx32)`, hedges `R = H_SALT(K_salt; M)` over the message, and binds `K_1 = KDF_MSG(v; R, ctx32)` -> `mu = H_MSG(K_1; M)`; verification reads `(R, K_J)` from the signature header first and streams raw `M` **once** from byte 0.
- **Native 32-byte application context (`ctx32`) + ergonomic variable-length `Context`:** supports both raw 32-byte normative `ctx32` (`Context::from_ctx32`) and FIPS 204/205–style `0..=255` B labels (`Context::EMPTY -> 0^32`, non-empty -> `BLAKE3_derive_key("BLINCS-ctx32-v1", ctx)`).

---

## 2. Architecture: `15 × 2^{12}` FORS + `(7, 7, 7, 7, 14)` Base-64 Winternitz Hypertree

- **Per-key signing budget (`q_s <= 2^{40}`):** bottom address `J` is 42 bits (`2^{42}` bottom FORS instances), giving low collision probability across up to `2^{40}` signatures (`~1.1 trillion` signatures per key pair) while keeping the hypertree to 5 layers and `5,760` bytes total.
- **FORS forest (`k = 15`, `a = 12`, `t = 4,096`, `61,440` leaves):**
  - `H_SUBSET(v; J, K_J, mu)` extracts 15 independent 12-bit leaf indices (180 LSB-first bits; remaining 76 bits unused).
  - Secret leaf keys are derived two at a time via `01 PRF_PAIR` (`30,720` calls, exact counter-range SIMD wave).
  - Each leaf hashes via `06 FORS_LEAF` (32 B, 1 compression), climbs 12 levels via `09 NODE` (48 B, 1 compression, layer byte `0xFF`, global parent index `u = g >> (h + 1)`), and all 15 tree roots plus `K_J` fold via a complete 4-level binary tree of 15 `0A H_COMMIT_NODE` calls into `val_0`.
- **Base-64 Winternitz (`w = 64`, `len_1 = 22`, `len_2 = 2`, `len = 24`, max steps `63`):**
  - Directly extracts 22 6-bit digits from the 16-byte target (`v_21 in 0..=3`) and appends 2 base-64 checksum digits (`v_22 = s mod 64`, `v_23 = floor(s / 64)` where `s = sum(63 - v_c)`).
  - Zero coding tables, zero counter grinding, zero division; verifier step count `V` has exact rational mean `90,279 / 128 = 705.3046875` (`min 63`, `max 1,386`).
  - The 24 chain endpoints fold via 23 single-compression `08 WOTS_OTK_NODE` calls (`24 -> 12 -> 6 -> 3 -> (1 + promote node 2 unchanged) -> 1`), avoiding multi-block leaf hashes.
- **5-layer hypertree (`(7, 7, 7, 7, 14)` = `42` bits):**
  - Layers `0..3` are four uniform height-7 subtrees (`128` leaves each); layer `4` is height `14` (`16,384` leaves).
  - `Signet::from_seed` computes the height-14 top tree once (`25,362,431` compressions exact) and retains the `16,383` internal Merkle nodes (`262,128` bytes; `16,384` 1-indexed heap slots = `256 KiB`). Signing computes only the active layer-4 leaf's chains and its height-0 sibling leaf (`k_4 ^ 1`), reading the remaining 13 siblings straight from the `256 KiB` cache.
- **Deterministic 32-byte master seed expansion:** `BLINCS_SPEC.pdf` §4.1 specifies independent uniform `(S: 32 B, pk_seed: 16 B)`. To preserve a compact 32-byte persisted signing seed (`SEED_LEN = 32`), `Signet::from_seed` expands `seed` into `(S, pk_seed)` via two domain-separated `BLAKE3_derive_key` calls (`CTX_SECRET_SEED`, `CTX_PUBLIC_SEED`). Verification (`SignetId`) takes only the normative 32-byte `v = pk_seed || root`, so signatures produced by Signet are 100% wire-compatible with any normative `BLINCS-BLAKE3-q40-7-7-7-7-14` (`PID = 0x56`) verifier.

---

## 3. Single-threaded SIMD architecture and crash-only engineering

- **Strictly single-threaded (`blake3-servil-core = "=0.13.0"`):** zero background worker threads, zero global pools, zero `thread_local!` state.
- **Thin engine boundary (`src/engine.rs`):** delegates bulk `PRF_PAIR` counter ranges to `hash_counter_range`, bulk 63-step `CHAIN_STEP` waves (`12,312` chains in Sign; `49,152`-chain tiles in KeyGen) to `hash_chains_32_trunc16`, variable-length active/verify chains (`120` in Sign, `24` per layer in Verify) to `hash_chains_varlen_32_trunc16`, and 32/48-byte leaf/node waves directly to `TreeHasher::hash_many(&[[u8; 32|48]])`.
- **Zero-allocation verification:** `SignetId::verify` and `verify_with` use fixed stack buffers (~4 KiB plus the streaming `Hasher` in `verify_with`), executing `TreeHasher::on_this_core()` so verification stays on-core with zero heap allocations and zero SME2 transition overhead on Apple Silicon. Standalone `#![no_std]` crate `crates/signet-verify` runs pure-Rust `blake3` with zero allocator and compiles to a freestanding `24.2 KiB` zero-import `wasm32-unknown-unknown` module.
- **Pure crash-only lifecycle:** `#![forbid(unsafe_code)]`, zero `Drop` implementations, zero `debug_assert!` (invariants enforced in release builds too), and mandatory self-verification before releasing any imprint.

---

## 4. Lock-free local randomness state file

Signet's `Randomness` generator maintains a single private (`0600`) 32-byte regular file rotated atomically via sibling temp file + POSIX `rename` (zero `flock`, zero blocking, forward secrecy on disk by expanding `mix_pool(prior, os_rand, pid, monotonic_clock)` into independent `next_seed`, `run_key`, and `keygen_key`). Each imprint draws a fresh 32-byte `opt_rand` from `run_key` in memory with no syscalls or disk writes. Because BLINCS hedges `R = H_SALT(KDF_SALT(S; v, opt_rand, ctx32); M)` over the message, losing or resetting the state file does not cause one-time-key reuse; randomness falls back to deterministic message-hedged `R` under secret `S`.

---

## 5. Terminology: `Signet`, `SignetId`, and `Imprint`

Following Mark S. Miller (*Robust Composition*) and Ka-Ping Yee & Mark S. Miller (*Capability Myths Demolished*), a cryptographic signing secret is a transferable bearer capability rather than a handwritten personal signature:

- **`Signet`**: the secret bearer object (derived from a 32-byte seed) that exercises authority by making an imprint.
- **`Imprint`**: the `5,760`-byte proof pressed by a `Signet` onto a context and message (authenticity only — the message stays in the clear).
- **`SignetId`**: a publisher's self-certifying `32`-byte identifier and complete BLINCS verifying key (`pk_seed || root`).
