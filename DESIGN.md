# `BLINCS` (`SLINCS-128[BLAKE3]`, `PID = 0x67`) Design, Security Practices & Optimization Guide

This document explains the architectural rationale, security-engineering practices, and primary optimizations in **`blincs`** and **`blincs-verify`** (`BLINCS` = `SLINCS-128[BLAKE3]`, `PID = 0x67`, frozen commit `93f0411`, tracked in [`servil-software-factory/blincs#28`](https://github.com/servil-software-factory/blincs/issues/28)). For the normative byte-level specification, see [`SPEC.md`](SPEC.md); for measured performance across 7 real hosts, see [`BENCHMARKS.md`](BENCHMARKS.md).

---

## 1. Security Target and Standard BLAKE3 Primitives

`BLINCS` instantiates the primitive-agnostic `SLINCS[Π, N]` framework with literal unmodified standard **BLAKE3 `keyed_hash`** (`t = 0`, zero custom flags, zero `t != 0` XOF seeking) at `N = 16` (`128`-bit security) for **$q_s = 10^9$ signatures across $U = 10^{15}$ concurrent users**, with **strictly `CR`-free standard-model security** (relying solely on `PRF`, `DM-DSPR`, `PRE`, `SPRE`, and `ITSR`):

- **`64 B` verifying key (`VK = P || root32`) and `64 B` independent seed (`sk_seed || pk_seed`):** putting the `32`-byte public key seed `P` and `32`-byte top-tree root `root32` directly in `VK` removes the collision-resistance (`CR`) term completely (`DOM = 0x1` unused), drops $U = 10^{15}$ multi-user `pk_seed` birthday collision probability to $2^{-157.3}$, and eliminates extra `VK` hashing at verification start.
- **Literal standard BLAKE3 `keyed_hash(key, data || addr_le64)` (`t = 0`):** every internal hash appends an 8-byte little-endian address trailer (`DOM`, `PID = 0x67`, and layer/tree/leaf/chain/node coordinates) inside the single 64-byte BLAKE3 compression block (`8 B` for PRF pairs, `24 B` for `C_1` chains/leaves, `40 B` for `C_2` Merkle/fold nodes). Any compliant BLAKE3 implementation reproduces every internal call byte-for-byte with zero library modifications.
- **Universal `[7, 7, 8, 12]` hypertree (`H = 34`, `d = 4`) + `FORS 15 × 2^{10}` + standard checksummed `WOTS+` (`w = 4, L = 68`):**
  - Raising `H` from `31` to `34` drives FORS multi-user security to **`139.8` bits at $q_s = 10^9, U = 10^{15}$**, **`129.2` bits at `10×` overrun** ($10^{10}$ sigs), and **`99.3` bits at `100×` overrun** ($10^{11}$ sigs).
  - Lowering top-tree height from `16` (`65,536` leaves) to `12` (`4,096` leaves) speeds KeyGen by **`10×–11×`** across every CPU architecture (`3.9 ms` on Ryzen 7 9700X, `10.4 ms` on Apple M6, `~9.5 s` @ 100 MHz Cortex-M33) and shrinks the host cache `16×` to **`64 KiB`** (`4 KiB` Flash on `CompactSignet`).
  - Standard checksummed `WOTS+` (`64` base-4 message digits + `4` checksum digits = `68` chains, `0..=3` steps) removes all grinding loops completely — eliminating Sign tail-latency variance (`p99 ≈ mean`) and keeping `blincs-verify` strictly zero-table.
- **Interleaved `7,632 B` wire layout (`-2.9%` smaller than SLH-DSA-128s `7,856 B`):** `R (32) || ckpts[0..3] (64) || fors_sk (240) || fors_auth (2,400) || wots[0] (1,088) || ht_auth[0] (112) || ... || wots[3] (1,088) || ht_auth[3] (192)`. Every section is 16-byte aligned; host wide-SIMD verifies all 4 WOTS layers and FORS in lockstep across checkpoints, while `#![no_std]` `verify_streaming` checks each layer in a single forward pass with `~0.7 KiB` RAM and early per-layer rejection.

---

## 2. Why Host `blincs` Requires Both the OS CSPRNG and Persisted Local `Randomness` State

While the `BLINCS` protocol specification permits host signers to draw `opt_rand` and key-generation seeds directly from a platform CSPRNG alone, **`blincs` intentionally requires host (`std`) callers to combine both the OS CSPRNG (`getrandom(2)` / `getentropy(2)`) and a persisted, fast-key-erasure ratcheting local state file (`Randomness`)** on every key generation and signature.

### Defense-in-depth invariant

Mixing fresh OS CSPRNG bytes with a persisted, ratcheted local secret key guarantees full 256-bit unpredictability whenever **either** source works:

1. **If the OS CSPRNG fails silently** (returns predictable, low-entropy, or repeated output while reporting success), the persisted local key and its monotonic in-memory fast-key-erasure ratchet still provide independent 256-bit entropy for both `Signet::generate` and per-signature `opt_rand` draws.
2. **If the local state file is copied, rolled back, or leaked** (for example across a VM snapshot restore or stale backup), the fresh 32-byte OS CSPRNG read mixed into every call still keeps keys and signatures unique and unguessable.
3. **If the OS CSPRNG reports an error or short read**, `Randomness::draw` aborts immediately (Crash-Only) rather than silently falling back to local state alone.

### Why platform RNG failure is a recurring real-world hazard, not a hypothetical edge case

Relying solely on a platform RNG has repeatedly caused catastrophic, wide-scale real-world key compromise and financial loss:

- **Debian OpenSSL PRNG disaster (CVE-2008-0166, 2006–2008):** commenting out one entropy-mixing call reduced OpenSSL's entire keyspace on Debian and Ubuntu to `32,768` (`2^{15}`) possible keys per architecture for two years, exposing SSH, TLS, OpenVPN, and DNSSEC keys worldwide.
- **Android `SecureRandom` failure (CVE-2013-7372, 2013):** flaws in Android's OpenSSL-backed `SecureRandom` seeding produced colliding ECDSA nonces across wallet apps, causing immediate real-world theft of Bitcoin funds from users' phones.
- **Early-boot `/dev/urandom` entropy starvation (Heninger et al., *Mining Your Ps and Qs*, USENIX Security 2012; Lenstra et al., 2012):** headless Linux routers, VPN appliances, and embedded devices generated keys before kernel entropy pools initialized, yielding hundreds of thousands of factorable shared-prime RSA keys and colliding DSA/ECDSA keys across the public Internet.
- **VM snapshot rollback and cloud image cloning (Ristenpart & Yilek, NDSS 2010; Everspaugh et al., USENIX Security 2014):** restoring or cloning live virtual machines caused independent guest instances to emit identical OS CSPRNG output streams.
- **Hardware, firmware, and vendor RNG defects:** AMD Ryzen 3000 CPUs shipped a firmware bug (2019) in which `RDRAND` returned `0xFFFF_FFFF` with success status after suspend/resume; Juniper ScreenOS (CVE-2015-7755) shipped a compromised `Dual_EC_DRBG` parameter set; and Infineon's ROCA library bug (CVE-2017-15361) weakened millions of smartcards, TPMs, and hardware security tokens.

For bare-metal `#![no_std]` deployments (MCUs, HSMs, and enclaves without a host filesystem), `CompactSignet` accepts caller-supplied 32-byte `opt_rand` directly so embedded firmware can feed its hardware TRNG/RBG.

---

## 3. Security & Misuse-Resistance Practices in `blincs` and `blincs-verify`

1. **One standalone verifier shared by host and embedded builds (`crates/blincs-verify`):** `blincs` delegates all verification (`SignetId::verify`, `verify_with`, `verify_streaming`, and pre-release self-verification) to the `#![no_std]` `#![forbid(unsafe_code)]` `blincs-verify` crate. Having a single cryptographic verifier eliminates parity drift between signing self-checks, host verification, and embedded verification.
2. **Never expose raw `K_msg` in a streaming verifier API (`VerifySink`):** in `SignetId::verify_with` and `verify_streaming`, the verifier derives `K_msg` internally, constructs `Mode::Keyed(&K_msg)`, and hands the caller a byte sink (`VerifySink`, implementing `std::io::Write` under `std`). Callers push message bytes without ever touching `K_msg`, eliminating the risk of hashing unkeyed, passing the wrong BLAKE3 mode, or wrapping the `2^{64}`-byte length check.
3. **Low-RAM glitch hardening + full `(R, H_1)` fault coverage (`glitch-hardening` feature):**
   - Default in-memory signing (`Signet::imprint`, `CompactSignet::imprint_into`) runs full pre-release verification (`SignetId::verify_bytes`) against the raw `message`, catching faults during `H_msg` as well as tree/chain computation (streaming `Signet::imprint_with` verifies against the two-pass `K_salt`-authenticated digest `H_1`).
   - When `glitch-hardening` is enabled for physically exposed hardware, signing runs two independent passes (re-deriving `(R, H_1)` on pass 2 for in-memory signing) and compares their **32-byte BLAKE3 digests** in constant time behind `core::hint::black_box` barriers instead of holding a second `7,632 B` signature buffer — preserving full 256-bit fault-detection strength while saving **`7,600 B` of embedded stack RAM**.
   - **Crash-Only lifecycle:** `#![deny(unsafe_code)]` in `blincs` (only the audited OS CSPRNG syscall wrapper in `src/randomness.rs`), `#![forbid(unsafe_code)]` in `blincs-verify`, zero `Drop` implementations, zero `debug_assert!`s, and immediate panic on any OS RNG, cache-integrity (`h = 5`), glitch-pass, or self-verify failure. Production signers build with `panic = "abort"`.
4. **Non-short-circuiting branchless final equality (`Hash::eq`):** in-memory verification compares all four `16`-byte checkpoints (`ckpts[0..3]`) and the `32`-byte top-tree root (`root32`) in constant time via `blake3-servil-core`'s branchless `Hash::eq` combined with bitwise `&`.
5. **Two-pass `K_salt` streaming immutability (`Signet::imprint_with`):** pass 1 computes `R_1 = H_SALT(K_salt, M)` and byte length `len_1`; pass 2 simultaneously computes `H_1 = H_msg(K_msg, M)` and `R_2 = H_SALT(K_salt, M)` and rejects with `ImprintError::StreamChanged` if either the byte count or constant-time `R_1 == R_2` differs (enforcing `|M| < 2^{64}` with checked arithmetic).

---

## 4. Key Implementation Optimizations & General-Purpose Standard BLAKE3 SIMD Kernels

`blincs` is strictly single-threaded (`blake3-servil-core`, zero global worker pools) so callers control concurrency and CPU budgets explicitly. Every optimization below computes literal unmodified standard BLAKE3 `keyed_hash` (`t = 0`):

### Z3-proved standard `t = 0` BLAKE3 SIMD kernels (`blake3-servil-core`)

- **Direct-load `Packed<8>`, `Packed<24>`, `Packed<40>` (`hash_many` & `hash_many_trunc16`):** `avx512_packed{8,24,40}_x32` (`32`-lane interleaved on Zen 5, incl. `17..=31`-lane cold tails for `trunc16`), `avx512_packed{8,24,40}` (`16`-lane), `avx2_packed{8,24,40}` (`8`-lane), `neon_p11_packed{8,24,40}` (`11`-lane `8+3` NEON+scalar hybrid hitting `IPC 7.8` on Apple M4/M6), and `sme2_packed{8,24,40}` (`16`-lane pipelined ZA0 SME2). Eliminates per-block zero padding and accelerates `0x4`/`0x8` PRF pairs (`8 B`), `C_1` (`24 B`), and `C_2` Merkle/fold nodes (`40 B`).
- **Fused `chain24_addr8` (`compress_chains_24_addr8_trunc16`):** runs `steps` (`1, 2, 3`) iterations of `state = BLAKE3_keyed(P, state_16 || addr_le64)[0..16]; addr += 1` wholly inside vector registers with exact 64-bit carry across `u32::MAX` and hoisted Round-0 Column 3 (`32`-lane AVX-512 `x32`, `16`-lane AVX-512, `8`-lane AVX2, `11`-lane `8+3` NEON, `16`-lane SME2). Used for WOTS+ chains (`steps = 3` in KeyGen/Sign, `steps = 1/2/3` in Verify) and zero-copy `1`-step FORS leaves directly out of contiguous `0x4` secret pairs.

### Algorithmic & microarchitectural optimizations

- **On-core Verify (`on_this_core()`) vs bulk SME2 KeyGen/Sign:** `blincs-verify` dispatches via `TreeHasher::new(Mode::Keyed(pk_seed)).on_this_core()`, so Apple M4/M6 verifies on pure `NEON 8+3 p11` (`IPC 7.81–7.84`, zero `smstart` overhead) while host KeyGen/Sign uses bulk `16`-lane SME2.
- **Unified bucketed `C_1` + static unified `C_2` wave scheduler (`verify_slice_wide`):** buckets all 15 FORS leaves and all 272 WOTS+ chains across all 4 layers into 3 dense `chain24_addr8` calls (`steps = 1, 2, 3`), then runs all `C_2` folds (`4 × 67` WOTS `BinFold`, `15 × 10` FORS auth, `14` FORS `BinFold`, `33` HT auth nodes) in lockstep `Packed<40>` waves (`151 -> 83 -> 47 -> 31 -> 23 -> 19×5 -> 11 -> 8 -> 6 -> 5 -> 2`) reusing `c_out` to avoid extra stack zeroing.
- **Thread-local reusable signing scratch + `SPLIT_H = 5` L1D-hot FORS folding:** `fors_sign_host` folds `h = 1..=5` (`512 -> 256 -> 128 -> 64 -> 32`, exact multiples of `32/16/8`) per tree inside L1D and batches `h = 6..=10` (`240 -> 120 -> 60 -> 30 -> 15`) across all 15 trees; `WOTS_TILE = 32` (`2,176` chains = exact `68 × 32` / `136 × 16` / `272 × 8`) powers `build_top_cache` and subtrees L0/L1/L2, with reusable per-thread scratch eliminating per-Sign heap allocations.
- **Zero-copy `64 KiB` host `TopCache` (`h = 1..=11`) & `4 KiB` embedded Flash cache (`h = 5..=11`):** `TopCache` fits inside L2 (and L1 on Apple Silicon), built in place via `split_at_mut`, while `CompactSignet` keeps Flash storage at `4 KiB` (`256` slots) with fail-closed cache verification.

### Future protocol-compatible scaling hooks (zero wire change)

- **Single-core cross-key SIMD batch verification ([`servil-software-factory/blincs#26`](https://github.com/servil-software-factory/blincs/issues/26)):** static verification schedule with zero grinding/Octopus branches enables interleaving `N` independent signatures across distinct verifying keys.
- **Embarrassingly parallel multi-core KeyGen and Sign ([`servil-software-factory/blincs#27`](https://github.com/servil-software-factory/blincs/issues/27)):** layer-3 KeyGen (`128` tiles of 32 leaves) and Sign (`15` FORS trees + `L0`/`L1`/`L2` subtrees) decompose cleanly across caller-supplied worker pools.
