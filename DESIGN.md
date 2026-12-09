# BLINCS-128 (`PID = 0x63`) Design, Security Practices & Optimization Guide

This document explains the architectural rationale, security-engineering practices, and primary optimizations in **`blincs`** and **`blincs-verify`** (`BLINCS-128`, `PID = 0x63`, tracked in [`servil-software-factory/blincs#22`](https://github.com/servil-software-factory/blincs/issues/22)). For the normative byte-level specification, see [`SPEC.md`](SPEC.md); for measured performance across 7 real hosts, see [`BENCHMARKS.md`](BENCHMARKS.md).

---

## 1. Security Target and Standard BLAKE3 Primitives

BLINCS-128 (`0x63`) targets $\ge 128$-bit exact-rational EU-CMA/SUF-CMA security at **$q_s = 10^9$ signatures across $U = 10^{15}$ concurrent users** (`130.77` bits at $U = 10^{15}$, `133.07` bits at $U = 2^{40}$, `141.77` bits at $U = 1$) **plus graceful overrun margins** (`116.4` bits at `10×` overrun $10^{10}$ sigs, `76.8` bits at `100×` overrun $10^{11}$ sigs — superseding `0x60` and `0x62`) while keeping every tree, chain, PRF, and grinding call inside a **single 64-byte BLAKE3 compression** that is bit-exact with standard BLAKE3 keyed XOF at byte seek $64 \cdot t$:

- **32-byte `vk = K_V` with `24 B` `pk_seed` carried in the signature:** keeping `SignetId` at `32` bytes (`vk = K_V = 0x1 K_V(P; root)`) while carrying a `24`-byte `pk_seed` drops $U = 10^{15}$ multi-user `pk_seed` birthday collision probability from $2^{-29.3}$ to $2^{-93.3}$, removes the start-of-verify `K_V` compression (`0` net extra verifier compressions), and preserves instant `SignetId::from_bytes`.
- **Standard BLAKE3 keyed XOF counter-tweak (`t < 2^{58}`) + 64-byte XOF secret PRF:** encoding the 4-bit domain (`0x1..=0xD`), 8-bit `PID = 0x63`, and all tree/leaf/chain/grinding coordinates directly into the 64-bit BLAKE3 block counter `t` (with `bits [63:58] = 0`, so `64 * t < 2^{64}`) eliminates 16-byte in-block ADRS headers completely. Secret PRF domains `0x4 FORS_PRF` and `0x8 WOTS_PRF` consume the full **64-byte XOF block (`4 × 16 B` secrets/compression)**, halving PRF work across every platform.
- **Zero-table `WOTS+C` (`w = 4, L = 64, σ = 72`) with normative smallest `ctr_w < 2^{21}`:** base-4 digits (`0..=3`, max `3` steps per chain) require zero lookup tables (`0 B` ROM/RAM), branchless `popcnt` digit summation, and exact constant sum `σ = 72` ($E[\text{tries}] = 829.24$, cutting grinding variance so Sign tail latency stays tight) across all `3` hypertree layers (`[7, 8, 16]`, total `H = 31`).
- **Pure FORS (`16 × 2^{10}`, `gf = 8`) + unconditional 4-ary 64-byte folding (`WOTS_OTK`, `H_COMMIT`):** pure binary FORS (`16 × 2^{10}`) avoids variable-count Octopus collision branches, keeps signatures compact at `6,520 B`, raises nominal $U = 10^{15}$ security to `130.77` bits (`76.8` bits at `100×` overrun), and keeps arithmetic/boolean ZK verification circuits (`BitZ`/`BEEP`) static (`498` BLAKE3 calls, zero tables, zero branch variance). `WOTS_OTK` folds `64 -> 16 -> 4 -> 1` in `21` compressions, and `H_COMMIT` folds `16 -> 4 -> 1` in `5` compressions.
- **Checkpointed wave-major wire layout (`6,520 B`, `[20×7, 19×1, 16×2]`):** splitting `L2` (`h = 16`) into `8 + 8` (`top_mid`) packs all 191 Merkle siblings into 10 forward-streaming waves (`7 × 20`, `1 × 19`, `2 × 16`) with zero padding bytes and zero verifier heap allocation.

---

## 2. Why Host `blincs` Requires Both the OS CSPRNG and Persisted Local `Randomness` State

While the BLINCS-128 protocol specification permits host signers to draw `opt_rand` and key-generation seeds directly from a platform CSPRNG alone, **`blincs` intentionally requires host (`std`) callers to combine both the OS CSPRNG (`getrandom(2)` / `getentropy(2)`) and a persisted, fast-key-erasure ratcheting local state file (`Randomness`)** on every key generation and signature.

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

For bare-metal `#![no_std]` deployments (MCUs, HSMs, and enclaves without a host filesystem), `CompactSignet` accepts caller-supplied 32-byte `opt_rand` directly so embedded firmware can feed its hardware TRNG/RBG according to Operational Requirement R2.

---

## 3. Security & Misuse-Resistance Practices in `blincs` and `blincs-verify`

Future implementers in other languages can adopt these practices directly from our codebase:

1. **One standalone verifier shared by host and embedded builds (`crates/blincs-verify`):** `blincs` delegates all verification (`SignetId::verify`, `verify_with`, `verify_streaming`, and pre-release self-verification) to the `#![no_std]` `#![forbid(unsafe_code)]` `blincs-verify` crate. Having a single cryptographic verifier eliminates parity drift between signing self-checks, host verification, and embedded verification.
2. **Never expose raw `K_1` in a streaming verifier API (`VerifySink`):** in `SignetId::verify_with` and `verify_streaming`, the verifier constructs `Mode::Keyed(&K_1)` internally and hands the caller a byte sink (`VerifySink`, implementing `std::io::Write` under `std`). Callers push message bytes without ever touching `K_1`, eliminating the risk of hashing unkeyed, passing the wrong BLAKE3 mode, or wrapping the `2^{64}`-byte length check.
3. **Reject out-of-range `ctr_w >= 2^{21}` before hashing the message (DoS hardening):** `verify_bytes`, `verify_with`, and `verify_streaming` validate `ctr_w[0..3] < 2^{21}` directly from the `136`-byte header before deriving `K_1` or consuming a single byte of `M`, rejecting malformed headers on multi-megabyte messages in zero BLAKE3 compressions. Note that fail-fast rejection (`ctr_w >= 2^{21}`, `g_f != 0`, `sum(d) != 72`) may return after reading `136 B` or `392 B`, so framed-transport callers should drain or close the stream on error.
4. **Low-RAM glitch hardening + full `(R, mu)` fault coverage (`glitch-hardening` feature):**
   - Default in-memory signing (`Signet::imprint`, `CompactSignet::imprint_into`) runs full pre-release verification (`SignetId::verify_bytes`) against the raw `message`, catching faults during `H_MSG` as well as tree/chain computation (streaming `Signet::imprint_with` verifies against the two-pass `K_salt`-authenticated digest `mu`).
   - When `glitch-hardening` is enabled for physically exposed hardware, signing runs two independent passes (re-deriving `(R, mu)` on pass 2 for in-memory signing) and compares their **32-byte BLAKE3 digests** in constant time behind `core::hint::black_box` barriers instead of holding a second `6,520 B` signature buffer — preserving full 256-bit fault-detection strength while saving **`6,488 B` of embedded stack RAM**.
   - **Crash-Only lifecycle:** `#![deny(unsafe_code)]` in `blincs` (only the audited OS CSPRNG syscall wrapper in `src/randomness.rs`), `#![forbid(unsafe_code)]` in `blincs-verify`, zero `Drop` implementations, zero `debug_assert!`s, and immediate panic on any OS RNG, cache-integrity (`h = 7`), glitch-pass, or self-verify failure. Production signers build with `panic = "abort"`.
5. **Non-short-circuiting branchless final equality (`Hash::eq`):** the final check compares all four `16`-byte checkpoints (`ckpt[0..3]`) and the `32`-byte verifying key (`K_V == vk`) in constant time via `blake3-servil-core`'s branchless `Hash::eq` combined with bitwise `&`.
6. **Two-pass `K_salt` streaming immutability (`Signet::imprint_with`):** pass 1 computes `R_1 = H_SALT(K_salt, M)` and byte length `len_1`; pass 2 simultaneously computes `mu = H_MSG(K_1, M)` and `R_2 = H_SALT(K_salt, M)` and rejects with `ImprintError::StreamChanged` if either the byte count or constant-time `R_1 == R_2` differs (enforcing `|M| < 2^{64}` with checked arithmetic).

---

## 4. Key Implementation Optimizations & Future Scaling Hooks

`blincs` is strictly single-threaded (`blake3-servil-core`, zero global worker pools) so callers control concurrency and CPU budgets explicitly. Every optimization below preserves bit-exact standard BLAKE3 outputs:

### Dominant hot spots & general-purpose BLAKE3 SIMD kernels

Profiling KeyGen and Sign reveals two dominant operations that `blake3-servil-core` accelerates with Z3-proved general-purpose counter-tweak kernels (landed in [`servil-software-factory/BLAKE3#654`](https://github.com/servil-software-factory/BLAKE3/pull/654)):

- **`0x9 WOTS_CHAIN` (`~80%` of KeyGen):** 3-step fixed-length 16-byte hash chains over contiguous strided arrays (`compress_chains_16_strided`), executing `16` lanes on AVX-512/SME2, `8+1` GPR-hybrid lanes on AVX2, and `11` lanes (`8` NEON + `3` scalar) on AArch64 NEON.
- **`0x4 FORS_PRF` and `0x8 WOTS_PRF` (`~10%` of KeyGen/Sign):** empty-input (`|B| = 0`) sequential 64-byte XOF calls (`xof_many_zero_on`). Because message words `m[0..15] == 0` and only the counter changes across lanes, Round 0 Columns 1–3 are identical across every lane and hoisted out of the SIMD loop (running up to `32` wide on AVX-512, `16` on SME2, `8` on AVX2, and `11` on NEON).

### Pure-Rust algorithmic & microarchitectural optimizations

- **Zero-table SWAR 4-`POPCNT` WOTS+C digit-sum check (`src/coding.rs`, `blincs-verify`):** each `16`-byte `H_WOTS` digest encodes `64` base-4 digits (`0..=3`) as two `u64` words `(lo, hi)`. Because each 2-bit pair `(b_hi, b_lo)` contributes `2*b_hi + b_lo`, the sum of all 64 digits equals:
  ```text
  popcnt(lo) + popcnt(hi) + popcnt(lo & 0xAAAA_AAAA_AAAA_AAAA) + popcnt(hi & 0xAAAA_AAAA_AAAA_AAAA)
  ```
  Evaluating `sum == 72` in four `POPCNT` instructions rejects `828 / 829` WOTS grinding candidates immediately without unpacking a single digit, and accelerates verification as well.
- **Fused 3-layer zero-copy ping-pong WOTS verification (host) vs 16-chain streaming (Cortex-M):**
  - On host targets, all three WOTS layers (`3 × 64 = 192` chains) are bucketed by remaining step count (`d = 3, 2, 1`) across two ping-pong buffers (`w_a`, `w_b`) with zero chain `memcpy`, advancing every `d = 3` chain across all 3 layers in one SIMD wave, then `d >= 2`, then `d >= 1`, followed by a fused `48 -> 12 -> 3` `WOTS_OTK` fold and `[20×7, 19×1, 16×2]` lockstep Merkle waves.
  - On 32-bit ARM microcontrollers (Cortex-M33 / M55), `blincs-verify::verify_streaming` processes each WOTS layer in `16`-chain (`256 B` = 4 `WOTS_OTK` quad) chunks and reads Merkle siblings one wave (`<= 320 B`) at a time, holding `0 B` of signature buffer and keeping peak verifier stack at `~3.2 KiB`.
- **Silicon-tuned cache tiling & zero-copy `1.0 MiB` `h = 1..=16` host cache:**
  - `Signet` caches internal layer-2 nodes `h = 1..=16` (`65,536` nodes = `1.0 MiB`), staying L2-resident on Apple Silicon and Zen 5 while halving memory vs a `2.0 MiB` leaf cache. `build_top_cache` folds each level directly in place via `split_at_mut` with zero extra allocations; on Sign, `L2` recomputes only the active leaf and its `h = 0` sibling in one contiguous 128-secret XOF call (`+0.18%` total compressions).
  - KeyGen tiles layer-2 leaf generation at `HOST_KG_TILE = 64` leaves (`64 KiB` working set) on macOS (fitting inside Apple M-series P-core L1D alongside SME2 ZA tiles) and `256` leaves (`256 KiB`) on Linux (amortizing 32-wide AVX-512 waves inside L2).
  - FORS signing uses single-wave `16`-tree execution on macOS (amortizing SME2 streaming-mode entry/exit across all `16,384` leaves inside large Apple L2 caches) and `8`-tree L2-hot tiling on Linux (with unified cross-tile `h = 9, 10` folds). Dynamic `L0 (128)` and `L1 (256)` trees run in lockstep across their shared bottom layers and fuse their top 4 Merkle levels (`16 -> 8 -> 4 -> 2`) to eliminate narrow 1-lane tails.
  - `#![no_std]` `CompactSignet` stores `h = 7..=16` (`1,024` slots = `16 KiB` external Flash cache) and streams FORS in exact 4-leaf (= 1 `64 B` XOF block) mini-batches aligned with Cortex-M55 Helium MVE.

### Future protocol-compatible scaling hooks (zero wire change)

Two higher-level optimizations are architecturally straightforward without changing the locked `0x63` wire format and are tracked as future issues:

- **Single-core cross-key SIMD batch verification ([`servil-software-factory/blincs#26`](https://github.com/servil-software-factory/blincs/issues/26)):** because `0x63` verification executes a static 498-compression schedule with no variable-length Octopus branches, `N` independent signatures — even under **distinct verifying keys (`SignetId`)** — can execute their FORS leaf hashes, WOTS chains, and Merkle waves interleaved across 16-lane AVX-512/SME2 or 8-lane AVX2 registers via per-lane-CV kernels.
- **Embarrassingly parallel multi-core KeyGen and Sign ([`servil-software-factory/blincs#27`](https://github.com/servil-software-factory/blincs/issues/27)):** layer-2 KeyGen decomposes into `256`–`1,024` independent tiles (`256` or `64` leaves each), and Sign decomposes into independent `L0`, `L1`, and `16` FORS subtrees that scale near-linearly across cores under an optional caller-supplied thread pool.
