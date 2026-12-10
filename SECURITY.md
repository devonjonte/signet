# Security

## Status

> **Pre-1.0 — Experimental & Unsupported.** `blincs` (`0.1.0`, implementing **`BLINCS`** = `SLINCS-128[BLAKE3]`, `PID = 0x67`, frozen commit `93f0411`, tracked in [`servil-software-factory/blincs#28`](https://github.com/servil-software-factory/blincs/issues/28)) is under active development. APIs may still change before 1.0, there is no support commitment, and **no independent human cryptographic audit has been completed**. Do not rely on `blincs` to protect high-value assets until independent review is complete.

## Reporting a vulnerability

Report suspected security vulnerabilities privately through GitHub's private vulnerability reporting for this repository rather than opening a public issue. Include the exact git commit SHA, platform, and the smallest reproducing input or program.

## Operational security boundaries

Callers and operators must uphold the following boundaries (see [`SPEC.md`](SPEC.md) and [`DESIGN.md`](DESIGN.md) for protocol and cryptographic details):

- **Authenticate the verifying key (`SignetId`, 64 B):** receiving a `SignetId` (`P || root32`) alongside a message does not identify the sender. Always verify against an expected `SignetId` obtained from a pinned configuration or authenticated channel.
- **Per-key signing budget ($q_s = 10^9$ signatures across $U = 10^{15}$ users at $\ge 128$-bit standard-model CR-free security):** keep aggregate signing across all copies and replicas of one signing key within the target security budget (every signing call, including retries, counts; `blincs` does not count signatures). For most deployments, bound **aggregate signing rate × key lifespan**. Unlike stateful schemes where a single counter rollback causes immediate forgery, `BLINCS` degrades gradually if exceeded: exact Poissonized FORS margin **`139.8` bits at $q_s = 10^9, U = 10^{15}$**, **`129.2` bits at `10×` overrun** ($10^{10}$ signatures), **`99.3` bits at `100×` overrun** ($10^{11}$ signatures), with zero `CR` term (only `PRF`, `DM-DSPR`, `PRE`, `SPRE`, `ITSR` on literal unmodified BLAKE3 `keyed_hash`) and `32 B` `pk_seed` multi-user birthday probability $2^{-157.3}$ at $U = 10^{15}$.
- **Randomness and OS RNG failure:**
  - Host `Signet::imprint` / `imprint_with` draw 32 fresh bytes from the OS CSPRNG (`getrandom(2)` on Linux, `getentropy(2)` on macOS) on every call and mix them into a fast-key-erasure ratcheting key seeded from the local state file (overwriting the in-memory key on every draw so a later memory capture cannot recover randomness from past signatures). If the OS CSPRNG fails, signing panics immediately rather than producing a signature with weak or fixed randomness.
  - `#![no_std]` `CompactSignet` callers must supply 32 fresh bytes from a 256-bit-strength hardware TRNG/RBG on every production signing call and abort on any RNG error.
  - Provision the `Randomness` state file as a dedicated private 32-byte regular file (`0600` on Unix) inside a private directory on a local filesystem whose ancestor directories are writable only by the signing user or system administrator. Re-initialize `Randomness::initialize` in child processes after `fork()` or after restoring a live VM snapshot.
- **Key generation & independent 64-byte seed (`sk_seed || pk_seed`):** create new keys with `Signet::generate(&rng)`. `Signet::from_seed` consumes an explicit 64-byte seed `(sk_seed, pk_seed)` directly with no entropy check; never derive seeds from passwords or low-entropy strings.
- **Repeatable streaming producer (`Signet::imprint_with`):** signing reads the message twice (first to randomize, second to hash) and returns `Err(ImprintError::StreamChanged)` if the bytes or length differ between passes. Always pass the original message or stream directly to `imprint`/`imprint_with` and `verify`/`verify_with` rather than pre-hashing it yourself.
- **Physical glitch hardening (`glitch-hardening` feature) & Crash-Only fail-stop:** default in-memory signing (`Signet::imprint`, `CompactSignet::imprint_into`) runs full pre-release verification (`SignetId::verify_bytes`) against the raw `message`, and streaming signing (`Signet::imprint_with`) verifies against the two-pass `K_salt`-authenticated digest `H_1`, panicking immediately on any self-verify, cache-integrity, or OS CSPRNG failure. On physically exposed hardware where voltage, clock, or laser glitch attacks are in scope, enable the **`glitch-hardening`** Cargo feature (off by default) to run two independent signing passes (re-deriving `(R, H_1)` on pass 2 for in-memory signing) and compare their 256-bit BLAKE3 digests in constant time (behind `core::hint::black_box` barriers, saving `7,600 B` of embedded stack RAM vs holding two full signature buffers) before pre-release verification. `blincs` relies on a **Crash-Only Software** contract: build production signers with `panic = "abort"` and never wrap signing calls in `std::panic::catch_unwind` (or `AssertUnwindSafe`) to continue executing or inspect caller-supplied buffers such as `CompactSignet::imprint_into`'s `out` after a panic.
- **Memory retention:** secret key material (`sk_seed`, derived `SecretKey`, `64 KiB` layer-3 `TopCache`, and per-thread signing scratch) is **not** zeroized on drop or return; it remains in process memory until the thread or process exits. Verification never touches signing scratch and performs zero heap allocations.
- **Supported platforms:** Linux (`x86_64`, `aarch64`, `riscv64`) and macOS (`aarch64`) for host `std` builds, plus bare-metal `x86_64`, `aarch64`, `riscv64`, and Arm Cortex-M33/M55 (`thumbv8m.main-none-eabi{,hf}`) for `#![no_std]` `CompactSignet` and `crates/blincs-verify`.

## Timing and secret independence

In `blincs` and `blincs-verify` Rust code, branches and memory indices during signing and verification depend only on public inputs or values reconstructible from the message and signature (standard checksummed WOTS+ digits `d_c` with zero grinding loops). Secret material is only copied or hashed by `blake3-servil-core`, whose assembly kernels are Z3-proved branch- and address-independent of keys and inputs. Constant-time digest comparison uses `blake3-servil-core`'s branchless `Hash::eq`.

## Verifying checked-in vectors

Where this repository records digests, it records both SHA-256 and BLAKE3:

- `test_vectors/blincs_0x67_kat.json` (`PID = 0x67`, `7,632`-byte imprints across 5-way Rust/Python/C11 parity):
  - SHA-256: `b2528aaeb25925914393e03e06a376da21533a7bea757d41e4b2508587492993`
  - BLAKE3:  `a18b3dce541f42317e707cb49c6160aa7bd013d7d4ba3a67956a250ec7cb5358`
