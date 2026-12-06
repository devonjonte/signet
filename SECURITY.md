# Security

## Status

> **Pre-1.0 — Experimental & Unsupported.** Signet (`signet 0.1.0`, implementing **BLINCS-128**, suite `BLINCS-BLAKE3-q1e10-128-hc8-f16a10-soa-t3-7-7-7-14`, `PID = 0x5F`) is under active development. Wire formats, context strings, and APIs may change incompatibly before 1.0, there is no support commitment, and **no independent human cryptographic audit has been performed**. Do not rely on Signet to protect high-value assets until independent review is complete.

## Reporting a vulnerability

Report suspected security vulnerabilities privately through GitHub's private vulnerability reporting for this repository, rather than opening a public issue. Include the exact git commit SHA, platform, and the smallest reproducing input or program.

## Operational security boundaries

Callers and operators must uphold the following boundaries (see [`SPEC.md`](SPEC.md) and [`DESIGN.md`](DESIGN.md) for protocol and cryptographic details):

- **Authenticate the verifying key (`SignetId`):** receiving a `SignetId` alongside a message does not identify the sender. Always verify against an expected `SignetId` obtained from a pinned configuration or authenticated channel.
- **Per-key signing budget ($10^{10}$ signatures):** keep aggregate signing across all copies and replicas of one signing key below 10 billion ($10^{10}$) signatures (every signing call, including retries, counts). Signet does not count signatures. For most deployments, bound **aggregate signing rate × key lifespan** (for example, $\le 100$ signatures/second stays below $10^{10}$ for over 3 years with no distributed counters). Unlike stateful schemes where a single counter rollback causes immediate forgery, BLINCS-128 (`PID = 0x5F`) degrades gradually if accidentally exceeded: `137.5` bits classical FORS security at $10^{10}$, `128.0` bits at $3.04 \times 10^{10}$, $\ge 96$ bits through $3.65 \times 10^{11}$, and $\ge 80$ bits through $9.01 \times 10^{11}$.
- **Application domain separation (`Context`):** pass a distinct, protocol-specific `Context` label (`0..=255` bytes via `Context::new`, or a raw 32-byte value via `Context::from_ctx32`) for every message purpose so signatures from one protocol cannot verify in another under the same `SignetId`.
- **Randomness and OS RNG failure:**
  - Host `Signet::imprint` / `imprint_with` draw 32 fresh bytes from the OS CSPRNG (`getrandom(2)` / `getentropy`) on every call and mix them into a fast-key-erasure ratcheting key seeded from the local state file (overwriting the in-memory key on every draw so a later memory capture cannot recover randomness from past signatures). If the OS CSPRNG fails, signing panics immediately rather than producing a signature with weak or fixed randomness.
  - `#![no_std]` `CompactSignet` callers must supply 32 fresh bytes from a 256-bit-strength hardware TRNG/RBG on every production signing call and abort on any RNG error.
  - Provision the `Randomness` state file as a dedicated private 32-byte regular file (`0600` on Unix) inside a private directory on a local filesystem whose ancestor directories are writable only by the signing user or system administrator. Re-initialize `Randomness::initialize` in child processes after `fork()` or after restoring a live VM snapshot.
- **Key generation & seed entropy:** create new keys with `Signet::generate(&rng)`. `Signet::from_seed` expands any 32-byte seed directly with no entropy check; never derive seeds from passwords or low-entropy strings.
- **Repeatable streaming producer (`Signet::imprint_with`):** signing reads the message twice (first to randomize, second to hash) and returns `Err(ImprintError::StreamChanged)` if the bytes or length differ between passes. Always pass the original message or stream directly to `imprint`/`imprint_with` and `verify`/`verify_with` rather than pre-hashing it yourself.
- **Physical glitch hardening (`glitch-hardening` feature):** default signing runs full pre-release verification before returning a signature. On physically exposed hardware where voltage, clock, or laser glitch attacks are in scope, enable the **`glitch-hardening`** Cargo feature (off by default) to run two independent signing passes and compare them in constant time before self-verification.
- **Memory retention:** secret key material (`seed`, derived secret key, 258 KiB layer-3 vEB cache, and per-thread signing scratch) is **not** zeroized on drop or return; it remains in process memory until the thread or process exits. Verification never touches signing scratch and allocates no heap memory after one-time initialization of its ~44.3 KiB public lookup table.
- **Supported platforms:** Linux (`x86_64`, `aarch64`, `riscv64`) and macOS (`aarch64`) for host `std` builds, plus bare-metal `x86_64`, `aarch64`, `riscv64`, and Arm Cortex-M33/M55 (`thumbv8m.main-none-eabi{,hf}`) for `#![no_std]` `CompactSignet` and `crates/signet-verify`. Unsupported targets are rejected at compile time.

## Timing and secret independence

In Signet's Rust code, branches and memory indices during signing and verification depend only on public inputs or values reconstructible from the message, context, and signature. Secret material is only copied or hashed by `blake3-servil-core`, whose assembly kernels are formally proved branch- and address-independent of keys and inputs. Constant-time digest comparison uses `blake3-servil-core`'s branchless `Hash::eq`.

## Verifying checked-in vectors

Where this repository records digests, it records both SHA-256 and BLAKE3:

- `test_vectors/reference-imprint-1.bin` (`6,480` bytes, `ctx = b"BLINCS-BLAKE3-q1e10-128-hc8-f16a10-soa-t3-7-7-7-14 reference vector v1"`):
  - SHA-256: `d8b239d3b176df7d1c3cde760558500fa805abff4791a97fb19212d0b853204a`
  - BLAKE3:  `4d913882bafd11820f32a7fc04e237fcdb082ce792c3b7a58de3d17b6b8bd096`
- `test_vectors/edge-vectors.json` (5 boundary vectors):
  - SHA-256: `7f09ffbcbe061acb3b1810cf5ae0b63a76afaaff367134ec637676cae9668370`
  - BLAKE3:  `2dd3bb3a72d5dfbcb41d4b51dff2d1477167891a7914af73c93051b1ad1088ab`
- `test_vectors/blincs_0x5f_kat.json` (Section 6.1/6.2/6.3 domain, Winternitz & end-to-end Vectors A, B, C):
  - SHA-256: `05b0c86c21732a693450b8cf2bba05731bc4e7e7ea9a2a46afe37d0cf4d03c93`
  - BLAKE3:  `766a2d02c54384a1b024c5d1d933361e4e02bf63d7cff5463e1b4d98259cc1a7`
