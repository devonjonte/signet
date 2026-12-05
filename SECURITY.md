# Security

## Status

> **Pre-1.0 — Experimental & Unsupported.** Signet (`signet 0.1.0`, implementing **BLINCS-128-0x5B** `BLINCS-BLAKE3-q1e12-128-hc16-f12-7-7-7-7-14`, `PID = 0x5B`) is under active development. Its wire format, key-derivation contexts, and APIs may change incompatibly before 1.0, there is no support commitment, and **no independent human cryptographic audit has been performed**. Do not rely on Signet / BLINCS-128-0x5B to protect high-value assets until independent review is complete.

## Reporting a vulnerability

Report suspected security vulnerabilities privately through GitHub's private vulnerability reporting for this repository, rather than opening a public issue. Include the exact git commit SHA, platform, and the smallest reproducing input or program.

## Security model and boundaries

Full mathematical and operational details are in [`SPEC.md`](SPEC.md) and [`DESIGN.md`](DESIGN.md). Key boundaries callers must uphold:

- **Per-key signing budget:** do not imprint more than $10^{12}$ things (1,000,000,000,000) with one signet. Signet does not enforce this limit across copies of a seed or across runs.
- **Application domain separation (`Context`):** always pass a distinct, protocol-specific `Context` (`<= 255` B label mapped via `BLAKE3_derive_key("BLINCS-ctx32-v1", ctx)`, or raw 32-byte `Context::from_ctx32`) for each message purpose so imprints from one protocol cannot verify in another under the same `SignetId`. Note that `Context::EMPTY` maps to `0^32` (`Context::from_ctx32(&[0u8; 32])`).
- **Repeatable streaming producer (`Signet::imprint_with`):** because BLINCS-128-0x5B hedges `R = H_SALT(K_salt; M)` over the message before computing `mu = H_MSG(K_1; M)`, `imprint_with` requires a repeatable `Fn(&mut Sink)` closure (preventing `&mut reader` capture and forgotten rewinds at compile time). Pass 1 computes `R = H_SALT(K_salt; M)`. Pass 2 feeds each chunk simultaneously into `H_MSG(K_1; M)` and a keyed re-check `H_SALT(K_salt; M)`, returning `Err(ImprintError::StreamChanged)` fail-closed if the bytes or length changed between passes (zero unkeyed hashing, zero extra I/O pass, no panic on external disk mutation; `BLINCS_SPEC.pdf` §5.4).
- **Physical glitch hardening (`glitch-hardening` feature):** by default, signing executes full pre-release `Verify`. For physically exposed deployments where voltage, clock, or laser glitch attacks are in scope (such as hardware signing devices or embedded signers), **enable the `glitch-hardening` Cargo feature** (off by default): it executes two independent signing passes and checks constant-time equality before pre-release `Verify`.
- **Signet generation & seed entropy:** use `Signet::generate(&rng)` for new signets (mixing persisted local randomness with OS `getrandom(2)`). `Signet::from_seed` expands a 32-byte master seed into `(S, pk_seed)` with no entropy test; never pass passwords or low-entropy strings.
- **Supported platforms:** Linux (`x86_64`, `aarch64`, `riscv64`) and macOS (`aarch64`) for the host `signet` crate, plus bare-metal `x86_64`, `aarch64`, `riscv64`, and Arm Cortex-M33/M55 (`thumbv8m.main-none-eabi{,hf}`) for the standalone `#![no_std]` `signet-verify` verifier crate. Unsupported targets (`wasm32`, `thumbv6m`, `thumbv7em`, Windows, etc.) are explicitly rejected at compile time.
- **State file placement & durability:** provision a dedicated private 32-byte regular file (`0600` on Unix) inside a private directory on a local filesystem whose ancestor directories are writable only by the signing user or system administrator.
- **Process forks and VM snapshots:** never reuse an inherited live `Randomness` handle across `fork()` or after restoring a live VM snapshot; re-initialize via `Randomness::initialize` in each child.
- **Memory retention (no zeroization):** `Signet` retains its 32-byte seed, derived `S`, and `256 KiB` cached layer-4 internal Merkle nodes; each signing or key-generation thread also retains a reusable `~508 KiB` heap scratch buffer (`TILE_SCRATCH`, which holds transient unrevealed FORS/Winternitz secrets from the most recent signing/keygen call on that thread) until the thread exits. Neither Signet nor `blake3-servil-core` wipes secret key memory on drop or return (preserving Signet's crash-only, zero-`Drop` contract). Verification never touches `TILE_SCRATCH` and uses only stack buffers with zero heap allocation (after one-time initialization of the public `~73.4 KiB` `HC16` binomial table).
- **Pass the original message or stream directly:** call `imprint`/`imprint_with` and `verify`/`verify_with` on the full message so the entire input is hashed under BLINCS-128-0x5B's per-signature keyed BLAKE3 `H_MSG(K_1; M)`.

## Timing and secret independence

In Signet's Rust code, every branch and memory index during signing and verification depends only on public inputs or values reconstructible from the message, context, and imprint (`R`, `K_v`, `mu`, `J`, `X`, FORS indices, Merkle paths, and Hypercube Winternitz digits). Secret values (`seed`, `S`, `K_salt`, `run_key`, `keygen_key`, `opt_rand`, and unrevealed FORS/Winternitz secrets) are only copied or hashed by `blake3-servil-core`, whose assembly kernels are proved branch- and address-independent of keys and inputs.

## Verifying checked-in vectors

Where this repository records digests, it records both SHA-256 and BLAKE3:

- `test_vectors/reference-imprint-1.bin` (`6,080` bytes, `ctx = b"BLINCS-BLAKE3-q1e12-128-hc16-f12-7-7-7-7-14 reference vector v1"`):
  - SHA-256: `812a23278a3ae0aff840c6d5af064e1acf5ec2858b0e8f0ce970e5bdaa90ae1d`
  - BLAKE3:  `4cf5447d5851240d61d13451f6747b10b0ae3959bca3472df0a9317d0c1ffb7a`
- `test_vectors/edge-vectors.json` (5 boundary vectors):
  - SHA-256: `b59b5fc3d055a962746bdf6240ffb3e738607c8a54fb7300ea92e7faeff8d06e`
  - BLAKE3:  `44393bd5fbd8fd4018b4d46d31869ccfcc0816dcb91f7233e53422af514c28c0`
- `test_vectors/blincs_0x5b_kat.json` (`BLINCS_SPEC.pdf` §6.2 end-to-end Vectors A, B, C):
  - SHA-256: `c8838e397d38473cd1da3cc3f471d1dc8518bf03b297614c256ab07c54f4f33e`
  - BLAKE3:  `0a3bc8f99c378152b000a258dcfbad5c6749c10f43de457355221861977ebb57`
