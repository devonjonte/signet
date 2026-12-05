# Security

## Status

> **Pre-1.0 — Experimental & Unsupported.** Signet (`signet 0.1.0`, implementing **BLINCS-160-0x5D** `BLINCS-BLAKE3-q40-192-hc16-f16-7-7-7-7-14`, `PID = 0x5D`) is under active development. Its wire format, key-derivation contexts, and APIs may change incompatibly before 1.0, there is no support commitment, and **no independent human cryptographic audit has been performed**. Do not rely on Signet / BLINCS-160-0x5D to protect high-value assets until independent review is complete.

## Reporting a vulnerability

Report suspected security vulnerabilities privately through GitHub's private vulnerability reporting for this repository, rather than opening a public issue. Include the exact git commit SHA, platform, and the smallest reproducing input or program.

## Security model and boundaries

Full mathematical and operational details are in [`SPEC.md`](SPEC.md) and [`DESIGN.md`](DESIGN.md). Key boundaries callers must uphold:

- **Per-key signing budget:** do not imprint more than $2^{40}$ things (1,099,511,627,776) with one signet. Signet does not enforce this limit across copies of a seed or across runs.
- **Application domain separation (`Context`):** always pass a distinct, protocol-specific `Context` (`<= 255` B label mapped via `BLAKE3_derive_key("BLINCS-ctx32-v1", ctx)`, or raw 32-byte `Context::from_ctx32`) for each message purpose so imprints from one protocol cannot verify in another under the same `SignetId`. Note that `Context::EMPTY` maps to `0^32` (`Context::from_ctx32(&[0u8; 32])`).
- **Repeatable streaming producer (`Signet::imprint_with`):** because BLINCS-160-0x5D hedges `R = H_SALT(K_salt; M)` over the message before computing `mu = H_MSG(K_1; M)`, `imprint_with` requires a repeatable `Fn(&mut Sink)` closure (preventing `&mut reader` capture and forgotten rewinds at compile time). Pass 1 computes `R = H_SALT(K_salt; M)`. Pass 2 feeds each chunk simultaneously into `H_MSG(K_1; M)` and a keyed re-check `H_SALT(K_salt; M)`, returning `Err(ImprintError::StreamChanged)` fail-closed if the bytes or length changed between passes (zero unkeyed hashing, zero extra I/O pass, no panic on external disk mutation; `BLINCS160_SPEC.pdf` §5.4).
- **Fault and glitch hardening (`glitch-hardening` feature):** by default, signing re-checks `KDF_SALT` and all released FORS / active WOTS `PRF_PAIR` secrets against transient DFA key-extraction faults (`+148` compressions = `+0.024%`) and executes full pre-release `Verify` (`+0.31%`). For physically exposed deployments where voltage, clock, or laser glitch attacks are in scope, **enable the `glitch-hardening` Cargo feature** (off by default): it executes two independent signing passes with a secret-keyed permuted Pass-2 traversal order and checks redundant constant-time equality before pre-release `Verify`.
- **Signet generation & seed entropy:** use `Signet::generate(&rng)` for new signets (mixing persisted local randomness with OS `getrandom(2)`). `Signet::from_seed` expands a 32-byte master seed into `(S, pk_seed)` with no entropy test; never pass passwords or low-entropy strings.
- **Supported platforms:** Linux (`x86_64`, `aarch64`, `riscv64`) and macOS (`aarch64`) for the host `signet` crate, plus freestanding `wasm32-unknown-unknown`, `thumbv7em-none-eabihf`, and host targets for the standalone `#![no_std]` `signet-verify` verifier crate.
- **State file placement & durability:** provision a dedicated private 32-byte regular file (`0600` on Unix) inside a private directory on a local filesystem whose ancestor directories are writable only by the signing user or system administrator.
- **Process forks and VM snapshots:** never reuse an inherited live `Randomness` handle across `fork()` or after restoring a live VM snapshot; re-initialize via `Randomness::initialize` in each child.
- **Memory retention (no zeroization):** `Signet` retains its 32-byte seed, derived `S`, and `384 KiB` (`393,192 B` payload) cached layer-4 internal Merkle nodes; each signing or key-generation thread also retains a reusable heap scratch buffer (`TILE_SCRATCH`, which holds transient unrevealed FORS/Winternitz secrets from the most recent signing/keygen call on that thread) until the thread exits. Neither Signet nor `blake3-servil-core` wipes secret key memory on drop or return (preserving Signet's crash-only, zero-`Drop` contract). Verification never touches `TILE_SCRATCH` and uses only stack buffers with zero heap allocation (after one-time initialization of the public tiered `HC16` binomial table).
- **Pass the original message or stream directly:** call `imprint`/`imprint_with` and `verify`/`verify_with` on the full message so the entire input is hashed under BLINCS-160-0x5D's per-signature keyed BLAKE3 `H_MSG(K_1; M)`.

## Timing and secret independence

In Signet's Rust code, every branch and memory index during signing and verification depends only on public inputs or values reconstructible from the message, context, and imprint (`R`, `mu`, `X`, `J`, FORS indices, Merkle paths, and Hypercube Winternitz digits). Secret values (`seed`, `S`, `K_salt`, `run_key`, `keygen_key`, `opt_rand`, and unrevealed FORS/Winternitz secrets) are only copied or hashed by `blake3-servil-core`, whose assembly kernels are proved branch- and address-independent of keys and inputs.

## Verifying checked-in vectors

Where this repository records digests, it records both SHA-256 and BLAKE3:

- `test_vectors/reference-imprint-1.bin` (`12,272` bytes, `ctx = b"BLINCS-BLAKE3-q40-192-hc16-f16-7-7-7-7-14 reference vector v1"`):
  - SHA-256: `c7379b1564088439382dcd4c190ffed5e90b6844b34186244ee4333bfc5a94f8`
  - BLAKE3:  `954122b0e1b3e61fdf40de00aa6879b39a3dfbf15824fe4902d5543afe9c6db4`
- `test_vectors/edge-vectors.json` (5 boundary vectors):
  - SHA-256: `d211671e0d0758e12ddc3b2c886e85ec818192e65b6aa9a18901af5fe24e52ce`
  - BLAKE3:  `107f1e1da3a83d48ea3b8bebe44f8d9f30101c941f80f25521746bb081fcfb8e`
- `test_vectors/blincs160_0x5d_kat.json` (`BLINCS160_SPEC.pdf` `v2026.12`, `PID = 0x5D` §6.2 end-to-end Vectors A, B, C):
  - SHA-256: `7f1fe633bf0dbe63428b9e37898f7ea1da7cc446a1e92ed48f967efc83c61053`
  - BLAKE3:  `8a55af74a9352d11c1c51c129de1b15bc90ca346d75df6f7b7b5ff9297f2fe85`
