# Security

## Status

> **Pre-1.0 — Experimental & Unsupported.** Signet (`signet 0.1.0`, implementing **BLINCS-144** `BLINCS-BLAKE3-q40-160-w32-7-7-7-7-14`, `PID = 0x57`) is under active development. Its wire format, key-derivation contexts, and APIs may change incompatibly before 1.0, there is no support commitment, and **no independent human cryptographic audit has been performed**. Do not rely on Signet / BLINCS-144 to protect high-value assets until independent review is complete.

## Reporting a vulnerability

Report suspected security vulnerabilities privately through GitHub's private vulnerability reporting for this repository, rather than opening a public issue. Include the exact git commit SHA, platform, and the smallest reproducing input or program.

## Security model and boundaries

Full mathematical and operational details are in [`SPEC.md`](SPEC.md) and [`DESIGN.md`](DESIGN.md). Key boundaries callers must uphold:

- **Per-key signing budget:** do not imprint more than $2^{40}$ things (1,099,511,627,776) with one signet. Signet does not enforce this limit across copies of a seed or across runs.
- **Application domain separation (`Context`):** always pass a distinct, protocol-specific `Context` (`<= 255` B label mapped via `BLAKE3_derive_key("BLINCS-ctx32-v1", ctx)`, or raw 32-byte `Context::from_ctx32`) for each message purpose so imprints from one protocol cannot verify in another under the same `SignetId`. Note that `Context::EMPTY` maps to `0^32` (`Context::from_ctx32(&[0u8; 32])`).
- **Repeatable streaming producer (`Signet::imprint_with`):** because BLINCS-144 hedges `R = H_SALT(K_salt; M)` over the message before computing `mu = H_MSG(K_1; M)`, `imprint_with` invokes the producer closure twice and compares both byte lengths and an independent per-pass BLAKE3 digest, panicking fail-closed if the producer emits different bytes across passes (`BLINCS144_SPEC.pdf` §5.4).
- **Signet generation & seed entropy:** use `Signet::generate(&rng)` for new signets (mixing persisted local randomness with OS `getrandom(2)`). `Signet::from_seed` expands a 32-byte master seed into `(S, pk_seed)` with no entropy test; never pass passwords or low-entropy strings.
- **Supported platforms:** Linux (`x86_64`, `aarch64`) and macOS (`x86_64`, `aarch64`) for the host `signet` crate, plus freestanding `wasm32-unknown-unknown` (and host targets) for the standalone `#![no_std]` `signet-verify` verifier crate.
- **State file placement & durability:** provision a dedicated private 32-byte regular file (`0600` on Unix) inside a private directory on a local filesystem whose ancestor directories are writable only by the signing user or system administrator.
- **Process forks and VM snapshots:** never reuse an inherited live `Randomness` handle across `fork()` or after restoring a live VM snapshot; re-initialize via `Randomness::initialize` in each child.
- **Memory retention (no zeroization):** `Signet` retains its 32-byte seed, derived `S`, and `320 KiB` cached layer-4 internal Merkle nodes; neither Signet nor `blake3-servil-core` wipes secret key memory on drop or return (preserving Signet's crash-only, zero-`Drop` contract). Verification uses only stack buffers with zero heap allocation.
- **Pass the original message or stream directly:** call `imprint`/`imprint_with` and `verify`/`verify_with` on the full message so the entire input is hashed under BLINCS-144's per-signature keyed BLAKE3 `H_MSG(K_1; M)`.

## Timing and secret independence

In Signet's Rust code, every branch and memory index during signing and verification depends only on public inputs or values reconstructible from the message, context, and imprint (`R`, `K_J`, `mu`, `J`, `X`, FORS indices, Merkle paths, and Winternitz digits). Secret values (`seed`, `S`, `K_salt`, `run_key`, `keygen_key`, `opt_rand`, and unrevealed FORS/Winternitz secrets) are only copied or hashed by `blake3-servil-core`, whose assembly kernels are proved branch- and address-independent of keys and inputs.

## Verifying checked-in vectors

Where this repository records digests, it records both SHA-256 and BLAKE3:

- `test_vectors/reference-imprint-1.bin` (`8,712` bytes, `ctx = b"BLINCS-BLAKE3-q40-160-w32-7-7-7-7-14 reference vector v1"`):
  - SHA-256: `b4a8ce0f847d7f728456dc0140ddfb0a21e76bc09a9f2a29cc59da72cc337fea`
  - BLAKE3:  `cd6ccba7f59c3408ec6ea0b872abc11824cd47fa5320bbb612eba098c70cce6d`
- `test_vectors/edge-vectors.json` (5 boundary vectors):
  - SHA-256: `cc05f95b85d7998316d3eb259d8d1ec0a1fcd2a53b6a9e6318ff6cc06527fb29`
  - BLAKE3:  `4d2a09dbf3ae5fa459299eea6f3a0951d2de303179f9b506533515c83e6aab84`
- `test_vectors/blincs144_0x57_kat.json` (`BLINCS144_SPEC.pdf` §6.2 end-to-end Vectors A, B, C):
  - SHA-256: `95a9d820422e482c494c25206687c950ed195c8431a9205d6b5de4c7f26b1c86`
  - BLAKE3:  `9ab8795d4e30a1f26f6a852ddde62733469266f05332764b544c351e0feb2f32`
