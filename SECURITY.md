# Security

## Status

> **Pre-1.0 — Experimental & Unsupported.** Signet (`signet 0.1.0`, implementing **BLINCS-128-0x58** `BLINCS-BLAKE3-q40-128-hc16-7-7-7-7-14`, `PID = 0x58`) is under active development. Its wire format, key-derivation contexts, and APIs may change incompatibly before 1.0, there is no support commitment, and **no independent human cryptographic audit has been performed**. Do not rely on Signet / BLINCS-128-0x58 to protect high-value assets until independent review is complete.

## Reporting a vulnerability

Report suspected security vulnerabilities privately through GitHub's private vulnerability reporting for this repository, rather than opening a public issue. Include the exact git commit SHA, platform, and the smallest reproducing input or program.

## Security model and boundaries

Full mathematical and operational details are in [`SPEC.md`](SPEC.md) and [`DESIGN.md`](DESIGN.md). Key boundaries callers must uphold:

- **Per-key signing budget:** do not imprint more than $2^{40}$ things (1,099,511,627,776) with one signet. Signet does not enforce this limit across copies of a seed or across runs.
- **Application domain separation (`Context`):** always pass a distinct, protocol-specific `Context` (`<= 255` B label mapped via `BLAKE3_derive_key("BLINCS-ctx32-v1", ctx)`, or raw 32-byte `Context::from_ctx32`) for each message purpose so imprints from one protocol cannot verify in another under the same `SignetId`. Note that `Context::EMPTY` maps to `0^32` (`Context::from_ctx32(&[0u8; 32])`).
- **Repeatable streaming producer (`Signet::imprint_with`):** because BLINCS-128-0x58 hedges `R = H_SALT(K_salt; M)` over the message before computing `mu = H_MSG(K_1; M)`, `imprint_with` invokes the producer closure twice and compares both byte lengths and an independent per-pass BLAKE3 digest, panicking fail-closed if the producer emits different bytes across passes (`BLINCS_SPEC.pdf` §5.4).
- **Signet generation & seed entropy:** use `Signet::generate(&rng)` for new signets (mixing persisted local randomness with OS `getrandom(2)`). `Signet::from_seed` expands a 32-byte master seed into `(S, pk_seed)` with no entropy test; never pass passwords or low-entropy strings.
- **Supported platforms:** Linux (`x86_64`, `aarch64`) and macOS (`x86_64`, `aarch64`) for the host `signet` crate, plus freestanding `wasm32-unknown-unknown` (and host targets) for the standalone `#![no_std]` `signet-verify` verifier crate.
- **State file placement & durability:** provision a dedicated private 32-byte regular file (`0600` on Unix) inside a private directory on a local filesystem whose ancestor directories are writable only by the signing user or system administrator.
- **Process forks and VM snapshots:** never reuse an inherited live `Randomness` handle across `fork()` or after restoring a live VM snapshot; re-initialize via `Randomness::initialize` in each child.
- **Memory retention (no zeroization):** `Signet` retains its 32-byte seed, derived `S`, and `256 KiB` cached layer-4 internal Merkle nodes; each signing or key-generation thread also retains a reusable `~508 KiB` heap scratch buffer (`TILE_SCRATCH`, which holds transient unrevealed FORS/Winternitz secrets from the most recent signing/keygen call on that thread) until the thread exits. Neither Signet nor `blake3-servil-core` wipes secret key memory on drop or return (preserving Signet's crash-only, zero-`Drop` contract). Verification never touches `TILE_SCRATCH` and uses only stack buffers with zero heap allocation (after one-time initialization of the public `~73.4 KiB` `HC16` binomial table).
- **Pass the original message or stream directly:** call `imprint`/`imprint_with` and `verify`/`verify_with` on the full message so the entire input is hashed under BLINCS-128-0x58's per-signature keyed BLAKE3 `H_MSG(K_1; M)`.

## Timing and secret independence

In Signet's Rust code, every branch and memory index during signing and verification depends only on public inputs or values reconstructible from the message, context, and imprint (`R`, `K_J`, `mu`, `J`, `X`, FORS indices, Merkle paths, and Hypercube Winternitz digits). Secret values (`seed`, `S`, `K_salt`, `run_key`, `keygen_key`, `opt_rand`, and unrevealed FORS/Winternitz secrets) are only copied or hashed by `blake3-servil-core`, whose assembly kernels are proved branch- and address-independent of keys and inputs.

## Verifying checked-in vectors

Where this repository records digests, it records both SHA-256 and BLAKE3:

- `test_vectors/reference-imprint-1.bin` (`6,720` bytes, `ctx = b"BLINCS-BLAKE3-q40-128-hc16-7-7-7-7-14 reference vector v1"`):
  - SHA-256: `91f4b7dd7d5f8611e14f5b4d63a150965027756aa886ac36e9a3d541a9d1dab2`
  - BLAKE3:  `84d4ecd43cb15c4471a03435d4f8e3627ec45f277e8272f8d8d63779c3fdb77f`
- `test_vectors/edge-vectors.json` (5 boundary vectors):
  - SHA-256: `8c66867c06360639e16a230bc4c88990d0496211d349cd80c359c4e4a65a76e6`
  - BLAKE3:  `308e553a7598c1b6e37bf027b5a5785bc9f931388905774a20b7613aecd56e5e`
- `test_vectors/blincs_0x58_kat.json` (`BLINCS_SPEC.pdf` §6.2 end-to-end Vectors A, B, C):
  - SHA-256: `74bbe247f8b4923deb8a1785d6e9463d386891cacfad9ee82439e0ad98b3788b`
  - BLAKE3:  `eda4057a2e17541c0b2bd0e33e363040a3cfea5e79345e9b509bdeef4b217b6f`
