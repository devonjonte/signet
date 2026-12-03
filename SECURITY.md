# Security

## Status

> **Pre-1.0 — Experimental & Unsupported.** Signet (`signet 0.1.0`, implementing `BLINCS-BLAKE3-q40-7-7-7-7-14`, `PID = 0x56`) is under active development. Its wire format, key-derivation contexts, and APIs may change incompatibly before 1.0, there is no support commitment, and **no independent human cryptographic audit has been performed**. Do not rely on Signet / BLINCS to protect high-value assets until independent review is complete.

## Reporting a vulnerability

Report suspected security vulnerabilities privately through GitHub's private vulnerability reporting for this repository, rather than opening a public issue. Include the exact git commit SHA, platform, and the smallest reproducing input or program.

## Security model and boundaries

Full mathematical and operational details are in [`SPEC.md`](SPEC.md) and [`DESIGN.md`](DESIGN.md). Key boundaries callers must uphold:

- **Per-key signing budget:** do not imprint more than $2^{40}$ things (1,099,511,627,776) with one signet. Signet does not enforce this limit across copies of a seed or across runs.
- **Application domain separation (`Context`):** always pass a distinct, protocol-specific `Context` (`<= 255` B label mapped via `BLAKE3_derive_key("BLINCS-ctx32-v1", ctx)`, or raw 32-byte `Context::from_ctx32`) for each message purpose so imprints from one protocol cannot verify in another under the same `SignetId`. Note that `Context::EMPTY` maps to `0^32` (`Context::from_ctx32(&[0u8; 32])`).
- **Repeatable streaming producer (`Signet::imprint_with`):** because BLINCS hedges `R = H_SALT(K_salt; M)` over the message before computing `mu = H_MSG(K_1; M)`, `imprint_with` invokes the producer closure twice. Callers must ensure both passes emit the exact same byte stream; differing lengths panic, while differing bytes of identical length unbind the hedged salt `R` from the signed message.
- **Signet generation & seed entropy:** use `Signet::generate(&rng)` for new signets (mixing persisted local randomness with OS `getrandom(2)`). `Signet::from_seed` expands a 32-byte master seed into `(S, pk_seed)` with no entropy test; never pass passwords or low-entropy strings.
- **Supported platforms:** Linux (`x86_64`, `aarch64`) and macOS (`x86_64`, `aarch64`) for the host `signet` crate, plus freestanding `wasm32-unknown-unknown` (and host targets) for the standalone `#![no_std]` `signet-verify` verifier crate.
- **State file placement & durability:** provision a dedicated private 32-byte regular file (`0600` on Unix) inside a private directory on a local filesystem whose ancestor directories are writable only by the signing user or system administrator. `Randomness::create` stages the 32-byte file, `fsync`s it, publishes atomically via no-replace `hard_link`, and `fsync`s the parent directory. `Randomness::initialize` rejects symlinks, verifies regular-file type and `mode & 0o077 == 0` on the opened descriptor, reads exact length 32 bytes without touching invalid paths, derives independent `next_seed`, `run_key`, and `keygen_key` outputs, and rotates `next_seed` atomically via a `0600` sibling temp file + POSIX `rename` with no locks.
- **Process forks and VM snapshots:** never reuse an inherited live `Randomness` handle across `fork()` (even in a single-threaded process) or after restoring a live VM snapshot, because cloned processes would share `(run_key, count)`. Re-initialize via `Randomness::initialize` in each child (calling `exec()` first in multithreaded POSIX processes, and ensuring genuinely fresh unshared OS entropy before initializing after VM snapshot restore).
- **Memory retention (no zeroization):** `Signet` retains its 32-byte seed, derived `S`, and `256 KiB` cached layer-4 internal Merkle nodes; signing allocates transient local FORS/HT buffers (~3.5 MiB) freed on return. Neither Signet nor `blake3-servil-core` wipes secret key memory (`S`, `K_salt`, `seed`, or transient pair buffers) on drop or return (note: this differs from `BLINCS_SPEC.pdf` §4.1's advisory note to erase `K_salt`, following Signet's crash-only, zero-`Drop` contract). Verification uses only stack buffers with zero heap allocation.
- **Pass the original message or stream directly:** call `imprint`/`imprint_with` and `verify`/`verify_with` on the full message so the entire input is hashed under BLINCS's per-signature keyed BLAKE3 `H_MSG(K_1; M)` rather than an unsalted pre-hash.

## Timing and secret independence

In Signet's Rust code, every branch and memory index during signing and verification depends only on public inputs or values reconstructible from the message, context, and imprint (`R`, `K_J`, `mu`, `J`, `X`, FORS indices, Merkle paths, and Winternitz digits). Secret values (`seed`, `S`, `K_salt`, `run_key`, `keygen_key`, `opt_rand`, and unrevealed FORS/Winternitz secrets) are only copied or hashed by `blake3-servil-core`, whose assembly kernels are proved branch- and address-independent of keys and inputs. Hardware timing guarantees (Arm `DIT`, Intel `DOITM`, and mitigation of frequency/prefetcher channels) remain the caller's or platform's responsibility; see [`QUALITY.md`](QUALITY.md).

## Verifying checked-in vectors

Where this repository records digests, it records both SHA-256 and BLAKE3:

- `test_vectors/reference-imprint-1.bin` (`5,760` bytes, `ctx = b"BLINCS-BLAKE3-q40-7-7-7-7-14 reference vector v1"`):
  - SHA-256: `3bcd986a8fc85c0ffdd1fb7bb24a92b167b62793259fd5dc4d8e3f3163cc00dd`
  - BLAKE3:  `7e01d66bf339fc6bc040de247ae32619d2ec5c198c56610eaefdfe5c3461fd9a`
- `test_vectors/edge-vectors.json` (5 boundary vectors: empty/empty-ctx `0^32`, 1 B, 1,024 B + 255 B max context, 16,385 B + high 42-bit `J`, and raw normative `ctx32`):
  - SHA-256: `7493f783240b061243d16a52c5d062ea939104c2bc910eaebe234a68bc8a0f8f`
  - BLAKE3:  `09da82538bf883731791589fb1aebd16070baf0c2f6273b0405917ffe4ebb1dd`
