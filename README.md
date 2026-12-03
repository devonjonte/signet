# Signet (`BLINCS-BLAKE3-q40-7-7-7-7-14`, `PID = 0x56`)

**Signet** (`signet` crate) is a Rust implementation of **BLINCS** (suite **`BLINCS-BLAKE3-q40-7-7-7-7-14`**, **`PID = 0x56`**, normative specification [`BLINCS_SPEC.pdf`](https://github.com/jasonhadler25/blincs-paper/releases/download/v2026.12/BLINCS_SPEC.pdf)), a stateless post-quantum digital signature algorithm based strictly on BLAKE3 and SPHINCS. BLINCS relies only on BLAKE3 (`KEYED_HASH` + `DERIVE_KEY`, zero XOF mode) and this hash-based construction, with no elliptic curves or lattices.

Each signet (signing key) is sized for a lifetime budget of **2⁴⁰ signatures** (~1.1 trillion), combining a 5-layer `(7, 7, 7, 7, 14)` base-64 Winternitz hypertree (`w = 64, len = 24`, `256 KiB` cached layer-4 internal Merkle nodes) and a `15 × 2¹²` FORS forest to produce fixed-length **5,760-byte imprints** (`5.625 KiB`, `7,680` bytes Base64 — **26.7% smaller** than `SLH-DSA-128s` and **2.97× smaller** than `SLH-DSA-128f`), **32-byte signet IDs** (`pk_seed || root`), zero counter-grinding loops, zero coding lookup tables, native 32-byte application contexts (`ctx32`) plus ergonomic variable-length `Context` labels (`0..=255 B` via `BLAKE3_derive_key("BLINCS-ctx32-v1", ctx)`), single-pass streaming verification, and fail-closed verification (`Result<(), InvalidImprint>` / `Result<(), VerifyError>`). Signet runs strictly on the calling thread (`blake3-servil-core = "=0.13.0"`, zero background worker threads), accompanied by standalone `#![no_std]`, zero-alloc, zero-table verifier crate `crates/signet-verify` (**24.2 KiB** freestanding zero-import `wasm32-unknown-unknown`).

> **Pre-1.0: Experimental & Unsupported.**
>
> - **It may change.** `signet 0.1.0` (`BLINCS-BLAKE3-q40-7-7-7-7-14`, `PID = 0x56`) is under active development. Wire formats, context strings, and APIs may change incompatibly before 1.0. There is no commitment to bug fixes or security support.
> - **No independent human cryptographic audit has been performed.** Do not rely on Signet / BLINCS to protect high-value assets yet.
> - **Its hash dependency is not upstream BLAKE3.** Signet depends on [`blake3-servil-core`](https://github.com/servil-software-factory/BLAKE3), Servil Software Factory's single-threaded BLAKE3 implementation. It is a separate crate from upstream [`blake3`](https://github.com/BLAKE3-team/BLAKE3).

## Parameters at a glance

| Parameter | Value |
|---|---|
| Suite identifier / `PID` | `BLINCS-BLAKE3-q40-7-7-7-7-14` (`PID = 0x56`) |
| Verifying key (`SignetId`) | `32` bytes (`pk_seed \|\| root`) |
| Signature (`Imprint`) | **`5,760` bytes** (`5.625 KiB`, `7,680` B Base64, zero padding bits) |
| Persisted master seed | `32` bytes (expands deterministically to independent `S` and `pk_seed`) |
| Lifetime signing budget | $q_s \le 2^{40}$ signatures per signet (`1,099,511,627,776`) |
| FORS forest | $k = 15$ binary trees × height $a = 12$ (`61,440` leaves) |
| Hypertree | 5 layers, heights `(7, 7, 7, 7, 14)` (`42`-bit bottom address `J`), base-64 Winternitz (`w = 64, len = 24`) |
| Optional layer-4 cache | `16,383` internal nodes (`262,128` bytes; `256 KiB` 1-indexed heap in `Signet`) |
| Exact BLAKE3 compressions (`64 B` msg) | `KeyGen = 25,362,431`; `Sign` mean `952,443.2` (with self-verify); `Verify` mean `3,897.5` |

See [`BENCHMARKS.md`](BENCHMARKS.md) and the live interactive multi-host trade-off map at **[https://devonjonte.github.io/bench-sigs/](https://devonjonte.github.io/bench-sigs/)** (`4.17 ms` sign / `32.9 µs` verify at `64 B` and `92.9 µs` verify at `1 MiB` on Ryzen 7 9700X; `6.83 ms` sign / `48.3 µs` verify at `64 B` and `184.2 µs` verify at `1 MiB` on Apple M6).

### When to choose Signet — and when not to

**Signet may fit when:**

- you want stateless hash-based post-quantum signatures relying only on BLAKE3 (no curves, lattices, or stateful key counters);
- you want fixed `5,760`-byte signatures (`26.7%` smaller than `SLH-DSA-128s`, `2.97×` smaller than `SLH-DSA-128f`), zero counter grinding, zero coding tables, single-pass zero-allocation verification (`24.2 KiB` freestanding zero-import WASM), and built-in application context separation;
- your per-key volume fits within $2^{40}$ signatures;
- you control both signer and verifier and are prototyping while Signet / BLINCS is pre-1.0.

**Choose something else when:**

- **You need a standard or compliance standing.** Use ML-DSA (FIPS 204), or SLH-DSA (FIPS 205) for hash-only assumptions. BLINCS is not FIPS 205 compatible.
- **Third-party tools must verify.** Stock Git, sigstore, minisign, COSE/JOSE, browsers, and HSMs have no BLINCS support.
- **You need the smallest post-quantum signatures and accept lattices.** ML-DSA-44 signatures are `2,420 B` (`1,312 B` verifying key).
- **You do not need quantum resistance.** Ed25519 signatures are `64 B`.
- **You cannot stay within $2^{40}$ signatures per signet.**
- **Anything valuable depends on it before independent human review.**

## Quick Start

A cryptographic key is a transferable bearer authority, not a handwritten signature, so Signet names its pieces accordingly:

- a `Signet` is the signing key;
- a `SignetId` is a publisher's self-certifying 32-byte identifier and its complete `BLINCS-BLAKE3-q40-7-7-7-7-14` verifying key;
- an `Imprint` is the 5,760-byte signature;
- a `Context` is a domain-separation label (`0..=255` B mapped via `BLAKE3_derive_key("BLINCS-ctx32-v1", ctx)`, with `Context::EMPTY` mapping to `0^32`, or a raw 32-byte normative `ctx32` via `Context::from_ctx32`).

Whoever holds a signet's seed can sign as that signet, so guard the seed accordingly. Receiving a `SignetId` does not authenticate the sender — obtain the expected `SignetId` from a pinned or authenticated channel.

**Add the dependency.** Signet uses Rust 2024 edition:

```toml
[dependencies]
signet = { git = "https://github.com/servil-software-factory/signet" }
```

Formats can change between pre-1.0 commits. Pin `rev = "…"` with a reviewed commit and commit your `Cargo.lock`.

**Provision once per signer host**, as a setup step before any signer starts:

```rust
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;

use signet::{Randomness, Signet};

fn main() -> io::Result<()> {
    // Private 32-byte state file (0600). Refuses to overwrite an existing path.
    Randomness::create("signet.salt")?;
    let rng = Randomness::initialize("signet.salt")?;

    // Generates a fresh 32-byte seed mixing local persisted randomness + OS getrandom(2).
    // Prefer a secrets manager; never derive a seed from a password.
    let publisher = Signet::generate(&rng)?;
    let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).open("signet.seed")?;
    f.write_all(publisher.seed())?;
    f.sync_all()
}
```

**Sign, serialize, and verify (fail-closed)** at every process start:

```rust
use std::fs;
use std::io;

use signet::{Context, Imprint, InvalidImprint, Randomness, SEED_LEN, SIGNET_ID_LEN, Signet, SignetId, VerifyError};

const RELEASE_CTX: Context<'static> = Context::new(b"example.org release manifest v1");

fn main() -> Result<(), VerifyError> {
    let rng = Randomness::initialize("signet.salt")?; // once per process
    let raw_seed = fs::read("signet.seed")?;
    let seed: [u8; SEED_LEN] = raw_seed.try_into().map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "seed must be 32 bytes"))?;
    let publisher = Signet::from_seed(&seed); // builds the 256 KiB cached layer-4 internal Merkle nodes in memory

    // Publish these 32 bytes through a channel your verifiers can authenticate.
    let pinned_id_bytes: [u8; SIGNET_ID_LEN] = *publisher.id().as_bytes();

    // Sign and serialize: 5,760 raw bytes on the wire.
    let message = b"hello, BLINCS";
    let wire: Vec<u8> = publisher.imprint(&rng, RELEASE_CTX, message).as_bytes().to_vec();

    // Verify against the expected publisher's pinned SignetId and protocol Context.
    let expected_publisher = SignetId::from_bytes(&pinned_id_bytes);
    let imprint = Imprint::try_from(wire.as_slice()).map_err(|_| InvalidImprint)?;
    expected_publisher.verify(RELEASE_CTX, message, &imprint)?;
    assert!(expected_publisher.verify(RELEASE_CTX, b"tampered", &imprint).is_err());
    assert!(expected_publisher.verify(Context::new(b"other-protocol"), message, &imprint).is_err());

    // A valid imprint made by a different signet must also be rejected.
    let other_publisher = Signet::generate(&rng)?;
    let other_imprint = other_publisher.imprint(&rng, RELEASE_CTX, message);
    assert!(expected_publisher.verify(RELEASE_CTX, message, &other_imprint).is_err());
    Ok(())
}
```

**Stream large inputs** directly (fails closed on both I/O errors and invalid imprints). Signing calls the producer closure twice (hedged salt `H_SALT`, then `H_MSG`); verification streams once:

```rust
let file_imprint = publisher.imprint_with(&rng, RELEASE_CTX, |sink| {
    std::io::copy(&mut fs::File::open("artifact.bin")?, sink)?;
    Ok::<(), std::io::Error>(())
})?;
expected_publisher.verify_with(RELEASE_CTX, &file_imprint, |sink| {
    std::io::copy(&mut fs::File::open("artifact.bin")?, sink)?;
    Ok::<(), std::io::Error>(())
})?;
```

**Standalone `#![no_std]` verification (`crates/signet-verify`):** verifiers that want zero `std`, zero heap allocator, zero coding lookup tables, and zero-copy signature views (`ImprintRef<'_>`) can depend on `signet-verify`, which provides both one-shot `SignetId::verify` and single-pass incremental `SignetId::verifier` (`update` / `finalize`) on pure-Rust BLAKE3 and is tested on host and freestanding `wasm32-unknown-unknown` (**24.2 KiB `.wasm`**, zero imports).

## Operational model

### 1. The lock-free `Randomness` state file

Signet stores startup randomness in a single private 32-byte regular file on a local filesystem (created once with `Randomness::create`, mode `0600`). It supplies fresh 32-byte `opt_rand` inputs to `KDF_SALT` across restarts and hedges `Signet::generate`, holding no key index or one-time-key counter. Losing, cloning, or resetting the state file does not cause XMSS/LMS-style one-time-key reuse: BLINCS hedges `R = H_SALT(KDF_SALT(S; v, opt_rand, ctx32); M)` over the message under secret `S`. Never reuse an inherited live `Randomness` handle across `fork()` or after restoring a live VM snapshot; call `Randomness::initialize` in each child.

### 2. Per-signet signing budget

**Do not imprint more than 2⁴⁰ things with one signet** (`1,099,511,627,776` signatures). Signet does not count imprints across runs or copies of a seed. When retiring a `Signet`, destroy its seed and stop signing while keeping its `SignetId` in your accepted verifier set for as long as older imprints must still verify.

### 3. Supported platforms, dependencies, and other implementations

- **Host signer & verifier (`signet`):** Linux (`x86_64`, `aarch64`) and macOS (`x86_64`, `aarch64`). Runtime dependencies: `blake3-servil-core = "=0.13.0"` (strictly single-threaded), `constant_time_eq = "=0.4.2"` (`no_std`), and `getrandom = "=0.4.3"`, all BLAKE3 + SHA-256 hashset-verified in `Cargo.lock`.
- **Standalone `#![no_std]` verifier (`crates/signet-verify`):** host targets above plus freestanding `wasm32-unknown-unknown` (`24.2 KiB`, 0 imports). Runtime dependencies: `blake3 = "=1.8.7"` (`pure`, `no_std`) and `constant_time_eq = "=0.4.2"` (`no_std`).
- **Rust safety:** both crates enforce `#![forbid(unsafe_code)]`, zero `debug_assert!`, and zero explicit `Drop` implementations.
- **Independent references:** pure-Python signer & verifier (`reference/blincs.py`, including all 13 Section 5 KAT serialization vectors + Winternitz boundaries) and Node 24 TypeScript verifier (`reference/blincs.ts`), cross-checked live in `tools/land.py`.

## Documentation & References

- [`SPEC.md`](SPEC.md): normative byte-level specification for `BLINCS-BLAKE3-q40-7-7-7-7-14` (`PID = 0x56`) and 13 Section 5 KAT vectors.
- [`DESIGN.md`](DESIGN.md): rationale, architecture, and engineering choices.
- [`BENCHMARKS.md`](BENCHMARKS.md): multi-host bare-metal measurements (`clocks` / `bench-sigs`).
- [`QUALITY.md`](QUALITY.md): verification layers, causal testing, and known gaps.
- [`SECURITY.md`](SECURITY.md): threat model, caller obligations, and private vulnerability reporting.
- [`CONTRIBUTING.md`](CONTRIBUTING.md): repository layout and landing gates.
- Normative BLINCS paper specification: [`BLINCS_SPEC.pdf`](https://github.com/jasonhadler25/blincs-paper/releases/download/v2026.12/BLINCS_SPEC.pdf).
- Standards: [FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final) and [FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final).

## Licensing

Copyright (c) the Signet / BLINCS contributors. Use Signet under **any one** of the following licenses, at your choice. MIT or Apache-2.0 alone suffices for most users.

- `MIT`: [LICENSE-MIT](LICENSE-MIT)
- `Apache-2.0`: [LICENSE-APACHE](LICENSE-APACHE)
- `TGPPL-1.0`: [LICENSE-TGPPL](LICENSE-TGPPL)
- `BOSL-1.0`: [LICENSE-BOSL.txt](LICENSE-BOSL.txt)

The Cargo SPDX expression is `MIT OR Apache-2.0 OR TGPPL-1.0`, with `BOSL-1.0` offered alongside.
