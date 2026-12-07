# BLINCS (`blincs` & `blincs-verify`)

**BLINCS-128** (`PID = 0x60`) produces stateless hash-based post-quantum digital signatures in Rust on standard BLAKE3: **32-byte verifying keys**, **6,240-byte signatures**, **zero lookup tables**, and **no signature counters** to synchronize across hosts.

> **Pre-1.0 experimental software (unsupported):** APIs may change before 1.0, and no independent human cryptographic audit has been completed. See [`SECURITY.md`](SECURITY.md) for current boundaries and operational requirements.

## Quick Start

`blincs` names the signing key a **`Signet`** (derived from a 32-byte seed), its 32-byte verifying key a **`SignetId`**, and each 6,240-byte signature an **`Imprint`**.

A signing host keeps **two separate private files**:
1. **Your signing key seed** (32 bytes, from `publisher.seed()`) — keep this secret and back it up wherever you store signing keys.
2. **A per-host randomness state file** (`blincs.salt`, 32 bytes, `0600` on Unix) — provision once with `Randomness::create`, then rotate on every process startup with `Randomness::initialize`.

```rust
use std::io::ErrorKind;
use blincs::{IMPRINT_LEN, Imprint, Randomness, SEED_LEN, SIGNET_ID_LEN, Signet, SignetId};

fn open_randomness(path: &str) -> std::io::Result<Randomness> {
    match Randomness::create(path) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    Randomness::initialize(path)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let rng = open_randomness("/var/lib/myapp/blincs.salt")?;

    // First-time key generation: persist `saved_seed` privately, distribute `pinned_id`.
    let publisher = Signet::generate(&rng)?;
    let saved_seed: [u8; SEED_LEN] = *publisher.seed();
    let pinned_id: [u8; SIGNET_ID_LEN] = *publisher.id().as_bytes();

    // On restart, reload the same signing key from its 32-byte seed:
    let publisher = Signet::from_seed(&saved_seed);

    // Sign an in-memory message (produces a 6,240-byte Imprint):
    let message = b"hello, world";
    let wire = publisher.imprint(&rng, message).as_bytes().to_vec();
    assert_eq!(wire.len(), IMPRINT_LEN);

    // Verify against an expected SignetId obtained from a pinned or authenticated channel:
    let expected = SignetId::from_bytes(&pinned_id);
    let imprint = Imprint::try_from(wire.as_slice())?;
    expected.verify(message, &imprint)?;
    Ok(())
}
```

## At a Glance

| Property | Value |
|---|---|
| Algorithm / Suite ID | **BLINCS-128** (`BLINCS-BLAKE3-q1e9-128-w4c-f16a9-t4-7-8-16`, `PID = 0x60`, [`blincs#17`](https://github.com/servil-software-factory/blincs/issues/17)) |
| Verifying key (`SignetId`) | **32 bytes** |
| Signature (`Imprint`) | **6,240 bytes** (`6.09 KiB`, checkpointed wave-major layout) |
| Signing key seed (`Signet::seed`) | **32 bytes** |
| Hash primitive | **Standard BLAKE3 keyed XOF** (`<= 64 B` single-block compressions at seek `64 * t`, `t < 2^58`) |
| Signing budget | $\ge 128$-bit classical security at **$10^9$ signatures**; degrades gradually ($\ge 64$ bits through $10^{11}$; no counting required) |
| Representative single-core speed (64 B msg) | **Ryzen 7 9700X:** KeyGen `44.2 ms`, Sign `405 µs`, Verify `3.2–3.6 µs` (**fastest of 14 contenders incl. RSA-2048 & ML-DSA-44**)<br>**Apple M6:** KeyGen `113.0 ms`, Sign `1.09 ms`, Verify `6.54 µs` (**fastest of 14 contenders**) |
| Host memory footprint | `Signet`: `1.0 MiB` layer-2 Merkle cache (`TopCache`) + reusable thread-local scratch<br>`SignetId::verify`: stack-only (`0 B` heap, `0 B` lookup tables) |
| Embedded `#![no_std]` footprint | `blincs-verify` (`#![forbid(unsafe_code)]`): `1.6–3.9 KiB` own code (`31.7–60.9 KiB` linked ELF incl. BLAKE3 asm), `3.3–4.5 KiB` peak stack, `0 B` heap, `0 B` static tables<br>`CompactSignet`: `2.1–3.5 KiB` KeyGen / `6.5–7.4 KiB` Sign peak stack, `0 B` heap |
| Supported platforms | **Host (`std`):** Linux (`x86_64`, `aarch64`, `riscv64`), macOS (`aarch64`)<br>**`#![no_std]`:** bare-metal `x86_64`, `aarch64`, `riscv64`, Arm Cortex-M33/M55 (`thumbv8m.main-none-eabi{,hf}`) |

## Streaming Large Messages & `#![no_std]` Verification

- **Host streaming (`Signet::imprint_with` / `SignetId::verify_with`):** `imprint_with` calls your `Fn(&mut Sink)` closure twice (first to randomize, second to hash) and returns `Err(ImprintError::StreamChanged)` if the stream changes between passes. `verify_with` reads the message in one forward pass.
- **Minimal `#![no_std]` verifier (`crates/blincs-verify`):** zero heap, zero static tables, `#![forbid(unsafe_code)]`, supporting both slice `SignetId::verify` and monotonic streaming `SignetId::verify_streaming` (`3.33 KiB` Cortex-M33 / `4.38 KiB` Cortex-M55 Helium MVE total peak stack including `blake3-servil-core`, `0 B` signature buffer).
- **Physical glitch hardening (opt-in):** default signing runs full pre-release verification before returning any `Imprint`. Enable Cargo feature `glitch-hardening` on physically exposed hardware to run two independent signing passes and compare them in constant time before self-verification.

## Documentation

- [`SPEC.md`](SPEC.md) — Normative byte-level specification for BLINCS-128 (`PID = 0x60`)
- [`DESIGN.md`](DESIGN.md) — Architectural rationale and single-threaded SIMD design
- [`BENCHMARKS.md`](BENCHMARKS.md) — Compression counts, 7-host silicon results, and Cortex-M footprint
- [`QUALITY.md`](QUALITY.md) — Verification layers, domain separation checks, and planted-fault controls
- [`SECURITY.md`](SECURITY.md) — Operational security boundaries and verified KAT digests
