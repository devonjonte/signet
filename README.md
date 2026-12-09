# BLINCS (`blincs` & `blincs-verify`)

**BLINCS-128** (`PID = 0x63`) produces stateless hash-based post-quantum digital signatures in Rust on standard BLAKE3: **32-byte verifying keys** (`vk = K_V`), **6,520-byte signatures**, **zero lookup tables**, and **no signature counters** to synchronize across hosts.

> **Pre-1.0 experimental software (unsupported):** APIs may change before 1.0, and no independent human cryptographic audit has been completed. See [`SECURITY.md`](SECURITY.md) for current boundaries and operational requirements.

## Quick Start

`blincs` names the signing key a **`Signet`** (derived from a 32-byte seed), its 32-byte verifying key a **`SignetId`**, and each 6,520-byte signature an **`Imprint`**.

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

    // Sign an in-memory message (produces a 6,520-byte Imprint):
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
| Algorithm / Suite ID | **BLINCS-128** (`BLINCS-BLAKE3-q1e9-128-w4c72-f16a10-t4-7-8-16`, `PID = 0x63`, [`blincs#22`](https://github.com/servil-software-factory/blincs/issues/22)) |
| Verifying key (`SignetId`) | **32 bytes** (`vk = K_V`) |
| Signature (`Imprint`) | **6,520 bytes** (`6.37 KiB`, carrying `24 B` `pk_seed` bound via `K_V`, wave-major `[20×7, 19×1, 16×2]` layout) |
| Signing key seed (`Signet::seed`) | **32 bytes** |
| Hash primitive | **Standard BLAKE3 keyed XOF** (`<= 64 B` single-block compressions at seek `64 * t`, `t < 2^58`; 64-byte XOF secret PRF blocks) |
| Signing budget | $\ge 128$-bit exact-rational security at **$q_s = 10^9$ signatures across $U = 10^{15}$ concurrent users** (`130.77` bits at $U = 10^{15}$, `133.07` bits at $U = 2^{40}$, `141.77` bits at $U = 1$, gradual overrun floor `116.4` b at `10×` and `76.8` b at `100×`; no counting required) |
| Benchmarks & bare-metal footprint | See [`BENCHMARKS.md`](BENCHMARKS.md) and the live generated [`bench-sigs` report](https://devonjonte.github.io/bench-sigs/) for 7-host single-core timings (including empirical p99 Sign) and Cortex-M33/M55 ELF stack & Flash figures |
| Memory profile | Host `Signet`: `1.0 MiB` layer-2 internal Merkle cache (`TopCache`, `h = 1..=16`) + reusable thread-local scratch; `SignetId::verify` & `blincs-verify`: stack-only (`0 B` heap, `0 B` lookup tables); `#![no_std]` `CompactSignet`: `0 B` heap (`16 KiB` external Flash cache) |
| Supported platforms | **Host (`std`):** Linux (`x86_64`, `aarch64`, `riscv64`), macOS (`aarch64`)<br>**`#![no_std]`:** bare-metal `x86_64`, `aarch64`, `riscv64`, Arm Cortex-M33/M55 (`thumbv8m.main-none-eabi{,hf}`) |

## Streaming Large Messages & `#![no_std]` Verification

- **Host streaming (`Signet::imprint_with` / `SignetId::verify_with`):** `imprint_with` calls your `Fn(&mut Sink)` closure twice (first to randomize, second to hash) and returns `Err(ImprintError::StreamChanged)` if the stream changes between passes. `verify_with` reads the message in one forward pass.
- **Minimal `#![no_std]` verifier (`crates/blincs-verify`):** zero heap, zero static tables, `#![forbid(unsafe_code)]`, supporting both slice `SignetId::verify` and monotonic streaming `SignetId::verify_streaming` (`0 B` signature buffer).
- **Physical glitch hardening (opt-in):** default signing runs full pre-release verification before returning any `Imprint`. Enable Cargo feature `glitch-hardening` on physically exposed hardware to run two independent signing passes and compare them in constant time before self-verification.

## Documentation

- [`SPEC.md`](SPEC.md) — Normative byte-level specification for BLINCS-128 (`PID = 0x63`)
- [`DESIGN.md`](DESIGN.md) — Architectural rationale and single-threaded SIMD design
- [`BENCHMARKS.md`](BENCHMARKS.md) — Compression counts, 7-host silicon results, and Cortex-M footprint
- [`QUALITY.md`](QUALITY.md) — Verification layers, domain separation checks, and planted-fault controls
- [`SECURITY.md`](SECURITY.md) — Operational security boundaries and verified KAT digests
