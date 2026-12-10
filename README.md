# BLINCS (`blincs` & `blincs-verify`)

**BLINCS** (`SLINCS-128[BLAKE3]`, `PID = 0x67`) produces stateless hash-based post-quantum digital signatures in Rust on standard unmodified BLAKE3 (`keyed_hash`, `t = 0`): **64-byte verifying keys** (`VK = P || root32`, zero `CR` term), **7,632-byte signatures**, **zero grinding** (strictly constant-time Signing), **zero lookup tables**, and **no signature counters** to synchronize across hosts.

> **Pre-1.0 Candidate (Path to Official):** active Servil Software Factory pre-1.0 candidate; APIs and parameters may still change before 1.0, and no independent human cryptographic audit has been completed. See [`SECURITY.md`](SECURITY.md) for current boundaries and operational requirements.

## Quick Start

`blincs` names the signing key a **`Signet`** (derived from an explicit 64-byte independent seed `sk_seed || pk_seed`), its 64-byte verifying key a **`SignetId`**, and each 7,632-byte signature an **`Imprint`**.

A signing host keeps **two separate private files**:
1. **Your signing key seed** (64 bytes, from `publisher.seed()`) — keep this secret and back it up wherever you store signing keys.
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

    // On restart, reload the same signing key from its 64-byte seed:
    let publisher = Signet::from_seed(&saved_seed);

    // Sign an in-memory message (produces a 7,632-byte Imprint):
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
| Algorithm / Suite ID | **BLINCS** (`SLINCS-128[BLAKE3]`, `PID = 0x67`, universal `[7, 7, 8, 12]` hypertree, `FORS 15 × 2^{10}`, `w = 4`) |
| Verifying key (`SignetId`) | **64 bytes** (`VK = P || root32`, zero `CR` term) |
| Signature (`Imprint`) | **7,632 bytes** (`7.45 KiB`, `-2.9%` smaller than SLH-DSA-128s; wave-major FORS + interleaved `wots[l] \|\| ht_auth[l]`) |
| Signing key seed (`Signet::seed`) | **64 bytes** (`sk_seed \|\| pk_seed P`) |
| Hash primitive | **Standard unmodified BLAKE3 `keyed_hash`** (`t = 0`, `data \|\| addr_8` little-endian, no custom flags or counter tweaks) |
| Signing budget | Exact-rational multi-user security `139.8 b` (`U = 1`), `129.2 b` (`U = 10^{15}` at $q_s = 10^9$), and `99.3 b` even at `100×` overuse ($10^{11}$ signatures); strictly constant-time Signing (`g = 0`, `p_fail = 0`) |
| Benchmarks & bare-metal footprint | See [`BENCHMARKS.md`](BENCHMARKS.md) and the live generated [`bench-sigs` report](https://devonjonte.github.io/bench-sigs/) for 7-host single-core timings and Cortex-M33/M55 footprint |
| Memory profile | Host `Signet`: **`64 KiB`** layer-3 internal Merkle cache (`TopCache`, `h = 1..=11`); `SignetId::verify` & `blincs-verify`: stack-only (`0 B` heap, `0 B` lookup tables, `~0.7 KiB` streaming verifier RAM); `#![no_std]` `CompactSignet`: `0 B` heap (**`4 KiB`** external Flash cache `h = 5..=11`) |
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
