# Signet

**Signet** produces stateless post-quantum digital signatures in Rust: **32-byte verifying keys**, **6,480-byte signatures**, and **no signature counters** to synchronize across hosts.

> **Pre-1.0 experimental software (unsupported):** wire formats and APIs may change before 1.0, and no independent human cryptographic audit has been performed. See [`SECURITY.md`](SECURITY.md) for current boundaries and operational requirements.

## Quick Start

Signet names the signing key a **`Signet`** (a bearer credential derived from a 32-byte seed), its 32-byte verifying key a **`SignetId`**, and each 6,480-byte signature an **`Imprint`**. Always pass a protocol-specific **`Context`** label so signatures from one feature or protocol cannot verify in another.

Signet uses **two separate private files** on a signing host:
1. **Your signing key seed** (32 bytes, from `publisher.seed()`) — keep this secret and back it up wherever you store signing keys.
2. **A per-host randomness state file** (`signet.salt`, 32 bytes, `0600` on Unix) — provision once with `Randomness::create`, then rotate on every process startup with `Randomness::initialize`.

```rust
use std::io::ErrorKind;
use signet::{Context, Imprint, Randomness, SEED_LEN, SIGNET_ID_LEN, Signet, SignetId};

const RELEASE_CTX: Context<'static> = Context::new(b"example.org release manifest v1");

fn open_randomness(path: &str) -> std::io::Result<Randomness> {
    // Provision once; ignore AlreadyExists on subsequent boots.
    match Randomness::create(path) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    Randomness::initialize(path)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let rng = open_randomness("/var/lib/myapp/signet.salt")?;

    // First-time key generation: persist `saved_seed` privately, distribute `pinned_id`.
    let publisher = Signet::generate(&rng)?;
    let saved_seed: [u8; SEED_LEN] = *publisher.seed();
    let pinned_id: [u8; SIGNET_ID_LEN] = *publisher.id().as_bytes();

    // On restart, reload the same signing key from its 32-byte seed:
    let publisher = Signet::from_seed(&saved_seed);

    // Sign an in-memory message (produces a 6,480-byte Imprint):
    let message = b"hello, world";
    let wire = publisher.imprint(&rng, RELEASE_CTX, message).as_bytes().to_vec();

    // Verify against an expected SignetId obtained from a pinned or authenticated channel:
    let expected = SignetId::from_bytes(&pinned_id);
    let imprint = Imprint::try_from(wire.as_slice())?; // Err(TryFromSliceError) if len != 6,480
    expected.verify(RELEASE_CTX, message, &imprint)?;
    Ok(())
}
```

## At a Glance

| Property | Value |
|---|---|
| Verifying key (`SignetId`) | **32 bytes** |
| Signature (`Imprint`) | **6,480 bytes** (`6.328 KiB`, salt-first section-grouped) |
| Signing key seed (`Signet::seed`) | **32 bytes** |
| Domain label (`Context`) | `0..=255`-byte label (`Context::new`), or raw 32-byte value (`Context::from_ctx32`) |
| Signing budget | Up to **10 billion ($10^{10}$)** signatures per key (`137.5` b classical; degrades gracefully to $\ge 96$ b through $3.65 \times 10^{11}$ and $\ge 80$ b through $9.01 \times 10^{11}$; no counting required) |
| Representative single-core speed (64 B msg) | **Ryzen 7 9700X:** KeyGen `18.0 ms`, Sign `561 µs`, Verify `7.9 µs` (`1.44×` faster than `ML-DSA-44`)<br>**Apple M6:** KeyGen `47.6 ms`, Sign `1.48 ms`, Verify `12.8–13.2 µs` |
| Host memory footprint | `Signet`: 258 KiB 2-level vEB key cache (+ ~480 KiB single-allocation thread-local scratch during signing)<br>`SignetId::verify`: stack-only after one-time ~44.3 KiB lookup table init |
| Embedded `#![no_std]` footprint | `CompactSignet`: `<16 KiB` SRAM (`23.8 KiB` Cortex-M33 `.text`, optional 264,192 B Flash vEB cache)<br>`signet-verify`: stack-only (`~2.8 KiB` peak stack, `9.4 KiB` Cortex-M33 `.text`, zero heap, zero static ROM table) |
| Supported platforms | **Host (`std`):** Linux (`x86_64`, `aarch64`, `riscv64`), macOS (`aarch64`)<br>**`#![no_std]`:** bare-metal `x86_64`, `aarch64`, `riscv64`, Arm Cortex-M33/M55 (`thumbv8m.main-none-eabi{,hf}`)<br>Unsupported targets fail at compile time. |
| Algorithm / Suite ID | **BLINCS-128** (`BLINCS-BLAKE3-q1e10-128-hc8-f16a10-soa-t3-7-7-7-14`, `PID = 0x5F`, [servil-software-factory/signet #12](https://github.com/servil-software-factory/signet/issues/12)) |

## What Returns `Result` vs. What Panics

| Operation | On success | On failure |
|---|---|---|
| `Randomness::create` | `Ok(())` | `Err(io::Error)` (`AlreadyExists` if file already exists) |
| `Randomness::initialize` | `Ok(Randomness)` | `Err(io::Error)` (missing, symlink, loose permissions, or wrong length) |
| `Signet::generate` | `Ok(Signet)` | `Err(io::Error)` (OS randomness failure) |
| `Signet::imprint` | `Imprint` | **Panics** if the OS CSPRNG fails or internal self-verification fails |
| `Signet::imprint_with` | `Ok(Imprint)` | `Err(ImprintError::Source \| StreamChanged \| LengthOverflow)`; **panics** on OS CSPRNG failure |
| `SignetId::verify` | `Ok(())` | `Err(InvalidImprint)` (implements `core::error::Error`) |
| `SignetId::verify_with` | `Ok(())` | `Err(VerifyError::Invalid \| Source)` (implements `core::error::Error`) |
| `Imprint::try_from` / `ImprintRef::try_from` | `Ok(Imprint / ImprintRef)` | `Err(TryFromSliceError)` if slice length is not 6,480 bytes |
| `CompactSignet::imprint_into` / `from_seed_and_id` | writes `sig` / returns key | **Panics** on mismatched cache root (`cache[1] != id.root()`) or `pk_seed` mismatch |
| `Context::new` | `Context` | **Panics** if label exceeds 255 bytes (compile-time error inside `const`; use `Context::try_new` for fallible runtime labels) |

## Streaming Large Messages

Use `Signet::imprint_with` and `SignetId::verify_with` to sign or verify files and streams without buffering them in RAM:

- **Signing (`imprint_with`)** calls your `Fn(&mut Sink)` closure **twice** (first to randomize the signature over the message, second to hash the message) and returns `Err(ImprintError::StreamChanged)` if the stream produces different bytes or a different length on pass 2. Always open a fresh reader or seek to byte 0 inside the closure (a `File` that is not re-opened or rewound reads 0 bytes on pass 2 and returns `StreamChanged`).
- **Verification (`verify_with`)** calls your `FnOnce(&mut Sink)` closure **once** (no pre-pass is needed because the signature already contains its per-signature randomness at `[0..32)`).

## Concurrency & Process Lifecycle

- **`Send + Sync`:** Both `Signet` and `Randomness` are `Send + Sync` and can be shared across threads via `Arc` or `&`. Signing and verification run strictly on the calling thread with zero background worker threads.
- **Per-call OS randomness:** Every signing call draws 32 fresh bytes from the OS CSPRNG and mixes them into a ratcheting key in `Randomness`. If you call `fork()` or restore a live VM snapshot, re-initialize `Randomness::initialize` in the child/restored process.
- **Memory retention:** Secret key material is not zeroized on drop; it persists in process memory until the process exits.

## Verifying in `#![no_std]` Firmware (`crates/signet-verify`)

For bootloaders, microcontrollers, or minimal verifiers, depend directly on `signet-verify` (`#![no_std]`, zero heap allocation, zero lookup tables, depends only on `blake3-servil-core`):

```rust,ignore
use signet_verify::{Context, ImprintRef, InvalidImprint, SignetId};

const FW_CTX: Context<'static> = Context::new(b"example.org firmware v1");

pub fn verify_firmware(pinned_id: &[u8; 32], firmware: &[u8], sig_bytes: &[u8]) -> Result<(), InvalidImprint> {
    let verifier_key = SignetId::from_bytes(pinned_id);
    let imprint = ImprintRef::try_from(sig_bytes).map_err(|_| InvalidImprint)?;
    verifier_key.verify(FW_CTX, firmware, imprint)
}
```

For `#![no_std]` signing on Cortex-M33/M55 or bare metal, disable default features on `signet` (`default-features = false`) and use `CompactSignet`.

## Operational Signing Budget & Hardening

- **10-billion ($10^{10}$) per-key signing budget without counting:** Keep total signing calls produced across all copies and replicas of one signing key below $10^{10}$ (including retries; `Randomness::create`, `initialize`, and `Signet::generate` do not count). You do not need distributed counters: cap your **aggregate signing rate × key lifespan** (for example, at $\le 100$ signatures/second across all hosts, a single key stays below $10^{10}$ for over **3 years**, and even at $3.04 \times 10^{10}$ retains 128-bit classical security). If the budget is accidentally exceeded, security degrades gradually rather than collapsing catastrophically.
- **Physical glitch hardening (opt-in):** Default signing runs a full verification pass on every generated signature before returning it. For physically exposed signing hardware where voltage, clock, or laser glitch attacks are in scope, enable Cargo feature `glitch-hardening` to run two independent signing passes and compare them in constant time before self-verification.
- **Hash dependency:** Signet uses [`blake3-servil-core`](https://github.com/servil-software-factory/BLAKE3) (with `Prepared` for `[[u8; 64]]`, tracked in `BLAKE3 #635`), Servil Software Factory's single-threaded BLAKE3 implementation (separate from upstream `blake3`).

## Further Reading

- [`SECURITY.md`](SECURITY.md) — security model, operational boundaries, and vulnerability reporting
- [`BENCHMARKS.md`](BENCHMARKS.md) — multi-host latency, Cortex-M footprint, and exact compression counts
- [`SPEC.md`](SPEC.md) — byte-level protocol specification (`BLINCS-128`, `PID = 0x5F`)
- [`DESIGN.md`](DESIGN.md) — cryptographic and engineering design rationale
- [`QUALITY.md`](QUALITY.md) — assurance controls, test vectors, and reproduction commands
