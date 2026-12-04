# Signet — BLINCS-144 (`BLINCS-BLAKE3-q40-160-w32-7-7-7-7-14`, `PID = 0x57`)

**Signet** (`signet` crate, branch `blincs144-pid57`) is a Rust implementation of **BLINCS-144** (suite **`BLINCS-BLAKE3-q40-160-w32-7-7-7-7-14`**, **`PID = 0x57`**, normative specification [`BLINCS144_SPEC.pdf`](https://github.com/servil-software-factory/blincs-paper/releases/download/v2026.12/BLINCS144_SPEC.pdf)), an alternative stateless post-quantum digital signature suite targeting **>= 144-bit** whole-scheme classical EU-CMA/SUF-CMA security (`147.36`-bit direct ideal-compression bound) based strictly on BLAKE3 and SPHINCS.

Each signet (signing key) is sized for a lifetime budget of **2⁴⁰ signatures** (~1.1 trillion), using **20-byte (`160`-bit, `5 × u32`)** tree nodes, a 5-layer `(7, 7, 7, 7, 14)` base-32 Winternitz hypertree (`w = 32, len = 34`, `320 KiB` cached layer-4 internal Merkle nodes), and a `17 × 2¹²` FORS forest to produce fixed-length **8,712-byte imprints** (`8.508 KiB`, 4-byte aligned throughout, zero padding bits), **40-byte signet IDs** (`pk_seed || root`), zero counter-grinding loops, zero coding lookup tables, native 32-byte application contexts (`ctx32`) plus ergonomic variable-length `Context` labels (`0..=255 B` via `BLAKE3_derive_key("BLINCS-ctx32-v1", ctx)`), single-pass streaming verification, and fail-closed verification (`Result<(), InvalidImprint>` / `Result<(), VerifyError>`). Signet runs strictly on the calling thread (`blake3-servil-core = "=0.14.0"`, zero background worker threads), accompanied by standalone `#![no_std]`, zero-alloc, zero-table verifier crate `crates/signet-verify` (**23.7 KiB** freestanding zero-import `wasm32-unknown-unknown`).

> **Pre-1.0: Experimental & Unsupported.**
>
> - **It may change.** `signet 0.1.0` (`BLINCS-144`, `PID = 0x57`) is under active development. Wire formats, context strings, and APIs may change incompatibly before 1.0. There is no commitment to bug fixes or security support.
> - **No independent human cryptographic audit has been performed.** Do not rely on Signet / BLINCS-144 to protect high-value assets yet.
> - **Its hash dependency is not upstream BLAKE3.** Signet depends on [`blake3-servil-core`](https://github.com/servil-software-factory/BLAKE3), Servil Software Factory's single-threaded BLAKE3 implementation. It is a separate crate from upstream [`blake3`](https://github.com/BLAKE3-team/BLAKE3).

## Parameters at a glance

| Parameter | Value |
|---|---|
| Suite identifier / `PID` | `BLINCS-BLAKE3-q40-160-w32-7-7-7-7-14` (`PID = 0x57`) |
| Security target | >= 144-bit classical EU-CMA/SUF-CMA (`147.36`-bit direct ideal-compression bound) |
| Public node width ($n$) | `20` bytes (`160` bits = `5 × u32`) |
| Verifying key (`SignetId`) | `40` bytes (`pk_seed \|\| root`); derived `K_v = KDF_VK(P; root)` cached once per handle |
| Signature (`Imprint`) | **`8,712` bytes** (`8.508 KiB`, 4-byte aligned, zero padding bits) |
| Persisted master seed | `32` bytes (expands deterministically to independent `S` and `pk_seed`) |
| Lifetime signing budget | $q_s \le 2^{40}$ signatures per signet (`1,099,511,627,776`) |
| FORS forest | $k = 17$ binary trees × height $a = 12$ (`69,632` leaves); 18-leaf `H_COMMIT_NODE` fold |
| Hypertree | 5 layers, heights `(7, 7, 7, 7, 14)` (`42`-bit bottom address `J`), base-32 Winternitz (`w = 32, len = 34`, max steps `31`) |
| Optional layer-4 cache | `16,383` internal nodes (`327,660` bytes; `320 KiB` 1-indexed heap in `Signet`) |
| Exact BLAKE3 compressions (`64 B` msg) | `KeyGen = 18,104,319`; `Sign` mean `744,576.1` (with self-verify); `Verify` mean `3,082.6` |

Notice that compared to 128-bit BLINCS (`PID = 0x56`, `5,760 B`), BLINCS-144 raises the tree-node width from 128 to 160 bits and trades signature size (`8,712 B` vs `5,760 B`) for **28.6% fewer KeyGen compressions**, **21.8% fewer Sign compressions**, and **20.9% fewer Verify compressions** (thanks to base-32 Winternitz halving chain length from `63` to `31` steps).

## Quick Start

```rust
use signet::{Context, Imprint, InvalidImprint, Randomness, SEED_LEN, SIGNET_ID_LEN, Signet, SignetId, VerifyError};

const RELEASE_CTX: Context<'static> = Context::new(b"example.org release manifest v1");

fn main() -> Result<(), VerifyError> {
    Randomness::create("signet.salt")?;
    let rng = Randomness::initialize("signet.salt")?;
    let publisher = Signet::generate(&rng)?;
    let pinned_id_bytes: [u8; SIGNET_ID_LEN] = *publisher.id().as_bytes(); // 40 bytes

    let message = b"hello, BLINCS-144";
    let wire = publisher.imprint(&rng, RELEASE_CTX, message).as_bytes().to_vec(); // 8,712 bytes

    let expected = SignetId::from_bytes(&pinned_id_bytes);
    let imprint = Imprint::try_from(wire.as_slice()).map_err(|_| InvalidImprint)?;
    expected.verify(RELEASE_CTX, message, &imprint)?;
    Ok(())
}
```

For full specification, design rationale, operational security boundaries, assurance controls, and benchmarks, see [`SPEC.md`](SPEC.md), [`DESIGN.md`](DESIGN.md), [`SECURITY.md`](SECURITY.md), [`QUALITY.md`](QUALITY.md), and [`BENCHMARKS.md`](BENCHMARKS.md).
