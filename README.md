# Signet — BLINCS-160-0x5D (`BLINCS-BLAKE3-q40-192-hc16-f16-7-7-7-7-14`, `PID = 0x5D`)

**Signet** (`signet` crate, branch `blincs160-pid5d`) is a Rust implementation of **BLINCS-160-0x5D** (suite **`BLINCS-BLAKE3-q40-192-hc16-f16-7-7-7-7-14`**, **`PID = 0x5D`**, normative specification [`BLINCS160_SPEC.pdf`](https://github.com/servil-software-factory/blincs-paper/releases/tag/v2026.12), `blincs-paper` release `v2026.12`), a stateless post-quantum digital signature suite targeting **160-bit** single-user classical EU-CMA/SUF-CMA security based strictly on BLAKE3 and SPHINCS with deterministic **Hypercube constant-sum (`HC16`)** Winternitz encoding.

Each signet (signing key) is sized for a lifetime budget of **2⁴⁰ signatures** (~1.1 trillion), sitting directly on unmodified BLAKE3's 64-byte single-compression ceiling with **24-byte (`192`-bit, `6 × u32` / `3 × u64`)** tree nodes, a 5-layer `(7, 7, 7, 7, 14)` Hypercube `HC16` Winternitz hypertree (`w = 16, len = 52, Sigma = 270` exact, `384 KiB` cached layer-4 internal Merkle nodes), and a `16 × 2¹²` FORS forest (`65,536` leaves) with joint `(J, xs)` derivation from `X = H_SUBSET(K_v; mu)` (`J = low_42(X[0..8])`, 16 × 12-bit FORS indices in `X[8..32]`, power-of-2 `16 -> 8 -> 4 -> 2 -> 1` `H_COMMIT_NODE` fold) to produce fixed-length **12,272-byte imprints** (`11.984 KiB`, 8-byte aligned throughout, zero padding bits), **48-byte signet IDs** (`pk_seed || root`), zero checksum chains, zero counter-grinding loops, zero-variance verification (**1,875 exact compressions** on 0–64 B messages), native 32-byte application contexts (`ctx32`) plus ergonomic variable-length `Context` labels (`0..=255 B` via `BLAKE3_derive_key("BLINCS-ctx32-v1", ctx)`), single-pass streaming verification, and fail-closed verification (`Result<(), InvalidImprint>` / `Result<(), VerifyError>`). Signet runs strictly on the calling thread (`blake3-servil-core`, zero background worker threads), accompanied by standalone `#![no_std]`, zero-alloc, zero-ROM-table verifier crate `crates/signet-verify` (running `blake3-servil-core` with `default-features = false` on 64-bit little-endian `x86_64`/`aarch64`/`riscv64` targets and pure-Rust `blake3 = "=1.8.7"` on `wasm32`, `thumbv7em`, and other targets).

> **Pre-1.0: Experimental & Unsupported.**
>
> - **It may change.** `signet 0.1.0` (`BLINCS-160-0x5D`, `PID = 0x5D`) is under active development. Wire formats, context strings, and APIs may change incompatibly before 1.0. There is no commitment to bug fixes or security support.
> - **No independent human cryptographic audit has been performed.** Do not rely on Signet / BLINCS-160-0x5D to protect high-value assets yet.
> - **Its hash dependency is not upstream BLAKE3.** Signet depends on [`blake3-servil-core`](https://github.com/servil-software-factory/BLAKE3), Servil Software Factory's single-threaded BLAKE3 implementation. It is a separate crate from upstream [`blake3`](https://github.com/BLAKE3-team/BLAKE3).
> - **Physical glitch hardening (recommended for exposed hardware):** Default signing includes `KDF_SALT` / `PRF_PAIR` DFA re-checking (`+0.024%`) and pre-release `Verify` (`+0.31%`). For physically exposed signing deployments where voltage/clock/laser glitch attacks are in scope, enable Cargo feature **`glitch-hardening`** (off by default) to run independent double signing with a secret-keyed permuted Pass-2 traversal order and redundant constant-time equality verification.

## Parameters at a glance

| Parameter | Value |
|---|---|
| Suite identifier / `PID` | `BLINCS-BLAKE3-q40-192-hc16-f16-7-7-7-7-14` (`PID = 0x5D`) |
| Security target | 160-bit single-user classical EU-CMA/SUF-CMA (`q_s <= 2^40`) |
| Public node width ($n$) | `24` bytes (`192` bits = `6 × u32` = `3 × u64`) |
| Verifying key (`SignetId`) | `48` bytes (`pk_seed \|\| root`); derived `K_v = KDF_VK(P; root)` cached once per handle |
| Signature (`Imprint`) | **`12,272` bytes** (`11.984 KiB`, 8-byte aligned, zero padding bits) |
| Persisted master seed | `32` bytes (expands deterministically to independent `S` and `pk_seed`) |
| Lifetime signing budget | $q_s \le 2^{40}$ signatures per signet (`1,099,511,627,776`) |
| FORS forest | $k = 16$ binary trees × height $a = 12$ (`65,536` leaves); 16-leaf power-of-2 `H_COMMIT_NODE` fold |
| Hypertree | 5 layers, heights `(7, 7, 7, 7, 14)` (`42`-bit bottom address `J`), Hypercube `HC16` (`w = 16, len = 52`, max steps `15`, exact sum `Sigma = 270`) |
| Optional layer-4 cache | `16,383` internal nodes (`393,192` bytes; `384 KiB` 1-indexed heap in `Signet`) |
| Exact zero-variance BLAKE3 compressions (`64 B` msg) | `KeyGen = 14,057,471`; `Sign = 604,532` (`606,407` with self-verify); `Verify = 1,875` exact |

## Quick Start

```rust
use signet::{Context, Imprint, InvalidImprint, Randomness, SEED_LEN, SIGNET_ID_LEN, Signet, SignetId, VerifyError};

const RELEASE_CTX: Context<'static> = Context::new(b"example.org release manifest v1");

fn main() -> Result<(), VerifyError> {
    Randomness::create("signet.salt")?;
    let rng = Randomness::initialize("signet.salt")?;
    let publisher = Signet::generate(&rng)?;
    let pinned_id_bytes: [u8; SIGNET_ID_LEN] = *publisher.id().as_bytes(); // 48 bytes

    let message = b"hello, BLINCS-160-0x5D";
    let wire = publisher.imprint(&rng, RELEASE_CTX, message).as_bytes().to_vec(); // 12,272 bytes

    let expected = SignetId::from_bytes(&pinned_id_bytes);
    let imprint = Imprint::try_from(wire.as_slice()).map_err(|_| InvalidImprint)?;
    expected.verify(RELEASE_CTX, message, &imprint)?;
    Ok(())
}
```

For full specification, design rationale, operational security boundaries, assurance controls, and benchmarks, see [`SPEC.md`](SPEC.md), [`DESIGN.md`](DESIGN.md), [`SECURITY.md`](SECURITY.md), [`QUALITY.md`](QUALITY.md), and [`BENCHMARKS.md`](BENCHMARKS.md).
