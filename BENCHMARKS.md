# Benchmarks — Signet BLINCS-160-0x5A

Exact single-core measurements of **`BLINCS-BLAKE3-q40-192-hc16-7-7-7-7-14`** (`PID = 0x5A`, `13,232`-byte imprints, `48`-byte `SignetId`, exact zero-variance `1,918` Verify compressions on 0–64 B messages) linked against crates.io **`blake3-servil-core = "=0.15.0"`** (`0.15.0+17c33b53947bc29db51a058ec5f9ff304021626b`).

- **Freestanding zero-import `wasm32-unknown-unknown` (`crates/signet-verify`):** **`27.2 KiB`** `.wasm`, `0` imports, `0` ROM tables, `0` heap allocations.
- **Bare-metal Cortex-M (`thumbv7em-none-eabihf`, `opt-level = "z"`, LTO, `--gc-sections`, `0 B` `.data`/`.bss`):** `crates/signet-verify` links to **`13,505 B` Flash** (`13,410 B .text + 95 B .rodata`, zero ROM tables) and **`7,176 B` peak static stack (`7.0 KiB`)**.

## 1. Exact BLAKE3 compression counts (`64 B` message)

| Operation | `BLINCS-144-0x59` (`n = 20`, `L = 44`, `Sigma = 219`) | **`BLINCS-160-0x5A` (`n = 24`, `L = 52`, `Sigma = 270`)** | Ratio |
|---|---:|---:|---:|
| KeyGen (16,384 leaves + layer-4 cache) | `11,894,783` | **`14,057,471`** | `1.182×` |
| Sign (`64 B`, cached layer-4, core) | `546,985` | **`635,254`** | `1.161×` |
| Sign (`64 B`, including mandatory self-verify) | `548,580` | **`637,172`** | `1.161×` |
| Verify (`64 B`, exact zero-variance) | `1,595` | **`1,918`** | `1.203×` |
| Signature wire size / `VK + Sig` | `9,712 B` / `9,752 B` | **`13,232 B`** / **`13,280 B`** | `1.362×` |
| Layer-4 internal Merkle cache (`16,383` nodes) | `327,660 B` (`320 KiB`) | **`393,192 B`** (`384 KiB`) | `1.200×` |

## 2. Single-core hardware medians (`blake3-servil-core = "=0.15.0"`)

*(Populated from quiet bare-metal fleet runs via `bench/Cargo.toml` / `clocks`.)*
