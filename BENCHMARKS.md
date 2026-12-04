# Benchmarks: BLINCS-144 (`BLINCS-BLAKE3-q40-160-w32-7-7-7-7-14`, `PID = 0x57`)

Signet runs strictly single-threaded on the calling thread via `blake3-servil-core = "=0.14.0"` (zero worker threads, zero background runtime).

## Exact BLAKE3 Compression Counts (`BLINCS144_SPEC.pdf` §4.4)

| Operation | Exact formula (`c_M = c(\|M\|)`) | Min / mean / max (`0` or `64 B`) | Mean (`1 KiB` / `4 KiB`) |
|---|---|---:|---:|
| `Signet::from_seed` (`KeyGen`, `320 KiB` cache) | `16,384 * 1,104 + 16,383` | `18,104,319` (exact) | `18,104,319` |
| `Signet::imprint` (`320 KiB` cache + self-verify) | `742,467 + 3*c_M + sum_{l=0}^3 V_l` *(spec)* | `742,594` / `744,576.1` / `746,438` | `744,621.1` / `744,774.1` |
| `SignetId::verify` (zero heap alloc) | `449 + c_M + sum_{l=0}^4 V_l` | `605` / `3,082.6` / `5,410` | `3,097.6` / `3,148.6` |

*(Signet caches `K_v = KDF_VK(P; root)` inside `SignetId`, saving 1 compression on Sign and Verify.)*

## Reproducing

Run the standalone `clocks`-based single-core benchmark on a quiet measurement host:

```sh
cd bench && cargo run --release --locked
```

*(Multi-host bare-metal measurements will be recorded here once the measurement-host runs complete.)*
