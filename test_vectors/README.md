# Canonical `BLINCS-128` (`PID = 0x63`) Test Vectors

Canonical byte-for-byte test vectors for **`BLINCS-128`** (`BLINCS-BLAKE3-q1e9-128-w4c72-f16a10-t4-7-8-16`, `PID = 0x63`, `32 B` `vk = K_V`, `24 B` `pk_seed` in sig, `[7, 8, 16]` hypertree, `16 × 2^{10}` FORS, `64 B` XOF PRF, zero-table `WOTS+C` `w = 4, L = 64, σ = 72`, 4-ary `64 B` single-block `WOTS_OTK`/`H_COMMIT`, standard BLAKE3 keyed XOF `t < 2^{58}`, `6,520`-byte checkpointed wave-major `[20×7, 19×1, 16×2]` layout).

Every vector in `blincs_0x63_kat.json` is 6-way bit-exact verified across:
1. Host `blincs::Signet`
2. `#![no_std]` `blincs::CompactSignet`
3. `#![no_std]` `blincs_verify::SignetId::verify` (slice)
4. `#![no_std]` `blincs_verify::SignetId::verify_streaming` (forward-streaming `0 -> 6,520 B`)
5. Independent pure-Python standard-BLAKE3 oracle [`reference/blincs.py`](../reference/blincs.py)
6. Independent C11 reference verifier (`servil-software-factory/blincs#22`)

## `blincs_0x63_kat.json`

- **SHA-256:** `7f155069d19f0be57db545e6ff30df30401f26f9434b65ffaf41010d835b0295`
- **BLAKE3:**  `35bd7794043fbed687de89f34075d6f596288c3d44bee535821af924e45c5694`
- **Vectors (`3 × 6,520 B`):** empty (`0 B`), short ASCII (`27 B`), and multi-chunk (`1,025 B`), verifying normative smallest `ctr_f` and `ctr_w < 2^{21}` plus 78 negative conformance cases (26 per vector) across every wire section.
