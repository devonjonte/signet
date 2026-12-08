# Canonical `BLINCS-128` (`PID = 0x62`) Test Vectors

Canonical byte-for-byte test vectors for **`BLINCS-128`** (`BLINCS-BLAKE3-q1e9-128-w4c72-f16a11-t4-7-7-14`, `PID = 0x62`, `32 B` `vk = K_V`, `24 B` `pk_seed` in sig, `[7, 7, 14]` hypertree, `16 × 2^{11}` FORS, `64 B` XOF PRF, zero-table `WOTS+C` `w = 4, L = 64, σ = 72`, 4-ary `64 B` single-block `WOTS_OTK`/`H_COMMIT`, standard BLAKE3 keyed XOF `t < 2^{58}`, `6,728`-byte checkpointed wave-major `[20×7, 16×4]` layout).

Every vector in `blincs_0x62_kat.json` is 5-way bit-exact verified across:
1. Host `blincs::Signet`
2. `#![no_std]` `blincs::CompactSignet`
3. `#![no_std]` `blincs_verify::SignetId::verify` (slice)
4. `#![no_std]` `blincs_verify::SignetId::verify_streaming` (forward-streaming `0 -> 6,728 B`)
5. Independent pure-Python standard-BLAKE3 oracle [`reference/blincs.py`](../reference/blincs.py)

## `blincs_0x62_kat.json`

- **SHA-256:** `3ee967c8585d049ffa0cc8ce94b8a21f0cfb7713bf1b1b88cfc305b378c1606f`
- **BLAKE3:**  `431e251dcedb9db813d0b2675b1356540c02c633b50f181312deff5779ff1687`
- **Vectors (`3 × 6,728 B`):** empty (`0 B`), short ASCII (`27 B`), and multi-chunk (`1,025 B`), verifying normative smallest `ctr_f` and `ctr_w < 2^{21}` plus 78 negative conformance cases (26 per vector) across every wire section.
