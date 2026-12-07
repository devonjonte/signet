# Canonical `BLINCS-128` (`PID = 0x60`) Test Vectors

Canonical byte-for-byte test vectors for **`BLINCS-128`** (`BLINCS-BLAKE3-q1e9-128-w4c-f16a9-t4-7-8-16`, `PID = 0x60`, `[7, 8, 16]` hypertree, `16 × 2^9` FORS, zero-table `WOTS+C` `w = 4, L = 64, σ = 68`, 4-ary `64 B` single-block `WOTS_OTK`/`H_COMMIT`, standard BLAKE3 keyed XOF `t < 2^{58}`, `6,240`-byte checkpointed wave-major layout).

Every vector in `blincs_0x60_kat.json` is 5-way bit-exact verified across:
1. Host `blincs::Signet`
2. `#![no_std]` `blincs::CompactSignet`
3. `#![no_std]` `blincs_verify::SignetId::verify` (slice)
4. `#![no_std]` `blincs_verify::SignetId::verify_streaming` (forward-streaming `0 -> 6,240 B`)
5. Independent pure-Python standard-BLAKE3 oracle [`reference/blincs.py`](../reference/blincs.py)

## `blincs_0x60_kat.json`

- **SHA-256:** `9e21c2ebac22e5d40d421f6373d0a00456273015ae440fe2ef498f5722ffd66f`
- **BLAKE3:**  `00860a44c6de64c69d95a42dbaa9d0d2a4afa6fd34b9ce70c524249bd83fc038`
- **Vectors (`3 × 6,240 B`):** empty (`0 B`), short ASCII (`27 B`), and multi-chunk (`1,025 B`), verifying normative smallest `ctr_f` and `ctr_w < 2^{21}` plus negative rejection on every wire section.
