//! Internal BLINCS-144 hashing engine isolating all `blake3-servil-core` single-block, 64-byte-aligned
//! `Batch` (`36 B` and `56 B`), and fixed/variable-length lockstep SIMD chain primitives behind one narrow boundary.

use crate::params::{N, WOTS_STEPS, first_n};
use blake3_servil_core::throughput::{Batch, Block, TreeHasher};
use blake3_servil_core::{BLOCK_LEN, Mode};

/// Minimum batch size routed through `Dispatch::Bulk` (below this, `Dispatch::OnCore` avoids
/// wide-unit setup overhead on tiny Merkle tail levels).
pub(crate) const BULK_BATCH_MIN: usize = 64;

/// Execution dispatch policy for `blake3-servil-core` batch operations.
#[derive(Clone, Copy)]
pub(crate) enum Dispatch {
    /// Wide bulk signing/keygen waves (uses SME2 / AVX-512 when available).
    Bulk,
    /// Small on-core verification and active-chain waves (`TreeHasher::on_this_core`).
    OnCore,
}

/// Prepare a `TreeHasher` for `key` under `dispatch`.
#[inline]
pub(crate) fn tree_hasher(key: &[u8; 32], dispatch: Dispatch) -> TreeHasher {
    match dispatch {
        Dispatch::Bulk => TreeHasher::new(Mode::Keyed(key)),
        Dispatch::OnCore => TreeHasher::new(Mode::Keyed(key)).on_this_core(),
    }
}

#[inline]
fn truncate_20(raw: &[[u8; 32]], out20: &mut [[u8; N]]) {
    assert_eq!(raw.len(), out20.len());
    for (dst, src) in out20.iter_mut().zip(raw.iter()) {
        *dst = first_n(src);
    }
}

/// Prepared keyed hashing engine for public BLINCS-144 tree and chain operations (`06`–`0A`).
pub(crate) struct HashEngine {
    hasher: TreeHasher,
}

impl HashEngine {
    pub(crate) fn new(key: [u8; 32], dispatch: Dispatch) -> Self {
        Self { hasher: tree_hasher(&key, dispatch) }
    }

    /// Hash a single-block (`<= 64`-byte) message using the prepared `TreeHasher` key schedule.
    #[inline]
    pub(crate) fn hash_short(&self, bytes: &[u8]) -> [u8; 32] {
        assert!(bytes.len() <= BLOCK_LEN);
        *self.hasher.hash(bytes).as_bytes()
    }

    /// Hash a single-block (`<= 64`-byte) message and truncate to `N = 20` bytes.
    #[inline]
    pub(crate) fn hash_short_n(&self, bytes: &[u8]) -> [u8; N] {
        first_n(&self.hash_short(bytes))
    }

    /// Populate `blocks` via `Batch::from_blocks_with` (enforcing zero padding past `msg_len`)
    /// and hash all `blocks.len()` messages into 20-byte digests via `TreeHasher::hash_many`.
    pub(crate) fn hash_many_with_n(
        &self,
        blocks: &mut [Block],
        msg_len: usize,
        scratch: &mut [[u8; 32]],
        out20: &mut [[u8; N]],
        mut write_msg: impl FnMut(usize, &mut [u8]),
    ) {
        let count = blocks.len();
        assert!(msg_len <= BLOCK_LEN);
        assert_eq!(count, out20.len());
        if count == 0 {
            return;
        }
        if count == 1 {
            let mut single = [0u8; BLOCK_LEN];
            write_msg(0, &mut single[..msg_len]);
            out20[0] = self.hash_short_n(&single[..msg_len]);
            return;
        }
        let batch = Batch::from_blocks_with(blocks, msg_len, write_msg);
        let raw = &mut scratch[..count];
        self.hasher.hash_many(&batch, raw);
        truncate_20(raw, out20);
    }

    /// Advance `prefixes.len()` 36-byte Winternitz chains (`prefix12 || le32(p) || state20`)
    /// from `p = 0` by `steps` fixed iterations in lockstep SIMD via `TreeHasher::hash_many`.
    pub(crate) fn advance_chains_fixed(&self, prefixes: &[[u8; 12]], states: &mut [[u8; N]], steps: u32, blocks: &mut [Block], scratch: &mut [[u8; 32]]) {
        let count = prefixes.len();
        assert_eq!(count, states.len());
        assert!(blocks.len() >= count && scratch.len() >= count);
        assert!(steps <= u32::from(WOTS_STEPS), "Winternitz chain steps exceed WOTS_STEPS");
        if count == 0 || steps == 0 {
            return;
        }
        let blk_slice = &mut blocks[..count];
        let raw = &mut scratch[..count];
        for pos in 0..steps {
            let pos_le = pos.to_le_bytes();
            if count == 1 {
                let mut single = [0u8; 36];
                single[..12].copy_from_slice(&prefixes[0]);
                single[12..16].copy_from_slice(&pos_le);
                single[16..36].copy_from_slice(&states[0]);
                states[0] = self.hash_short_n(&single);
            } else {
                let batch = Batch::from_blocks_with(blk_slice, 36, |i, dst| {
                    dst[..12].copy_from_slice(&prefixes[i]);
                    dst[12..16].copy_from_slice(&pos_le);
                    dst[16..36].copy_from_slice(&states[i]);
                });
                self.hasher.hash_many(&batch, raw);
                truncate_20(raw, states);
            }
        }
    }

    /// Zero-allocation stack-batched variable-length Winternitz chain advancement for up to
    /// `MAX_CHAINS` chains (`init_hdrs[i]` carries the 12-byte prefix + starting position `le32(p_0)`).
    pub(crate) fn advance_chains_varlen<const MAX_CHAINS: usize>(&self, init_hdrs: &[[u8; 16]], init_states: &[[u8; N]], steps: &[u32], out20: &mut [[u8; N]]) {
        let mut blocks = [Block::ZERO; MAX_CHAINS];
        let mut scratch = [[0u8; 32]; MAX_CHAINS];
        self.advance_chains_varlen_with_scratch::<MAX_CHAINS>(init_hdrs, init_states, steps, &mut blocks, &mut scratch, out20);
    }

    /// Variable-length Winternitz chain advancement using caller-provided `blocks` and `scratch`
    /// buffers (avoids putting large `Block` arrays on the stack during bulk signing).
    pub(crate) fn advance_chains_varlen_with_scratch<const MAX_CHAINS: usize>(
        &self,
        init_hdrs: &[[u8; 16]],
        init_states: &[[u8; N]],
        steps: &[u32],
        blocks: &mut [Block],
        scratch: &mut [[u8; 32]],
        out20: &mut [[u8; N]],
    ) {
        let count = init_hdrs.len();
        assert!(count <= MAX_CHAINS);
        assert_eq!(count, init_states.len());
        assert_eq!(count, steps.len());
        assert_eq!(count, out20.len());
        assert!(blocks.len() >= count && scratch.len() >= count);

        let mut pos = [0u32; MAX_CHAINS];
        let mut rem = [0u32; MAX_CHAINS];
        let mut active = [0usize; MAX_CHAINS];
        let mut active_len = 0usize;

        for i in 0..count {
            out20[i] = init_states[i];
            pos[i] = u32::from_le_bytes(init_hdrs[i][12..16].try_into().unwrap());
            rem[i] = steps[i];
            assert!(pos[i].checked_add(steps[i]).is_some_and(|end| end <= u32::from(WOTS_STEPS)), "Winternitz chain position + steps exceeds WOTS_STEPS");
            if steps[i] > 0 {
                active[active_len] = i;
                active_len += 1;
            }
        }

        while active_len > 0 {
            if active_len == 1 {
                let idx = active[0];
                let mut single = [0u8; 36];
                single[..12].copy_from_slice(&init_hdrs[idx][..12]);
                single[12..16].copy_from_slice(&pos[idx].to_le_bytes());
                single[16..36].copy_from_slice(&out20[idx]);
                out20[idx] = self.hash_short_n(&single);
                pos[idx] += 1;
                rem[idx] -= 1;
                if rem[idx] == 0 {
                    active_len = 0;
                }
            } else {
                let batch = Batch::from_blocks_with(&mut blocks[..active_len], 36, |k, dst| {
                    let idx = active[k];
                    dst[..12].copy_from_slice(&init_hdrs[idx][..12]);
                    dst[12..16].copy_from_slice(&pos[idx].to_le_bytes());
                    dst[16..36].copy_from_slice(&out20[idx]);
                });
                self.hasher.hash_many(&batch, &mut scratch[..active_len]);
                let mut next_active = 0usize;
                for k in 0..active_len {
                    let idx = active[k];
                    out20[idx] = first_n(&scratch[k]);
                    pos[idx] += 1;
                    rem[idx] -= 1;
                    if rem[idx] > 0 {
                        active[next_active] = idx;
                        next_active += 1;
                    }
                }
                active_len = next_active;
            }
        }
    }
}
