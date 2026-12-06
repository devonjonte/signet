#!/usr/bin/env python3
"""Planted-fault positive controls for Signet BLINCS-128 (BLINCS-BLAKE3-q1e10-128-hc8-f16a10-soa-t3-7-7-7-14, PID = 0x5F).

Runs all mutations inside a disposable temporary copy (sharing target/ for speed),
so the main repository checkout is never modified even if interrupted.
"""

import argparse
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

CONTROLS = [
    (
        "HC8 Phase-1 prefix-sum rank update writes remaining r128 in encode_wots()",
        "src/coding.rs",
        "        r128 = win[j] - target;",
        "        let _ = target;",
        "q10a_domain_and_hc8_winternitz_kats",
    ),
    (
        "HC8 final digit v[47] receives remaining sum s_rem in encode_wots()",
        "src/coding.rs",
        "    v[WOTS_LEN - 1] = DIGITS[s_rem];",
        "    v[WOTS_LEN - 1] = 0;",
        "coding_winternitz_and_fors_indices_are_exact",
    ),
    (
        "FORS 10-bit index extraction starts at X[8..28] (not X[0..20]) in extract_fors_indices()",
        "src/coding.rs",
        "    let bytes = &x[8..28];",
        "    let bytes = &x[0..20];",
        "coding_winternitz_and_fors_indices_are_exact",
    ),
    (
        "35-bit BottomAddr masking in BottomAddr::from_word()",
        "src/params.rs",
        "        Self(word & HYPER_MASK)",
        "        Self(word)",
        "coding_winternitz_and_fors_indices_are_exact",
    ),
    (
        "Hypertree final top-root constant-time equality check (verify_mu)",
        "src/lib.rs",
        "        if ct_eq_n(&node, self.root()) { Ok(()) } else { Err(InvalidImprint) }",
        "        let _ = node;\n        Ok(())",
        "every_signature_region_is_checked",
    ),
    (
        "verify_mu_bytes rejects mismatched serialized R against expected_r",
        "src/lib.rs",
        "        if !ct_eq_32(salt, expected_r) {\n            return Err(InvalidImprint);\n        }",
        "        let _ = (salt, expected_r);",
        "verify_mu_rejects_mismatched_salt",
    ),
    (
        "Per-signature salt R bound into KDF_MSG (kdf_msg_input)",
        "src/params.rs",
        "    out[32..64].copy_from_slice(r);",
        "    let _ = r;",
        "reference_vector_roundtrip_and_determinism",
    ),
    (
        "Application ctx32 bound into KDF_MSG (kdf_msg_input)",
        "src/params.rs",
        "    out[64..96].copy_from_slice(ctx32);",
        "    let _ = ctx32;",
        "context_validation_ctx32_and_error_contracts",
    ),
    (
        "3-ary H_COMMIT_NODE promotes roots[15] into b6[5] in h_commit()",
        "src/few_time.rs",
        "    b6[5] = roots[15];",
        "    b6[5] = [0u8; N];",
        "every_signature_region_is_checked",
    ),
    (
        "3-ary H_COMMIT_NODE final h=2 combines both b2[0] and b2[1] in h_commit()",
        "src/few_time.rs",
        "    engine.hash_merkle_path(&prefix, 2, 0, &b2[0], &b2[1..2])",
        "    let _ = &prefix;\n    b2[0]",
        "every_signature_region_is_checked",
    ),
    (
        "3-ary WOTS_OTK_NODE promotes b16[15] into b6[5] in fold_wots_otk_single()",
        "src/one_time.rs",
        "    b6[5] = b16[15];",
        "    b6[5] = [0u8; N];",
        "reference_vector_roundtrip_and_determinism",
    ),
    (
        "Streaming Sink::update feeds bytes into Hasher",
        "src/content.rs",
        "        let _ = self.0.push(bytes);",
        "        let _ = bytes;",
        "streaming_imprint_with_and_verify_with_match_slices",
    ),
    (
        "Streaming Sink::write feeds bytes into Hasher",
        "src/content.rs",
        "        if !self.0.push(buf) {",
        "        let _ = buf;\n        if false {",
        "streaming_imprint_with_and_verify_with_match_slices",
    ),
    (
        "Streaming Sink detects u64::MAX overflow and poisons verification",
        "src/lib.rs",
        "        let Some((mu, _)) = hash_message_with(&k_1, |sink| produce.take().unwrap()(sink)).map_err(VerifyError::Source)? else {\n            return Err(VerifyError::Invalid);\n        };",
        "        let Some((mu, _)) = hash_message_with(&k_1, |sink| produce.take().unwrap()(sink)).map_err(VerifyError::Source)? else {\n            return Ok(());\n        };",
        "streaming_imprint_with_and_verify_with_match_slices",
    ),
    (
        "imprint_with rejects producer emitting different lengths across passes",
        "src/lib.rs",
        "        if len1 != pass2.total_bytes || !ct_eq_32(&r, &pass2.recheck_salt) {\n            return Err(ImprintError::StreamChanged);\n        }",
        "        let _ = (len1, pass2.total_bytes, pass2.recheck_salt);",
        "imprint_with_rejects_mismatched_pass_lengths",
    ),
    (
        "imprint_with rejects producer emitting different bytes of equal length via keyed H_SALT re-check",
        "src/lib.rs",
        "        if len1 != pass2.total_bytes || !ct_eq_32(&r, &pass2.recheck_salt) {\n            return Err(ImprintError::StreamChanged);\n        }",
        "        if len1 != pass2.total_bytes {\n            return Err(ImprintError::StreamChanged);\n        }",
        "imprint_with_rejects_mismatched_pass_bytes_of_equal_length",
    ),
    (
        "Randomness::initialize atomically rejects symlinks via O_NOFOLLOW",
        "src/randomness.rs",
        "        OpenOptions::new().read(true).custom_flags(O_NOFOLLOW).open(path).map_err(|e| {",
        "        OpenOptions::new().read(true).open(path).map_err(|e| {",
        "hostile_state_path_and_bad_files_are_rejected_without_clobbering",
    ),
    (
        "Randomness::initialize rejects non-regular files (directories/symlinks)",
        "src/randomness.rs",
        "    if !meta.file_type().is_file() {",
        "    if false {",
        "hostile_state_path_and_bad_files_are_rejected_without_clobbering",
    ),
    (
        "Randomness::initialize rejects non-private file permissions (mode & 0o077 != 0)",
        "src/randomness.rs",
        "        if meta.permissions().mode() & 0o077 != 0 {",
        "        if false {",
        "hostile_state_path_and_bad_files_are_rejected_without_clobbering",
    ),
    (
        "Randomness::initialize rejects state files not exactly 32 bytes",
        "src/randomness.rs",
        "    if filled != SEED_FILE_LEN {",
        "    if false {",
        "hostile_state_path_and_bad_files_are_rejected_without_clobbering",
    ),
    (
        "Randomness::create refuses to overwrite existing state file",
        "src/randomness.rs",
        "        let link_res = fs::hard_link(&tmp, path);",
        "        let link_res = fs::rename(&tmp, path);",
        "randomness_state_file_lifecycle_and_concurrency",
    ),
    (
        "SignetId::from_bytes initializes blake3-servil-core",
        "src/lib.rs",
        "    pub fn from_bytes(bytes: &[u8; SIGNET_ID_LEN]) -> Self {\n        ensure_init();",
        "    pub fn from_bytes(bytes: &[u8; SIGNET_ID_LEN]) -> Self {",
        "verify_alone_initializes_blake3_in_fresh_process",
    ),
    (
        "Signet::from_seed initializes blake3-servil-core",
        "src/lib.rs",
        "    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {\n        ensure_init();",
        "    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {",
        "signing_key_alone_initializes_blake3_in_fresh_process",
    ),
    (
        "Randomness::draw panics instead of wrapping at u64::MAX",
        "src/randomness.rs",
        '        st.count = st.count.checked_add(1).expect("randomness draw counter exhausted");',
        "        st.count = st.count.wrapping_add(1);",
        "randomness_draw_panics_on_counter_exhaustion",
    ),
    (
        "Randomness::initialize initializes blake3-servil-core",
        "src/randomness.rs",
        "    pub fn initialize(path: impl AsRef<Path>) -> io::Result<Self> {\n        ensure_init();",
        "    pub fn initialize(path: impl AsRef<Path>) -> io::Result<Self> {",
        "initialize_alone_initializes_blake3_in_fresh_process",
    ),
    (
        "signet-verify top-root constant-time equality check",
        "crates/signet-verify/src/lib.rs",
        "        if blake3_servil_core::Hash::from_bytes(pa) == blake3_servil_core::Hash::from_bytes(pb) { Ok(()) } else { Err(InvalidImprint) }",
        "        let _ = (pa, pb);\n        Ok(())",
        "reference_edge_and_kat_vectors_verify_oneshot_and_streamed",
    ),
    (
        "signet-verify backend::ensure_init initializes blake3-servil-core",
        "crates/signet-verify/src/lib.rs",
        "        blake3_servil_core::initialize();",
        "        // stripped",
        "verify_alone_initializes_blake3_in_fresh_process",
    ),
    (
        "signet-verify batched FORS climb checks odd/even child ordering in fors_verify()",
        "crates/signet-verify/src/lib.rs",
        "            let swap_mask = 0u128.wrapping_sub(u128::from(u8::try_from((g >> h) & 1).unwrap()));\n            let cur_w = u128::from_ne_bytes(src[r]);\n            let sib_w = u128::from_ne_bytes(sib);\n            let left = (cur_w & !swap_mask) | (sib_w & swap_mask);\n            let right = (sib_w & !swap_mask) | (cur_w & swap_mask);\n            dst[16..32].copy_from_slice(&left.to_ne_bytes());\n            dst[32..48].copy_from_slice(&right.to_ne_bytes());",
        "            dst[16..32].copy_from_slice(&src[r]);\n            dst[32..48].copy_from_slice(&sib);",
        "reference_edge_and_kat_vectors_verify_oneshot_and_streamed",
    ),
    (
        "signet-verify 3-ary H_COMMIT_NODE promotes cur[15] into b6[5]",
        "crates/signet-verify/src/lib.rs",
        "    b6[5] = cur[15];",
        "    b6[5] = [0u8; N];",
        "reference_edge_and_kat_vectors_verify_oneshot_and_streamed",
    ),
    (
        "0B KDF_VK binds public root into K_v (kdf_vk_input)",
        "src/params.rs",
        "    out[16..32].copy_from_slice(root);",
        "    let _ = root;",
        "reference_vector_roundtrip_and_determinism",
    ),
    (
        "05 H_SUBSET keys under derived K_v (not raw SignetId v) in verify_mu()",
        "src/lib.rs",
        "        let x = compute_subset_digest(&self.k_v, mu);",
        "        let x = compute_subset_digest(&self.bytes, mu);",
        "reference_vector_roundtrip_and_determinism",
    ),
    (
        "BottomAddr J is parsed from X = H_SUBSET(K_v; mu) (not mu) in verify_mu()",
        "src/lib.rs",
        "        let x = compute_subset_digest(&self.k_v, mu);\n        let j = BottomAddr::from_x(&x);",
        "        let x = compute_subset_digest(&self.k_v, mu);\n        let j = BottomAddr::from_x(mu);",
        "reference_vector_roundtrip_and_determinism",
    ),
    (
        "Randomness::ratchet_draw mixes per-call OS CSPRNG bytes into XOF input",
        "src/randomness.rs",
        "        input[..32].copy_from_slice(&os_bytes);",
        "        let _ = os_bytes;",
        "randomness_mix_matches_python_reference",
    ),
    (
        "Randomness::ratchet_draw overwrites ratcheting key in place (fast key erasure)",
        "src/randomness.rs",
        "        key.copy_from_slice(&out[..32]);",
        "        let _ = &out[..32];",
        "randomness_mix_matches_python_reference",
    ),
    (
        "CompactSignet::sign_from_mu panics when layer-3 vEB cache[1] != id.root()",
        "src/compact.rs",
        '        if let Some(cache) = top_cache {\n            assert!(ct_eq_n(&cache[1], self.id.root()), "internal error: layer-3 vEB cache root mismatch");\n        }',
        "        let _ = top_cache;",
        "compact_signet_rejects_mismatched_cache_root",
    ),
    (
        "CompactSignet::sign_from_mu wipes caller sig buffer before panicking on self-verification failure",
        "src/compact.rs",
        '        if self.id.verify_mu_bytes(r, mu, sig).is_err() {\n            sig.fill(0);\n            panic!("internal error: generated imprint failed self-verification");\n        }',
        '        if self.id.verify_mu_bytes(r, mu, sig).is_err() {\n            panic!("internal error: generated imprint failed self-verification");\n        }',
        "compact_signet_clears_output_buffer_when_self_verification_fails",
    ),
]


def run_nextest(workdir, target_dir, test_filter=None, blake3_path=None):
    cmd = ["cargo", "nextest", "run", "--workspace", "--no-fail-fast", "--color", "never"]
    if blake3_path:
        cmd += ["--config", f'patch.crates-io.blake3-servil-core.path="{blake3_path}"']
    else:
        cmd.append("--locked")
    if test_filter is not None:
        cmd += ["-E", f"test(/{test_filter}$/)"]
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = target_dir
    return subprocess.run(cmd, cwd=workdir, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=180)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--blake3-path", default=os.environ.get("SIGNET_BLAKE3_PATH"), help="optional local blake3-servil-core checkout patch path")
    args = p.parse_args()

    tmp_root = tempfile.mkdtemp(prefix="signet-controls-")
    work = os.path.join(tmp_root, "work")
    target_dir = os.path.join(tmp_root, "target")
    try:
        shutil.copytree(
            ROOT,
            work,
            ignore=shutil.ignore_patterns(".git", "target", "bench", "audits", "__pycache__"),
        )
        print("Baseline: checking unmutated tests pass in disposable copy...")
        base = run_nextest(work, target_dir, blake3_path=args.blake3_path)
        if base.returncode != 0:
            print(base.stdout, file=sys.stderr)
            print("FAIL: baseline tests did not pass", file=sys.stderr)
            return 1

        missed = []
        for idx, (label, rel_path, old, new, filt) in enumerate(CONTROLS, 1):
            path = os.path.join(work, rel_path)
            orig = open(path, "r", encoding="utf-8").read()
            if orig.count(old) != 1:
                print(f"FAIL: control #{idx} ({label}) pattern occurrence count = {orig.count(old)} in {rel_path}", file=sys.stderr)
                return 1
            open(path, "w", encoding="utf-8").write(orig.replace(old, new, 1))
            try:
                res = run_nextest(work, target_dir, filt, blake3_path=args.blake3_path)
            finally:
                open(path, "w", encoding="utf-8").write(orig)
            if res.returncode == 0:
                print(f"MISSED [{idx:02d}/{len(CONTROLS)}]: {label}", file=sys.stderr)
                missed.append(label)
            else:
                print(f"CAUGHT [{idx:02d}/{len(CONTROLS)}]: {label}")

        if missed:
            print(f"FAIL: {len(missed)} planted fault(s) escaped detection", file=sys.stderr)
            return 1
        print(f"ALL {len(CONTROLS)}/{len(CONTROLS)} PLANTED-FAULT CONTROLS CAUGHT.")
        return 0
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
