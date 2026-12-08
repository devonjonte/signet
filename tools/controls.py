#!/usr/bin/env python3
"""Planted-fault positive controls for BLINCS-128 (PID = 0x63).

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
        "H_SUBSET 8-bit grinding predicate checked in parse_subset()",
        "src/coding.rs",
        "    let gf = u16::from(x0[4]) & GRIND_F_MASK;\n    if gf != 0 {\n        return None;\n    }",
        "    let _ = GRIND_F_MASK;",
        "generate_and_verify_deterministic_kat_vectors",
        [],
    ),
    (
        "WOTS+C popcnt digit sum matches decode_wots_digits()",
        "src/coding.rs",
        "    let sum = lo.count_ones() + hi.count_ones() + (lo & 0xAAAA_AAAA_AAAA_AAAA).count_ones() + (hi & 0xAAAA_AAAA_AAAA_AAAA).count_ones();",
        "    let sum = lo.count_ones() + hi.count_ones();",
        "swar_wots_digit_sum_matches_decode_across_samples",
        [],
    ),
    (
        "Unified SignetId::verify_bytes enforces verify_slice_from_mu() result",
        "crates/blincs-verify/src/lib.rs",
        "        if self.verify_slice_from_mu(&kv_th, &mu, sig) { Ok(()) } else { Err(InvalidImprint) }",
        "        let _ = (&kv_th, &mu, sig);\n        Ok(())",
        "exhaustive_negative_tamper_and_suf_cma_checks",
        [],
    ),
    (
        "derive_r_mu_from_stream rejects producer mutating length or bytes across passes (Signet & CompactSignet)",
        "src/content.rs",
        "    if len1 != recheck.total_bytes || !ct_eq_32(&r, &recheck.recheck_salt) {\n        return Err(ImprintError::StreamChanged);\n    }",
        "    let _ = (len1, recheck.total_bytes, recheck.recheck_salt);",
        "streaming_imprint_with_and_verify_with_reject_mutation",
        [],
    ),
    (
        "Streaming Sink::update feeds bytes into Hasher",
        "src/content.rs",
        "        let _ = self.push(bytes);",
        "        let _ = bytes;",
        "streaming_imprint_with_and_verify_with_reject_mutation",
        [],
    ),
    (
        "Streaming Sink::write feeds bytes into Hasher",
        "src/content.rs",
        "        if !self.push(buf) {",
        "        let _ = buf;\n        if false {",
        "randomness_ratchet_and_sink_overflow_reject_fail_closed",
        [],
    ),
    (
        "Randomness::initialize atomically rejects symlinks via O_NOFOLLOW",
        "src/randomness.rs",
        "        OpenOptions::new().read(true).custom_flags(O_NOFOLLOW).open(path).map_err(|e| {",
        "        OpenOptions::new().read(true).open(path).map_err(|e| {",
        "randomness_ratchet_and_sink_overflow_reject_fail_closed",
        [],
    ),
    (
        "Randomness::initialize rejects non-private file permissions (mode & 0o077 != 0)",
        "src/randomness.rs",
        "        if meta.permissions().mode() & 0o077 != 0 {",
        "        if false {",
        "randomness_ratchet_and_sink_overflow_reject_fail_closed",
        [],
    ),
    (
        "Randomness::create refuses to overwrite existing state file via hard_link",
        "src/randomness.rs",
        "        let link_res = fs::hard_link(&tmp, path);",
        "        let link_res = fs::rename(&tmp, path);",
        "randomness_ratchet_and_sink_overflow_reject_fail_closed",
        [],
    ),
    (
        "blincs-verify streaming rejects ctr_w >= CTR_W_LIMIT (2^21)",
        "crates/blincs-verify/src/lib.rs",
        "            if *slot >= CTR_W_LIMIT {\n                return Err(StreamVerifyError::InvalidImprint);\n            }",
        "            let _ = (*slot, CTR_W_LIMIT);",
        "canonical_blincs_0x63_kat_vectors_verify_slice_and_streaming",
        ["-p", "blincs-verify"],
    ),
    (
        "blincs-verify streaming rejects WOTS+C digit sum != 72",
        "crates/blincs-verify/src/lib.rs",
        "            if wots_digit_sum(&hwots_digests[l]) != WOTS_SIGMA {\n                return Err(StreamVerifyError::InvalidImprint);\n            }",
        "            let _ = (wots_digit_sum(&hwots_digests[l]), WOTS_SIGMA);",
        "canonical_blincs_0x63_kat_vectors_verify_slice_and_streaming",
        ["-p", "blincs-verify"],
    ),
    (
        "blincs-verify streaming enforces constant-time 4-checkpoint and vk = K_V binding check",
        "crates/blincs-verify/src/lib.rs",
        "        if ct_eq_4_nodes_and_vk(&[computed_val0, cur_l0, cur_l1, cur_l2_lo], &ckpts, &computed_vk, &self.bytes) {\n            Ok(())\n        } else {\n            Err(StreamVerifyError::InvalidImprint)\n        }",
        "        let _ = (computed_val0, cur_l0, cur_l1, cur_l2_lo, ckpts, computed_vk, self.bytes);\n        Ok(())",
        "canonical_blincs_0x63_kat_vectors_verify_slice_and_streaming",
        ["-p", "blincs-verify"],
    ),
    (
        "blincs-verify parse_subset enforces 8-bit grinding predicate",
        "crates/blincs-verify/src/lib.rs",
        "    if (u16::from(x0[4]) & GRIND_F_MASK) != 0 {\n        return None;\n    }",
        "    let _ = GRIND_F_MASK;",
        "canonical_blincs_0x63_kat_vectors_verify_slice_and_streaming",
        ["-p", "blincs-verify"],
    ),
    (
        "VerifySink::update feeds message bytes into H_MSG(K_1; M) for verify_with and verify_streaming",
        "crates/blincs-verify/src/lib.rs",
        "        self.hasher.update(bytes);\n        true",
        "        let _ = bytes;\n        true",
        "differential_verify_slice_with_and_streaming_agree_on_500_mutated_and_boundary_sigs",
        [],
    ),
    (
        "Slice verify_slice_from_mu enforces constant-time 4-checkpoint and vk = K_V binding check",
        "crates/blincs-verify/src/lib.rs",
        "        ct_eq_4_nodes_and_vk(&[computed_val0, cur_l0, cur_l1, cur_l2_lo], &ckpts, &computed_vk, &self.bytes)",
        "        let _ = (computed_val0, cur_l0, cur_l1, cur_l2_lo, ckpts, computed_vk, self.bytes);\n        true",
        "blincs_spec_tables7_8_e2e_kats_and_78_negative_conformance_cases",
        [],
    ),
    (
        "blincs-verify ct_eq_4_nodes_and_vk rejects vk = K_V mismatch (isolates L2_hi / pk_seed binding)",
        "crates/blincs-verify/src/lib.rs",
        "    let eq2 = Hash::from_bytes(*comp_vk) == *vk;\n    eq0 & eq1 & eq2",
        "    let _ = (comp_vk, vk);\n    eq0 & eq1",
        "canonical_blincs_0x63_kat_vectors_verify_slice_and_streaming",
        ["-p", "blincs-verify"],
    ),
    (
        "CompactSignet::imprint_with_into routes through derive_r_mu_from_stream recheck",
        "src/compact.rs",
        "        let (r, mu) = crate::content::derive_r_mu_from_stream(&self.sk, &self.pk, opt_rand, feed)?;",
        "        let _ = feed;\n        let (r, mu) = ([0u8; 32], [0u8; 32]);",
        "streaming_imprint_with_and_verify_with_reject_mutation",
        [],
    ),
    (
        "CompactSignet glitch-hardening catches mismatched pass-1 vs pass-2 digest",
        "src/compact.rs",
        "            let (r2, mu2) = crate::content::derive_r_mu_from_slice(&self.sk, &self.pk, opt_rand, message);\n            self.sign_once(&r2, &mu2, &read_cache_node, out);\n            let h2 = *convenience::hash(out).as_bytes();",
        "            let (r2, mu2) = crate::content::derive_r_mu_from_slice(&self.sk, &self.pk, opt_rand, message);\n            self.sign_once(&r2, &mu2, &read_cache_node, out);\n            let mut h2 = *convenience::hash(out).as_bytes();\n            h2[0] ^= 1;",
        "compact_signet_nostd_roundtrip_streaming_and_boundary_sizes",
        ["--no-default-features", "--features", "glitch-hardening", "--lib"],
    ),
    (
        "blincs-verify ARM low-stack verify_wots_slice_low_stack executes exact WOTS+C step predicate",
        "crates/blincs-verify/src/lib.rs",
        "                    if digits[l][c] >= min_d {",
        "                    if digits[l][c] > min_d {",
        "arm_low_stack_wots_matches_wide_slice_path",
        ["-p", "blincs-verify", "--lib"],
    ),
    (
        "Host TopCache L2 h=0 sibling uses parity-flipped index gi2 ^ 1",
        "src/one_time.rs",
        "    sibs_l2[0] = wots_pk_from_prf_host(&pub_oc, 2, gi2 ^ 1, sib_prf_l2);",
        "    sibs_l2[0] = wots_pk_from_prf_host(&pub_oc, 2, gi2, sib_prf_l2);",
        "host_signet_compact_signet_and_blincs_verify_four_way_parity",
        [],
    ),
    (
        "blincs-verify wave-7 19-lane layout maps L2_lo at height 8 (not L2_hi height 16)",
        "crates/blincs-verify/src/lib.rs",
        "            let i2lo = usize::from(leaf[2]) >> w;\n            order_pair(&mut m_in[17], &cur[18], &sib_row[17], (i2lo & 1) != 0);\n            m_ctr[17] = t_ht_node(2, 0, h_u8, u16::try_from(i2lo >> 1).expect(\"u < 256\"));",
        "            let i2lo = usize::from(leaf[2]) >> w;\n            order_pair(&mut m_in[17], &cur[18], &sib_row[17], (i2lo & 1) != 0);\n            m_ctr[17] = t_ht_node(2, 0, 16, u16::try_from(i2lo >> 1).expect(\"u < 256\"));",
        "canonical_blincs_0x63_kat_vectors_verify_slice_and_streaming",
        ["-p", "blincs-verify"],
    ),
]


def run_control(tmp_root, target_dir, idx, desc, rel_path, old, new, test_name, extra_args):
    path = os.path.join(tmp_root, rel_path)
    with open(path, encoding="utf-8") as f:
        orig = f.read()
    count = orig.count(old)
    if count != 1:
        print(f"[ERROR] Control {idx}: expected 1 match in {rel_path}, found {count}: {desc}", file=sys.stderr)
        return False
    mutated = orig.replace(old, new, 1)
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write(mutated)
        env = os.environ.copy()
        env["CARGO_TARGET_DIR"] = target_dir
        cmd = ["cargo", "test", *extra_args, test_name]
        proc = subprocess.run(cmd, cwd=tmp_root, env=env, capture_output=True, text=True, timeout=180)
        combined = proc.stdout + "\n" + proc.stderr
        if proc.returncode == 0:
            print(f"[FAIL ] Control {idx}: planted fault SURVIVED {test_name}: {desc}", file=sys.stderr)
            return False
        if "test result: FAILED" not in combined:
            print(f"[ERROR] Control {idx}: build/non-test failure (not a test failure): {combined[-300:]}", file=sys.stderr)
            return False
        print(f"[PASS ] Control {idx:2d}: caught by {test_name} — {desc}")
        return True
    finally:
        with open(path, "w", encoding="utf-8") as f:
            f.write(orig)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--only", type=int, help="Run a single 1-based control index")
    args = ap.parse_args()

    with tempfile.TemporaryDirectory(prefix="blincs_controls_") as td:
        work = os.path.join(td, "repo")
        shutil.copytree(
            ROOT,
            work,
            ignore=shutil.ignore_patterns("target", ".git", "__pycache__"),
        )
        target_dir = os.path.join(td, "target")
        env = os.environ.copy()
        env["CARGO_TARGET_DIR"] = target_dir
        base = subprocess.run(["cargo", "test", "--workspace"], cwd=work, env=env, capture_output=True, text=True, timeout=180)
        if base.returncode != 0:
            print(f"controls.py: unmutated baseline FAILED:\n{base.stdout}\n{base.stderr}", file=sys.stderr)
            return 1
        selected = [
            (i, c) for i, c in enumerate(CONTROLS, 1) if args.only is None or i == args.only
        ]
        ok = True
        for i, (desc, rel_path, old, new, test_name, extra_args) in selected:
            if not run_control(work, target_dir, i, desc, rel_path, old, new, test_name, extra_args):
                ok = False
        if not ok:
            print("controls.py: FAILED", file=sys.stderr)
            return 1
        print(f"controls.py: PASS ({len(selected)}/{len(selected)} planted faults caught)")
        return 0


if __name__ == "__main__":
    sys.exit(main())
