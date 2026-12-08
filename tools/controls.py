#!/usr/bin/env python3
"""Planted-fault positive controls for BLINCS-128 (PID = 0x62).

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
        "SignetId::verify_bytes enforces verify_core() result",
        "src/lib.rs",
        "        if verify_core(&kv_eng, &self.bytes, &mu, sig) { Ok(()) } else { Err(InvalidImprint) }",
        "        let _ = (&kv_eng, &self.bytes, &mu, sig);\n        Ok(())",
        "exhaustive_negative_tamper_and_suf_cma_checks",
        [],
    ),
    (
        "imprint_with rejects producer mutating length or bytes across passes",
        "src/lib.rs",
        "        if len1 != recheck.total_bytes || !ct_eq_32(&r, &recheck.recheck_salt) {\n            return Err(ImprintError::StreamChanged);\n        }",
        "        let _ = (len1, recheck.total_bytes, recheck.recheck_salt);",
        "streaming_imprint_with_and_verify_with_reject_mutation",
        [],
    ),
    (
        "Streaming Sink::update feeds bytes into Hasher",
        "src/content.rs",
        "        let _ = self.0.push(bytes);",
        "        let _ = bytes;",
        "streaming_imprint_with_and_verify_with_reject_mutation",
        [],
    ),
    (
        "Streaming Sink::write feeds bytes into Hasher",
        "src/content.rs",
        "        if !self.0.push(buf) {",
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
        "canonical_blincs_0x62_kat_vectors_verify_slice_and_streaming",
        ["-p", "blincs-verify"],
    ),
    (
        "blincs-verify streaming rejects WOTS+C digit sum != 72",
        "crates/blincs-verify/src/lib.rs",
        "            if sum != WOTS_SIGMA {\n                return Err(StreamVerifyError::InvalidImprint);\n            }",
        "            let _ = (sum, WOTS_SIGMA);",
        "canonical_blincs_0x62_kat_vectors_verify_slice_and_streaming",
        ["-p", "blincs-verify"],
    ),
    (
        "blincs-verify streaming enforces constant-time 4-checkpoint and vk = K_V binding check",
        "crates/blincs-verify/src/lib.rs",
        "        if ct_eq_4_nodes_and_vk(&[computed_val0, cur_l0, cur_l1, cur_l2_lo], &ckpts, &computed_vk, &self.bytes) {\n            Ok(())\n        } else {\n            Err(StreamVerifyError::InvalidImprint)\n        }",
        "        let _ = (computed_val0, cur_l0, cur_l1, cur_l2_lo, ckpts, computed_vk, self.bytes);\n        Ok(())",
        "canonical_blincs_0x62_kat_vectors_verify_slice_and_streaming",
        ["-p", "blincs-verify"],
    ),
    (
        "blincs-verify parse_subset enforces 8-bit grinding predicate",
        "crates/blincs-verify/src/lib.rs",
        "    if (u16::from(x0[4]) & GRIND_F_MASK) != 0 {\n        return None;\n    }",
        "    let _ = GRIND_F_MASK;",
        "canonical_blincs_0x62_kat_vectors_verify_slice_and_streaming",
        ["-p", "blincs-verify"],
    ),
    (
        "Host verify_core enforces constant-time 4-checkpoint and vk = K_V binding check",
        "src/one_time.rs",
        "    ct_eq_4_nodes_and_vk(&[computed_val0, cur[16], cur[17], cur[18]], &ckpts, &computed_vk, vk)",
        "    let _ = (computed_val0, cur, ckpts, computed_vk, vk);\n    true",
        "blincs_spec_tables7_8_e2e_kats_and_78_negative_conformance_cases",
        [],
    ),
    (
        "ct_eq_4_nodes_and_vk rejects vk = K_V mismatch (binds 24-byte pk_seed)",
        "src/params.rs",
        "    let eq2 = ct_eq_32(comp_vk, vk);\n    eq0 & eq1 & eq2",
        "    let _ = (comp_vk, vk);\n    eq0 & eq1",
        "exhaustive_negative_tamper_and_suf_cma_checks",
        [],
    ),
    (
        "blincs-verify ct_eq_4_nodes_and_vk rejects vk = K_V mismatch (isolates L2_hi / pk_seed binding)",
        "crates/blincs-verify/src/lib.rs",
        "    let eq2 = Hash::from_bytes(*comp_vk) == *vk;\n    eq0 & eq1 & eq2",
        "    let _ = (comp_vk, vk);\n    eq0 & eq1",
        "canonical_blincs_0x62_kat_vectors_verify_slice_and_streaming",
        ["-p", "blincs-verify"],
    ),
    (
        "CompactSignet::imprint_with_into rejects pass-2 stream mutation via ct_eq_32",
        "src/compact.rs",
        "        if len1 != recheck.total_bytes || !ct_eq_32(&r, &recheck.recheck_salt) {\n            return Err(ImprintError::StreamChanged);\n        }",
        "        let _ = (len1, recheck.total_bytes, recheck.recheck_salt);",
        "streaming_imprint_with_and_verify_with_reject_mutation",
        [],
    ),
    (
        "ARM low-stack verify_wots_low_stack executes exact WOTS+C chain steps",
        "src/one_time.rs",
        "                let start = WOTS_STEPS - digits[l][c];",
        "                let start = WOTS_STEPS;",
        "arm_low_stack_wots_matches_host_pingpong_on_kat_signatures",
        [],
    ),
    (
        "blincs-verify ARM low-stack verify_wots_slice_low_stack executes exact WOTS+C step predicate",
        "crates/blincs-verify/src/lib.rs",
        "                    if digits[l][c] >= min_d {",
        "                    if digits[l][c] > min_d {",
        "arm_low_stack_wots_matches_wide_slice_path",
        ["-p", "blincs-verify", "--lib"],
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
