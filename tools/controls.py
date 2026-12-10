#!/usr/bin/env python3
"""Planted-fault positive controls for BLINCS (SLINCS-128[BLAKE3], PID = 0x67).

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
        "SignetId::verify enforces verify_slice_body() result",
        "crates/blincs-verify/src/lib.rs",
        "        if verify_slice_body(&pub_th, self.root32(), &digest, sig) { Ok(()) } else { Err(InvalidImprint) }",
        "        let _ = (&pub_th, &digest, sig);\n        Ok(())",
        "canonical_blincs_0x67_kat_vectors_verify_slice_streaming_and_tamper",
        ["-p", "blincs-verify"],
    ),
    (
        "verify_slice_wide enforces constant-time 4-checkpoint and root32 binding check",
        "crates/blincs-verify/src/lib.rs",
        "    let computed_ckpts = [comp_fors_root, comp_ht0, comp_ht1, comp_ht2];\n    ct_eq_4_nodes_and_root32(&computed_ckpts, &ckpts, &comp_root32, vk_root32)",
        "    let computed_ckpts = [comp_fors_root, comp_ht0, comp_ht1, comp_ht2];\n    let _ = (computed_ckpts, ckpts, comp_root32, vk_root32);\n    true",
        "canonical_blincs_0x67_kat_vectors_verify_slice_streaming_and_tamper",
        ["-p", "blincs-verify"],
    ),
    (
        "ct_eq_4_nodes_and_root32 rejects vk root32 mismatch",
        "crates/blincs-verify/src/lib.rs",
        "    let eq2 = Hash::from_bytes(*comp_root32) == *vk_root32;\n    eq0 & eq1 & eq2",
        "    let _ = (comp_root32, vk_root32);\n    eq0 & eq1",
        "canonical_blincs_0x67_kat_vectors_verify_slice_streaming_and_tamper",
        ["-p", "blincs-verify"],
    ),
    (
        "verify_streaming early-rejects FORS checkpoint mismatch",
        "crates/blincs-verify/src/lib.rs",
        "        if !ct_eq_16(&comp_fors_root, &ckpts[0]) {\n            return Err(VerifyError::InvalidImprint);\n        }",
        "        let _ = (&comp_fors_root, &ckpts[0]);",
        "rejects_all_zero_and_corrupted_inputs",
        ["-p", "blincs-verify"],
    ),
    (
        "verify_streaming enforces layer-3 0xC root32 equality",
        "crates/blincs-verify/src/lib.rs",
        "                    if Hash::from_bytes(comp_root32) != *self.root32() {\n                        return Err(VerifyError::InvalidImprint);\n                    }",
        "                    let _ = comp_root32;",
        "canonical_blincs_0x67_kat_vectors_verify_slice_streaming_and_tamper",
        ["-p", "blincs-verify"],
    ),
    (
        "VerifySink::update feeds message bytes into H_msg",
        "crates/blincs-verify/src/lib.rs",
        "        self.hasher.update(bytes);\n        true",
        "        let _ = bytes;\n        true",
        "streaming_imprint_with_and_verify_with_reject_mutation",
        [],
    ),
    (
        "derive_r_h1_digest_from_stream rejects pass-2 stream mutation (Signet & CompactSignet)",
        "src/content.rs",
        "    if len1 != len2 || !ct_eq_32(&r, &r_recheck) {\n        return Err(ImprintError::StreamChanged);\n    }",
        "    let _ = (len1, len2, r_recheck);",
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
        "Randomness::initialize atomically rejects symlinks via O_NOFOLLOW",
        "src/randomness.rs",
        "        OpenOptions::new().read(true).custom_flags(O_NOFOLLOW).open(path).map_err(|e| {",
        "        OpenOptions::new().read(true).open(path).map_err(|e| {",
        "randomness_create_initialize_and_refuse_symlink",
        [],
    ),
    (
        "CompactSignet fail-closed checks h=5 Flash cache match",
        "src/compact.rs",
        '        assert!(Hash::from_bytes(a) == b, "BLINCS CompactSignet h=5 Flash cache mismatch");',
        "        let _ = (a, b);",
        "compact_signet_panics_on_corrupted_flash_cache",
        [],
    ),
    (
        "finalize_imprint pre-release self-verify catches corrupted signature",
        "src/params.rs",
        '    assert!(verify(out), "BLINCS pre-release self-verify failed");',
        '    out[0] ^= 1;\n    assert!(verify(out), "BLINCS pre-release self-verify failed");',
        "canonical_blincs_0x67_e2e_kat_five_way_parity_and_negative_matrix",
        [],
    ),
    (
        "finalize_imprint glitch-hardening catches mismatched pass-1 vs pass-2 digest",
        "src/params.rs",
        '        assert!(Hash::from_bytes(core::hint::black_box(h1)) == core::hint::black_box(h2), "BLINCS glitch-hardening: two signing passes disagreed");',
        '        let mut h2 = h2;\n        h2[0] ^= 1;\n        assert!(Hash::from_bytes(core::hint::black_box(h1)) == core::hint::black_box(h2), "BLINCS glitch-hardening: two signing passes disagreed");',
        "canonical_blincs_0x67_e2e_kat_five_way_parity_and_negative_matrix",
        ["--features", "glitch-hardening"],
    ),
]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--blake3-path", default=os.environ.get("BLINCS_BLAKE3_PATH"))
    args = p.parse_args()

    tmp = tempfile.mkdtemp(prefix="blincs_controls_")
    try:
        work = os.path.join(tmp, "repo")
        shutil.copytree(ROOT, work, ignore=shutil.ignore_patterns(".git", "target", "bench"))
        env = os.environ.copy()
        env["CARGO_TARGET_DIR"] = os.path.join(ROOT, "target")
        patch_args = ["--config", f'patch."https://github.com/devonjonte/BLAKE3.git".blake3-servil-core.path="{args.blake3_path}"'] if args.blake3_path else []

        for idx, (label, rel_path, old, new, test_name, extra_args) in enumerate(CONTROLS, 1):
            fpath = os.path.join(work, rel_path)
            orig = open(fpath, encoding="utf-8").read()
            if orig.count(old) != 1:
                sys.exit(f"CONTROL {idx} SETUP ERROR ({label}): expected 1 occurrence in {rel_path}, found {orig.count(old)}")
            open(fpath, "w", encoding="utf-8").write(orig.replace(old, new, 1))
            cmd = ["cargo", "nextest", "run", *patch_args, *extra_args, test_name]
            res = subprocess.run(cmd, cwd=work, env=env, capture_output=True, text=True)
            open(fpath, "w", encoding="utf-8").write(orig)
            if res.returncode == 0:
                sys.exit(f"CONTROL {idx} MISSED ({label}): test {test_name} still PASSED with planted fault!")
            print(f"  [{idx:2d}/{len(CONTROLS)}] CAUGHT: {label}")
        print(f"controls.py: ALL {len(CONTROLS)}/{len(CONTROLS)} planted-fault positive controls caught!")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
