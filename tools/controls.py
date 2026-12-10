#!/usr/bin/env python3
"""Planted-fault positive controls for BLINCS (SLINCS-128[BLAKE3], PID = 0x67).

Runs every mutation inside an isolated temporary copy with its own isolated
CARGO_TARGET_DIR and bounded per-command timeouts. Every control must:
  1. Pass unmutated before fault injection.
  2. Compile cleanly with the planted fault (`cargo nextest run --no-run`).
  3. Execute the targeted test and fail with an actual test failure (never a
     compile error or zero-matched-test exit).
"""

import argparse
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TIMEOUT_SECS = 120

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
        "    if !ct_eq_16(&comp_fors_root, &ckpts[0]) {\n        return Err(VerifyError::InvalidImprint);\n    }",
        "    let _ = (&comp_fors_root, &ckpts[0]);",
        "rejects_all_zero_and_corrupted_inputs",
        ["-p", "blincs-verify"],
    ),
    (
        "verify_streaming enforces layer-3 0xC root32 equality",
        "crates/blincs-verify/src/lib.rs",
        "                if Hash::from_bytes(comp_root32) != *vk_root32 {\n                    return Err(VerifyError::InvalidImprint);\n                }",
        "                let _ = comp_root32;",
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
        "__verify_prehashed_h1 enforces constant-time R binding on streamed signing",
        "crates/blincs-verify/src/lib.rs",
        "        if Hash::from_bytes(sig_r) != *expected_r {\n            return false;\n        }",
        "        let _ = (sig_r, expected_r);",
        "streamed_self_verify_rejects_corrupted_r",
        [],
    ),
    (
        "derive_r_h1_digest_from_stream rejects pass-2 stream mutation (Signet & CompactSignet)",
        "src/content.rs",
        "    if !ct_eq_32(&r, &r_recheck) {\n        return Err(ImprintError::StreamChanged);\n    }",
        "    let _ = &r_recheck;",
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
        "Streaming Sink::push feeds all >16 KiB chunks to primary hasher",
        "src/content.rs",
        "            for chunk in bytes.chunks(SMALL_SLICE_LIMIT) {\n                self.hasher.update(chunk);\n                recheck.update(chunk);\n            }",
        "            for (idx, chunk) in bytes.chunks(SMALL_SLICE_LIMIT).enumerate() {\n                if idx == 0 { self.hasher.update(chunk); }\n                recheck.update(chunk);\n            }",
        "boundary_message_lengths_slice_streaming_and_compact_parity",
        [],
    ),
    (
        "Randomness::initialize atomically rejects symlinks via O_NOFOLLOW",
        "src/randomness.rs",
        "        OpenOptions::new().read(true).custom_flags(O_NOFOLLOW).open(path).map_err(|e| {",
        "        let _ = O_NOFOLLOW;\n        OpenOptions::new().read(true).open(path).map_err(|e| {",
        "randomness_create_initialize_and_refuse_symlink",
        [],
    ),
    (
        "Randomness::ratchet_draw overwrites run_key for forward secrecy",
        "src/randomness.rs",
        "        key.copy_from_slice(&out[..32]);",
        "        let _ = key;",
        "randomness_domain_separation_and_forward_secrecy",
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
        "    if !verify(out) {",
        "    out[0] ^= 1;\n    if !verify(out) {",
        "canonical_blincs_0x67_e2e_kat_five_way_parity_and_negative_matrix",
        [],
    ),
    (
        "finalize_imprint scrubs caller output buffer before panicking",
        "src/params.rs",
        "    if !verify(out) {\n        out.fill(0);\n        core::hint::black_box(&*out);\n        panic!(\"BLINCS pre-release self-verify failed\");\n    }",
        "    if !verify(out) {\n        panic!(\"BLINCS pre-release self-verify failed\");\n    }",
        "finalize_imprint_scrubs_output_buffer_before_panic",
        [],
    ),
    (
        "finalize_imprint glitch-hardening catches mismatched pass-1 vs pass-2 digest",
        "src/params.rs",
        "        if Hash::from_bytes(core::hint::black_box(h1)) != core::hint::black_box(h2) {",
        "        let mut h2 = h2;\n        h2[0] ^= 1;\n        if Hash::from_bytes(core::hint::black_box(h1)) != core::hint::black_box(h2) {",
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
        env["CARGO_TARGET_DIR"] = os.path.join(tmp, "target")
        patch_args = (
            ["--config", f'patch."https://github.com/servil-software-factory/BLAKE3.git".blake3-servil-core.path="{args.blake3_path}"']
            if args.blake3_path
            else []
        )

        # 1. Verify unmutated workspace passes before injecting any faults.
        base = subprocess.run(
            ["cargo", "nextest", "run", "--workspace", "--locked", *patch_args],
            cwd=work,
            env=env,
            capture_output=True,
            text=True,
            timeout=TIMEOUT_SECS,
        )
        if base.returncode != 0:
            sys.exit(f"BASELINE FAILED before fault injection:\n{base.stdout}\n{base.stderr}")

        for idx, (label, rel_path, old, new, test_name, extra_args) in enumerate(CONTROLS, 1):
            fpath = os.path.join(work, rel_path)
            orig = open(fpath, encoding="utf-8").read()
            if orig.count(old) != 1:
                sys.exit(f"CONTROL {idx} SETUP ERROR ({label}): expected 1 occurrence in {rel_path}, found {orig.count(old)}")
            open(fpath, "w", encoding="utf-8").write(orig.replace(old, new, 1))
            try:
                # 2. Mutated code MUST compile cleanly (no compile-error false positives!).
                build = subprocess.run(
                    ["cargo", "nextest", "run", "--no-run", "--locked", *patch_args, *extra_args],
                    cwd=work,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=TIMEOUT_SECS,
                )
                if build.returncode != 0:
                    sys.exit(f"CONTROL {idx} BUILD ERROR ({label}): mutated code failed to compile:\n{build.stderr}")

                # 3. Targeted test MUST execute and FAIL (at least 1 test run, >= 1 failed).
                res = subprocess.run(
                    ["cargo", "nextest", "run", "--locked", *patch_args, *extra_args, test_name],
                    cwd=work,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=TIMEOUT_SECS,
                )
            finally:
                open(fpath, "w", encoding="utf-8").write(orig)

            combined = res.stdout + "\n" + res.stderr
            if res.returncode == 0:
                sys.exit(f"CONTROL {idx} MISSED ({label}): test {test_name} still PASSED with planted fault!")
            if "FAIL [" not in combined and "failed" not in combined:
                sys.exit(f"CONTROL {idx} INVALID ({label}): exited {res.returncode} without a test failure:\n{combined}")
            print(f"  [{idx:2d}/{len(CONTROLS)}] CAUGHT: {label}")
        print(f"controls.py: ALL {len(CONTROLS)}/{len(CONTROLS)} planted-fault positive controls caught!")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
