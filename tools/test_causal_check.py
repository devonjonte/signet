#!/usr/bin/env python3
"""Planted-fault self-tests for tools/causal_check.py (SSF Manual Ch. 2).

Verifies that causal_check.py itself catches every failure mode:
  1. Genuine RED -> GREEN fix in integration tests is ACCEPTED in --mode fix.
  2. Genuine RED -> GREEN fix in module-scoped src/test.rs is ACCEPTED in --mode fix.
  3. Vacuous test (already green on BASE) is REJECTED in --mode fix.
  4. Compile-only failure on BASE (new public API) is REJECTED in --mode fix and ACCEPTED in --mode api.
  5. Broken fix (stays RED on HEAD) is REJECTED.
  6. #[ignore]d / zero-executed witness test is REJECTED.
  7. Pure refactor commit (no test changes) is ACCEPTED in --mode refactor.
"""

import os
import shutil
import subprocess
import sys
import tempfile

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "causal_check.py")


def sh(cmd, cwd, check=True):
    env = os.environ.copy()
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    r = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"cmd failed ({r.returncode}): {cmd}\n{r.stdout}\n{r.stderr}")
    return r


def make_tiny_repo(root):
    sh(["git", "init", "-b", "main"], root)
    sh(["git", "config", "user.name", "Test"], root)
    sh(["git", "config", "user.email", "t@e.invalid"], root)
    os.makedirs(os.path.join(root, "src"), exist_ok=True)
    os.makedirs(os.path.join(root, "tests"), exist_ok=True)
    open(os.path.join(root, "Cargo.toml"), "w").write(
        '[package]\nname = "tiny"\nversion = "0.1.0"\nedition = "2024"\n'
    )
    open(os.path.join(root, "src", "lib.rs"), "w").write(
        "#[cfg(test)]\nmod test;\n\npub fn add_one(x: u32) -> u32 {\n    x\n}\n"
    )
    open(os.path.join(root, "src", "test.rs"), "w").write(
        "#[test]\nfn unit_smoke() {\n    let _ = crate::add_one(0);\n}\n"
    )
    open(os.path.join(root, "tests", "basic.rs"), "w").write(
        "#[test]\nfn smoke() {\n    let _ = tiny::add_one(0);\n}\n"
    )
    sh(["cargo", "generate-lockfile"], root)
    sh(["git", "add", "."], root)
    sh(["git", "commit", "-m", "base"], root)


def run_causal(repo, target_dir, mode=None):
    cmd = [sys.executable, SCRIPT, "--repo", repo, "--base", "HEAD~1", "--head", "HEAD", "--target-dir", target_dir]
    if mode:
        cmd += ["--mode", mode]
    return subprocess.run(cmd, capture_output=True, text=True)


def expect(cond, msg):
    if not cond:
        raise RuntimeError(f"SELF-TEST FAILED: {msg}")


def main():
    tmp = tempfile.mkdtemp(prefix="causal-selftest-")
    shared_target = os.path.join(tmp, "target")
    try:
        # 1. Genuine RED -> GREEN fix in tests/
        r1 = os.path.join(tmp, "r1")
        os.makedirs(r1)
        make_tiny_repo(r1)
        open(os.path.join(r1, "src", "lib.rs"), "w").write(
            "#[cfg(test)]\nmod test;\n\npub fn add_one(x: u32) -> u32 {\n    x + 1\n}\n"
        )
        open(os.path.join(r1, "tests", "basic.rs"), "w").write(
            "#[test]\nfn smoke() {\n    let _ = tiny::add_one(0);\n}\n\n"
            "#[test]\nfn add_one_increments() {\n    assert_eq!(tiny::add_one(4), 5);\n}\n"
        )
        sh(["git", "add", "."], r1)
        sh(["git", "commit", "-m", "fix add_one"], r1)
        res = run_causal(r1, shared_target, "fix")
        expect(res.returncode == 0 and "base=RUNTIME_FAIL head=PASSED" in res.stdout, f"case 1 failed: {res.stdout} {res.stderr}")
        print("  PASS (1/7): genuine RED -> GREEN integration fix accepted")

        # 2. Genuine RED -> GREEN fix in module-scoped src/test.rs
        r2 = os.path.join(tmp, "r2")
        os.makedirs(r2)
        make_tiny_repo(r2)
        open(os.path.join(r2, "src", "lib.rs"), "w").write(
            "#[cfg(test)]\nmod test;\n\npub fn add_one(x: u32) -> u32 {\n    x + 1\n}\n"
        )
        open(os.path.join(r2, "src", "test.rs"), "w").write(
            "#[test]\nfn unit_smoke() {\n    let _ = crate::add_one(0);\n}\n\n"
            "#[test]\nfn unit_add_one_increments() {\n    assert_eq!(crate::add_one(4), 5);\n}\n"
        )
        sh(["git", "add", "."], r2)
        sh(["git", "commit", "-m", "fix add_one with src/test.rs witness"], r2)
        res = run_causal(r2, shared_target, "fix")
        expect(res.returncode == 0 and "base=RUNTIME_FAIL head=PASSED" in res.stdout, f"case 2 failed: {res.stdout} {res.stderr}")
        print("  PASS (2/7): genuine RED -> GREEN src/test.rs unit fix accepted")

        # 3. Vacuous already-green test rejected in --mode fix
        r3 = os.path.join(tmp, "r3")
        os.makedirs(r3)
        make_tiny_repo(r3)
        open(os.path.join(r3, "src", "lib.rs"), "w").write(
            "#[cfg(test)]\nmod test;\n\npub fn add_one(x: u32) -> u32 {\n    x + 1\n}\n"
        )
        open(os.path.join(r3, "tests", "basic.rs"), "w").write(
            "#[test]\nfn smoke() {\n    let _ = tiny::add_one(0);\n}\n\n"
            "#[test]\nfn vacuous() {\n    assert_eq!(2 + 2, 4);\n}\n"
        )
        sh(["git", "add", "."], r3)
        sh(["git", "commit", "-m", "vacuous test"], r3)
        res = run_causal(r3, shared_target, "fix")
        expect(res.returncode != 0 and "base=PASSED" in res.stdout, f"case 3 failed: {res.stdout} {res.stderr}")
        print("  PASS (3/7): vacuous already-green test rejected")

        # 4. Compile-only failure rejected in --mode fix, accepted in --mode api
        r4 = os.path.join(tmp, "r4")
        os.makedirs(r4)
        make_tiny_repo(r4)
        open(os.path.join(r4, "src", "lib.rs"), "w").write(
            "#[cfg(test)]\nmod test;\n\npub fn add_one(x: u32) -> u32 {\n    x\n}\npub fn add_two(x: u32) -> u32 {\n    x + 2\n}\n"
        )
        open(os.path.join(r4, "tests", "basic.rs"), "w").write(
            "#[test]\nfn smoke() {\n    let _ = tiny::add_one(0);\n}\n\n"
            "#[test]\nfn test_new_api() {\n    assert_eq!(tiny::add_two(3), 5);\n}\n"
        )
        sh(["git", "add", "."], r4)
        sh(["git", "commit", "-m", "new api"], r4)
        res_fix = run_causal(r4, shared_target, "fix")
        expect(res_fix.returncode != 0 and "base=COMPILE_ERROR" in res_fix.stdout, f"case 4a failed: {res_fix.stdout}")
        res_api = run_causal(r4, shared_target, "api")
        expect(res_api.returncode == 0 and "base=COMPILE_ERROR head=PASSED" in res_api.stdout, f"case 4b failed: {res_api.stdout}")
        print("  PASS (4/7): compile-only failure rejected in --mode fix and accepted in --mode api")

        # 5. Broken fix staying RED on HEAD rejected
        r5 = os.path.join(tmp, "r5")
        os.makedirs(r5)
        make_tiny_repo(r5)
        open(os.path.join(r5, "tests", "basic.rs"), "w").write(
            "#[test]\nfn smoke() {\n    let _ = tiny::add_one(0);\n}\n\n"
            "#[test]\nfn still_broken() {\n    assert_eq!(tiny::add_one(4), 5);\n}\n"
        )
        sh(["git", "add", "."], r5)
        sh(["git", "commit", "-m", "broken fix"], r5)
        res = run_causal(r5, shared_target, "fix")
        expect(res.returncode != 0 and "head=RUNTIME_FAIL" in res.stdout, f"case 5 failed: {res.stdout}")
        print("  PASS (5/7): broken fix staying RED on HEAD rejected")

        # 6. #[ignore]d witness test (0 executed) rejected
        r6 = os.path.join(tmp, "r6")
        os.makedirs(r6)
        make_tiny_repo(r6)
        open(os.path.join(r6, "src", "lib.rs"), "w").write(
            "#[cfg(test)]\nmod test;\n\npub fn add_one(x: u32) -> u32 {\n    x + 1\n}\n"
        )
        open(os.path.join(r6, "tests", "basic.rs"), "w").write(
            "#[test]\nfn smoke() {\n    let _ = tiny::add_one(0);\n}\n\n"
            "#[test]\n#[ignore]\nfn ignored_witness() {\n    assert_eq!(tiny::add_one(4), 5);\n}\n"
        )
        sh(["git", "add", "."], r6)
        sh(["git", "commit", "-m", "ignored test"], r6)
        res = run_causal(r6, shared_target, "fix")
        expect(res.returncode != 0 and "NO_TESTS_MATCHED" in res.stdout, f"case 6 failed: {res.stdout}")
        print("  PASS (6/7): #[ignore]d zero-executed witness rejected")

        # 7. Pure refactor commit with Causal-Mode trailer accepted
        r7 = os.path.join(tmp, "r7")
        os.makedirs(r7)
        make_tiny_repo(r7)
        open(os.path.join(r7, "src", "lib.rs"), "w").write(
            "#[cfg(test)]\nmod test;\n\npub fn add_one(x: u32) -> u32 {\n    let y = x;\n    y\n}\n"
        )
        sh(["git", "add", "."], r7)
        sh(["git", "commit", "-m", "pure refactor\n\nCausal-Mode: refactor"], r7)
        res = run_causal(r7, shared_target, None)
        expect(res.returncode == 0 and "mode=refactor" in res.stdout, f"case 7 failed: {res.stdout}")
        print("  PASS (7/7): pure refactor commit accepted via Causal-Mode trailer")

        print("PASS: all 7/7 causal_check self-tests passed.")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
