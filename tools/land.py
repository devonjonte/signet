#!/usr/bin/env python3
"""Exact-commit landing gate for BLINCS (SLINCS-128[BLAKE3], PID = 0x67)."""

import argparse
import hashlib
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "reference"))
import blake3  # noqa: E402

KAT_PATH = os.path.join(ROOT, "test_vectors", "blincs_0x67_kat.json")
KAT_SHA256 = "b2528aaeb25925914393e03e06a376da21533a7bea757d41e4b2508587492993"
KAT_BLAKE3 = "a18b3dce541f42317e707cb49c6160aa7bd013d7d4ba3a67956a250ec7cb5358"


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def run(label, cmd, extra_env=None):
    print(f"==> {label}: {' '.join(cmd)}")
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    res = subprocess.run(cmd, cwd=ROOT, env=env)
    if res.returncode != 0:
        fail(f"{label} (exit {res.returncode})")


def check_kat_digests():
    print("==> Checking blincs_0x67_kat.json digests (SHA-256 + BLAKE3)")
    raw = open(KAT_PATH, "rb").read()
    got_sha256 = hashlib.sha256(raw).hexdigest()
    got_blake3 = blake3.hash(raw).hex()
    if got_sha256 != KAT_SHA256:
        fail(f"blincs_0x67_kat.json SHA-256 mismatch: {got_sha256}")
    if got_blake3 != KAT_BLAKE3:
        fail(f"blincs_0x67_kat.json BLAKE3 mismatch: {got_blake3}")


def main():
    if not __debug__:
        fail("tools/land.py must not be run with python -O")

    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--skip-clean-check", action="store_true")
    p.add_argument("--skip-rust", action="store_true")
    p.add_argument("--blake3-path", default=os.environ.get("BLINCS_BLAKE3_PATH"))
    args = p.parse_args()

    if not args.skip_clean_check:
        st = subprocess.run(["git", "status", "--porcelain"], cwd=ROOT, capture_output=True, text=True, check=True)
        if st.stdout.strip():
            fail("working tree is not clean:\n" + st.stdout)
        sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
        print(f"Landing gate on exact commit: {sha}")

    run("BLAKE3 official test vectors (Python)", [sys.executable, "reference/blake3.py"])
    check_kat_digests()
    run("BLINCS (0x67) canonical KAT + negative cases (Python)", [sys.executable, "reference/blincs.py", "test_vectors/blincs_0x67_kat.json"])
    run("Shipped-code safety counts", [sys.executable, "tools/counts.py"])
    run("Shipped-code safety counts self-test", [sys.executable, "tools/counts.py", "--self-test"])
    run("Static domain separation & SecretKey boundary", [sys.executable, "tools/domain_sep.py"])

    if not args.skip_rust:
        run("rustfmt", ["cargo", "fmt", "--all", "--", "--check"])
        run("clippy", ["cargo", "clippy", "--workspace", "--all-targets", "--locked", "--", "-D", "warnings"])
        run("clippy (glitch-hardening)", ["cargo", "clippy", "--workspace", "--all-targets", "--features", "glitch-hardening", "--locked", "--", "-D", "warnings"])
        run("clippy (no_std)", ["cargo", "clippy", "--no-default-features", "--lib", "--locked", "--", "-D", "warnings"])
        run("rustdoc", ["cargo", "doc", "--workspace", "--no-deps", "--locked"], extra_env={"RUSTDOCFLAGS": "-D warnings"})
        run("rustdoc (no_std)", ["cargo", "doc", "--no-default-features", "--no-deps", "--locked"], extra_env={"RUSTDOCFLAGS": "-D warnings"})
        run("nextest", ["cargo", "nextest", "run", "--workspace", "--locked"])
        run("nextest (glitch-hardening)", ["cargo", "nextest", "run", "--workspace", "--features", "glitch-hardening", "--locked"])
        run("doctests", ["cargo", "test", "--workspace", "--doc", "--locked"])
        run("bare-metal Cortex-M33 (blincs-verify)", ["cargo", "clippy", "-p", "blincs-verify", "--locked", "--target", "thumbv8m.main-none-eabihf", "--", "-D", "warnings"])
        run("bare-metal Cortex-M33 (blincs no_std)", ["cargo", "clippy", "--no-default-features", "--locked", "--target", "thumbv8m.main-none-eabihf", "--", "-D", "warnings"])
        run(
            "bare-metal Cortex-M55 MVE (blincs-verify)",
            ["cargo", "clippy", "-p", "blincs-verify", "--locked", "--target", "thumbv8m.main-none-eabihf", "--", "-D", "warnings"],
            extra_env={"RUSTFLAGS": "-C target-cpu=cortex-m55"},
        )
        run(
            "bare-metal Cortex-M55 MVE (blincs no_std)",
            ["cargo", "clippy", "--no-default-features", "--locked", "--target", "thumbv8m.main-none-eabihf", "--", "-D", "warnings"],
            extra_env={"RUSTFLAGS": "-C target-cpu=cortex-m55"},
        )
        run("Planted-fault positive controls", [sys.executable, "tools/controls.py"])
        run("Land gate self-tests", [sys.executable, "tools/test_land.py"])

    print("ALL GATES PASSED.")


if __name__ == "__main__":
    main()
