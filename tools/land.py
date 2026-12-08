#!/usr/bin/env python3
"""Exact-commit landing gate for BLINCS-128 (PID = 0x62).

Runs every check required before pushing or merging:
  - clean working tree (unless --skip-clean-check)
  - Python BLAKE3 official 35-vector check
  - BLINCS-128 (PID = 0x62) canonical KAT digests (SHA-256 + BLAKE3) and Python oracle (3 vectors + 78 negative cases)
  - shipped-code safety counts + self-test (0 unsafe outside randomness.rs, 0 debug_assert!, 0 truncation allows, 0 Drop)
  - static domain separation + SPEC.md table & SecretKey boundary check (tools/domain_sep.py)
  - cargo fetch --locked + Cargo.lock BLAKE3 & SHA-256 hashsets
  - cargo fmt --all -- --check
  - cargo clippy --workspace --all-targets -- -D warnings + no_std + glitch-hardening
  - RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps + no_std
  - cargo nextest run --workspace + glitch-hardening + cargo test --doc
  - bare-metal Arm Cortex-M33 & Cortex-M55 MVE builds (`blincs-verify` + `no_std` `blincs` CompactSignet)
  - 19 planted-fault positive controls in an isolated disposable copy (tools/controls.py)
  - 7 Causal Testing self-tests (tools/test_causal_check.py)
"""

import argparse
import hashlib
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "reference"))
import blake3  # noqa: E402

KAT_PATH = os.path.join(ROOT, "test_vectors", "blincs_0x62_kat.json")
KAT_SHA256 = "3ee967c8585d049ffa0cc8ce94b8a21f0cfb7713bf1b1b88cfc305b378c1606f"
KAT_BLAKE3 = "431e251dcedb9db813d0b2675b1356540c02c633b50f181312deff5779ff1687"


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
    print("==> Checking blincs_0x62_kat.json digests (SHA-256 + BLAKE3)")
    raw = open(KAT_PATH, "rb").read()
    got_sha256 = hashlib.sha256(raw).hexdigest()
    got_blake3 = blake3.hash(raw).hex()
    if got_sha256 != KAT_SHA256:
        fail(f"blincs_0x62_kat.json SHA-256 mismatch: {got_sha256}")
    if got_blake3 != KAT_BLAKE3:
        fail(f"blincs_0x62_kat.json BLAKE3 mismatch: {got_blake3}")


def has_git_patch():
    text = open(os.path.join(ROOT, "Cargo.toml"), encoding="utf-8").read()
    return "[patch.crates-io]" in text


def main():
    if not __debug__:
        fail("tools/land.py must not be run with python -O")

    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--skip-clean-check", action="store_true")
    p.add_argument("--skip-rust", action="store_true")
    p.add_argument("--blake3-path", default=os.environ.get("BLINCS_BLAKE3_PATH"))
    args = p.parse_args()

    skipped = []
    if not args.skip_clean_check:
        st = subprocess.run(["git", "status", "--porcelain"], cwd=ROOT, capture_output=True, text=True, check=True)
        if st.stdout.strip():
            fail("working tree is not clean:\n" + st.stdout)
        sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
        print(f"Landing gate on exact commit: {sha}")
    else:
        skipped.append("clean-working-tree")

    run("BLAKE3 official test vectors (Python)", [sys.executable, "reference/blake3.py"])
    check_kat_digests()
    run("BLINCS-128 (0x62) canonical KAT + 78 negative cases (Python)", [sys.executable, "reference/blincs.py", "test_vectors/blincs_0x62_kat.json"])
    run("Shipped-code safety counts", [sys.executable, "tools/counts.py"])
    run("Shipped-code safety counts self-test", [sys.executable, "tools/counts.py", "--self-test"])
    run("Static domain separation & SecretKey boundary", [sys.executable, "tools/domain_sep.py"])

    if not args.skip_rust:
        patch_args = ["--config", f'patch.crates-io.blake3-servil-core.path="{args.blake3_path}"'] if args.blake3_path else ["--locked"]
        if not args.blake3_path:
            run("cargo fetch", ["cargo", "fetch", "--locked"])
            run("Cargo.lock hashsets (BLAKE3 + SHA-256)", [sys.executable, "tools/cargo_lock_hashsets.py"])
        else:
            skipped.append(f"locked-fetch (patched blake3-servil-core -> {args.blake3_path})")
        run("rustfmt", ["cargo", "fmt", "--all", "--", "--check"])
        run("clippy", ["cargo", "clippy", "--workspace", "--all-targets", *patch_args, "--", "-D", "warnings"])
        run("clippy (glitch-hardening)", ["cargo", "clippy", "--workspace", "--all-targets", "--features", "glitch-hardening", *patch_args, "--", "-D", "warnings"])
        run("clippy (no_std)", ["cargo", "clippy", "--no-default-features", "--lib", *patch_args, "--", "-D", "warnings"])
        run("rustdoc", ["cargo", "doc", "--workspace", "--no-deps", *patch_args], extra_env={"RUSTDOCFLAGS": "-D warnings"})
        run("rustdoc (no_std)", ["cargo", "doc", "--no-default-features", "--no-deps", *patch_args], extra_env={"RUSTDOCFLAGS": "-D warnings"})
        run("nextest", ["cargo", "nextest", "run", "--workspace", *patch_args])
        run("nextest (glitch-hardening)", ["cargo", "nextest", "run", "--workspace", "--features", "glitch-hardening", *patch_args])
        run(
            "no_std unit tests (-D warnings)",
            ["cargo", "test", "--no-default-features", "--lib", *patch_args],
            extra_env={"RUSTFLAGS": "-D warnings"},
        )
        run(
            "no_std unit tests (glitch-hardening, -D warnings)",
            ["cargo", "test", "--no-default-features", "--features", "glitch-hardening", "--lib", *patch_args],
            extra_env={"RUSTFLAGS": "-D warnings"},
        )
        run("doctests", ["cargo", "test", "--workspace", "--doc", *patch_args])
        if not args.blake3_path and not has_git_patch():
            pkg_allow = ["--allow-dirty"] if args.skip_clean_check else []
            run("cargo package blincs", ["cargo", "package", "-p", "blincs", "--locked", *pkg_allow])
            run("cargo package blincs-verify", ["cargo", "package", "-p", "blincs-verify", "--locked", *pkg_allow])
        else:
            skipped.append("cargo-package (awaiting blake3-servil-core crates.io publish)")
        run(
            "bare-metal Cortex-M33 build (blincs-verify)",
            ["cargo", "build", "-p", "blincs-verify", "--target", "thumbv8m.main-none-eabihf", "--release", *patch_args],
            extra_env={"RUSTFLAGS": "-D warnings -C target-cpu=cortex-m33"},
        )
        run(
            "bare-metal Cortex-M55 MVE build (blincs-verify)",
            ["cargo", "build", "-p", "blincs-verify", "--target", "thumbv8m.main-none-eabihf", "--release", *patch_args],
            extra_env={"RUSTFLAGS": "-D warnings -C target-cpu=cortex-m55"},
        )
        run(
            "bare-metal Cortex-M33 no_std build (blincs CompactSignet)",
            ["cargo", "build", "--no-default-features", "--target", "thumbv8m.main-none-eabihf", "--release", *patch_args],
            extra_env={"RUSTFLAGS": "-D warnings -C target-cpu=cortex-m33"},
        )
        run(
            "bare-metal Cortex-M55 MVE no_std build (blincs CompactSignet)",
            ["cargo", "build", "--no-default-features", "--target", "thumbv8m.main-none-eabihf", "--release", *patch_args],
            extra_env={"RUSTFLAGS": "-D warnings -C target-cpu=cortex-m55"},
        )
        run("planted-fault controls", [sys.executable, "tools/controls.py"])
        run("causal_check self-tests", [sys.executable, "tools/test_causal_check.py"])
    else:
        skipped.append("rust-gates")

    if skipped:
        print(f"\nGATES PASSED (skipped: {', '.join(skipped)}).")
    else:
        print("\nALL GATES PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
