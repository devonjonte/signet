#!/usr/bin/env python3
"""Servil Software Factory Causal Testing — Half 1: Deterministic Red->Green Split Check.

Given a commit range BASE..HEAD, splits the diff mechanically into test changes vs.
shipped-code changes, applies ONLY test changes onto a clean detached worktree at BASE,
and verifies whether the affected tests produce a true semantic RED witness on BASE
before flipping GREEN on HEAD.

Modes (explicit via --mode or inferred from `Causal-Mode:` trailer in HEAD):
  fix       Strict runtime RED (or compile_fail doctest) on BASE + test_diff -> GREEN on HEAD.
            Compile errors on BASE are explicitly rejected as non-semantic kills.
  api       New public API: allows compile failure on BASE, warns that semantic verification
            must come from cross-family fault planting, and requires GREEN on HEAD.
  perf      Pure optimization: affected tests stay GREEN on BASE and HEAD.
  refactor  Pure cleanup/docs/tools: tests stay GREEN on HEAD (or compile_fail RED -> GREEN).

Usage:
    python3 tools/causal_check.py --base HEAD~1 --mode fix
    python3 tools/causal_check.py --base origin/main --json
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

TEST_FN_RE = re.compile(r"^\s*(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
ATTR_TEST_RE = re.compile(r"^\s*#\[(?:[A-Za-z0-9_:]+::)?test(?:\s*\([^)]*\))?\]")
HUNK_HDR_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
TRAILER_RE = re.compile(r"^\s*Causal-Mode:\s*(fix|api|perf|refactor)\s*$", re.IGNORECASE | re.MULTILINE)


def run(cmd, cwd, env=None, check=True):
    e = os.environ.copy()
    if env:
        e.update(env)
    r = subprocess.run(cmd, cwd=cwd, env=e, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"Command failed ({r.returncode}): {cmd}\nstdout:\n{r.stdout}\nstderr:\n{r.stderr}")
    return r


def is_whole_test_file(path):
    norm = path.replace("\\", "/")
    parts = norm.split("/")
    base = parts[-1]
    return (
        norm.startswith("tests/")
        or norm.startswith("benches/")
        or "tests" in parts[:-1]
        or base in ("test.rs", "tests.rs")
    )


def find_cfg_test_ranges(text):
    """Return list of (start_line_1idx, end_line_1idx) covering #[cfg(test)] items and doc fences."""
    lines = text.splitlines()
    ranges = []
    i = 0
    n = len(lines)
    while i < n:
        stripped = lines[i].strip()
        if stripped.startswith("#[cfg(test)]"):
            start = i + 1
            j = i + 1
            depth = 0
            saw_open = False
            while j < n:
                ln = lines[j]
                opens = ln.count("{")
                closes = ln.count("}")
                if opens:
                    saw_open = True
                depth += opens - closes
                if (saw_open and depth <= 0) or (not saw_open and ln.strip().endswith(";")):
                    break
                j += 1
            ranges.append((start, min(j + 1, n)))
            i = j + 1
        elif stripped.startswith("///") and "```" in stripped:
            start = i + 1
            j = i + 1
            while j < n and lines[j].strip().startswith("///"):
                if "```" in lines[j]:
                    j += 1
                    break
                j += 1
            ranges.append((start, min(j, n)))
            i = j
        else:
            i += 1
    return ranges


def in_any_range(line_no, ranges):
    return any(lo <= line_no <= hi for lo, hi in ranges)


def find_enclosing_test_fn(text, changed_lines):
    """Given a file's text and 1-indexed changed line numbers, return sorted test fn names touched."""
    lines = text.splitlines()
    n = len(lines)
    fn_spans = []
    i = 0
    while i < n:
        if ATTR_TEST_RE.match(lines[i]):
            start = i + 1
            j = i + 1
            fn_name = None
            while j < n and j <= i + 6:
                m = TEST_FN_RE.match(lines[j])
                if m:
                    fn_name = m.group(1)
                    break
                j += 1
            if fn_name:
                depth = 0
                saw_open = False
                k = j
                while k < n:
                    opens = lines[k].count("{")
                    closes = lines[k].count("}")
                    if opens:
                        saw_open = True
                    depth += opens - closes
                    if saw_open and depth <= 0:
                        break
                    k += 1
                fn_spans.append((start, min(k + 1, n), fn_name))
                i = k + 1
                continue
        i += 1

    touched = set()
    for ln in changed_lines:
        for lo, hi, name in fn_spans:
            if lo <= ln <= hi:
                touched.add(name)
    return sorted(touched)


def git_show_file(repo, rev, path):
    r = run(["git", "show", f"{rev}:{path}"], repo, check=False)
    return r.stdout if r.returncode == 0 else None


def split_diff(repo, base, head, subdir=""):
    """Split BASE..HEAD into test patch, affected test function names, and doctest flag."""
    prefix = subdir.strip("/") + "/" if subdir.strip("/") else ""
    diff_files = run(["git", "diff", "--name-only", base, head], repo).stdout.splitlines()
    test_patches = []
    affected_tests = set()
    doctests_touched = False
    code_files_touched = []

    for path in diff_files:
        if not path.endswith(".rs"):
            continue
        if prefix and not path.startswith(prefix):
            continue
        rel = path[len(prefix) :] if prefix else path
        file_diff = run(["git", "diff", "-U3", base, head, "--", path], repo).stdout
        if not file_diff.strip():
            continue
        head_text = git_show_file(repo, head, path) or ""

        if is_whole_test_file(rel):
            test_patches.append(file_diff)
            changed_lines = extract_added_line_numbers(file_diff)
            for fn in find_enclosing_test_fn(head_text, changed_lines):
                affected_tests.add(fn)
            continue

        # Inside src/**, split hunks by whether they fall inside #[cfg(test)] or doc fences.
        test_ranges = find_cfg_test_ranges(head_text)
        header_lines, hunks = parse_file_diff(file_diff)
        kept_test_hunks = []
        saw_code_hunk = False
        for hunk_lines, new_start, new_count in hunks:
            end_line = new_start + max(new_count - 1, 0)
            if new_count > 0 and all(in_any_range(ln, test_ranges) for ln in range(new_start, end_line + 1)):
                kept_test_hunks.append(hunk_lines)
                changed = list(range(new_start, end_line + 1))
                for fn in find_enclosing_test_fn(head_text, changed):
                    affected_tests.add(fn)
                if any(l.startswith("+") and "///" in l for l in hunk_lines):
                    doctests_touched = True
            else:
                saw_code_hunk = True
        if kept_test_hunks:
            test_patches.append("\n".join(header_lines + [ln for h in kept_test_hunks for ln in h]) + "\n")
        if saw_code_hunk:
            code_files_touched.append(path)

    return "".join(test_patches), sorted(affected_tests), doctests_touched, code_files_touched


def parse_file_diff(file_diff):
    lines = file_diff.splitlines()
    header = []
    hunks = []
    cur = None
    cur_meta = None
    for ln in lines:
        m = HUNK_HDR_RE.match(ln)
        if m:
            if cur is not None:
                hunks.append((cur, cur_meta[0], cur_meta[1]))
            new_start = int(m.group(3))
            new_count = int(m.group(4)) if m.group(4) is not None else 1
            cur = [ln]
            cur_meta = (new_start, new_count)
        elif cur is None:
            header.append(ln)
        else:
            cur.append(ln)
    if cur is not None:
        hunks.append((cur, cur_meta[0], cur_meta[1]))
    return header, hunks


def extract_added_line_numbers(file_diff):
    changed = []
    cur_new = 0
    for ln in file_diff.splitlines():
        m = HUNK_HDR_RE.match(ln)
        if m:
            cur_new = int(m.group(3))
            continue
        if ln.startswith("+++") or ln.startswith("---"):
            continue
        if ln.startswith("+"):
            changed.append(cur_new)
            cur_new += 1
        elif not ln.startswith("-"):
            cur_new += 1
    return changed


def has_workspace(cargo_dir):
    toml = os.path.join(cargo_dir, "Cargo.toml")
    if not os.path.exists(toml):
        return False
    return "[workspace]" in open(toml, encoding="utf-8").read()


def run_targeted_tests(work_dir, subdir, test_names, run_doctests, target_dir, runner):
    """Run targeted tests via cargo-nextest or cargo test (plus optional doctests)."""
    cargo_dir = os.path.join(work_dir, subdir) if subdir else work_dir
    ws = ["--workspace"] if has_workspace(cargo_dir) else []
    env = {"CARGO_TARGET_DIR": target_dir}
    combined_out = []
    outcome = "PASSED"
    total_run = 0

    if test_names:
        if runner == "nextest":
            expr = " | ".join(f"test(/^(?:.*::)?{re.escape(name)}$/)" for name in test_names)
            cmd = ["cargo", "nextest", "run", *ws, "--color", "never", "--locked", "--no-fail-fast", "-E", expr]
            r = run(cmd, cargo_dir, env=env, check=False)
            txt = r.stdout + "\n" + r.stderr
            combined_out.append(txt)
            m_sum = re.search(r"Summary \[[^\]]+\]\s+(\d+)\s+tests?\s+run:\s+(\d+)\s+passed(?:,\s+(\d+)\s+failed)?", txt)
            if m_sum:
                ran = int(m_sum.group(1))
                failed = int(m_sum.group(3) or "0")
                total_run += ran
                if ran == 0:
                    return "NO_TESTS_MATCHED", 0, "\n".join(combined_out)
                if failed > 0 or r.returncode == 100:
                    outcome = "RUNTIME_FAIL"
            elif r.returncode != 0:
                if "error[E" in txt or "could not compile" in txt or "aborting due to" in txt:
                    return "COMPILE_ERROR", 0, "\n".join(combined_out)
                if "0 tests run" in txt:
                    return "NO_TESTS_MATCHED", 0, "\n".join(combined_out)
                return "RUNTIME_FAIL", 0, "\n".join(combined_out)
            elif "0 tests run" in txt:
                return "NO_TESTS_MATCHED", 0, "\n".join(combined_out)
        else:
            cmd = ["cargo", "test", *ws, "--release", "--locked", "--", *test_names]
            r = run(cmd, cargo_dir, env=env, check=False)
            txt = r.stdout + "\n" + r.stderr
            combined_out.append(txt)
            matches = list(re.finditer(r"test result: (\w+)\.\s+(\d+)\s+passed;\s+(\d+)\s+failed", txt))
            if matches:
                passed = sum(int(m.group(2)) for m in matches)
                failed = sum(int(m.group(3)) for m in matches)
                total_run += passed + failed
                if total_run == 0:
                    return "NO_TESTS_MATCHED", 0, "\n".join(combined_out)
                if failed > 0 or r.returncode != 0:
                    outcome = "RUNTIME_FAIL"
            elif r.returncode != 0:
                if "error[E" in txt or "could not compile" in txt or "aborting due to" in txt:
                    return "COMPILE_ERROR", 0, "\n".join(combined_out)
                return "RUNTIME_FAIL", 0, "\n".join(combined_out)
            else:
                return "NO_TESTS_MATCHED", 0, "\n".join(combined_out)

    if run_doctests and outcome == "PASSED":
        r = run(["cargo", "test", *ws, "--doc", "--locked"], cargo_dir, env=env, check=False)
        txt = r.stdout + "\n" + r.stderr
        combined_out.append(txt)
        matches = list(re.finditer(r"test result: (\w+)\.\s+(\d+)\s+passed;\s+(\d+)\s+failed", txt))
        if matches:
            passed = sum(int(m.group(2)) for m in matches)
            failed = sum(int(m.group(3)) for m in matches)
            total_run += passed + failed
            if failed > 0:
                outcome = "RUNTIME_FAIL"
        elif r.returncode != 0:
            outcome = "COMPILE_ERROR"

    if total_run == 0 and not test_names and not run_doctests:
        return "NO_TESTS_MATCHED", 0, "\n".join(combined_out)

    return outcome, total_run, "\n".join(combined_out)


def infer_mode(repo, base, head):
    # Inspect non-merge commits in base..head so GitHub's synthetic PR merge commit
    # at HEAD does not hide trailers, while a trailing refactor/perf commit cannot
    # weaken an earlier fix/api commit in the same PR (strictest mode wins).
    raw = run(["git", "log", "--no-merges", "--format=%B%x00", f"{base}..{head}"], repo).stdout
    commits = [c for c in raw.split("\x00") if c.strip()]
    if not commits:
        msg = run(["git", "log", "-1", "--format=%B", head], repo).stdout
        m = TRAILER_RE.search(msg)
        return m.group(1).lower() if m else "fix"
    rank = {"refactor": 0, "perf": 1, "api": 2, "fix": 3}
    best = "refactor"
    for c in commits:
        m = TRAILER_RE.search(c)
        mode = m.group(1).lower() if m else "fix"
        if rank[mode] > rank[best]:
            best = mode
    return best


def check_causal(repo, base, head, mode, target_dir, subdir="", runner="nextest"):
    t0 = time.perf_counter()
    test_patch, test_names, doctests_touched, code_files = split_diff(repo, base, head, subdir=subdir)

    verdict = {
        "mode": mode,
        "base": base,
        "head": head,
        "affected_tests": test_names,
        "doctests_touched": doctests_touched,
        "code_files_touched": code_files,
        "base_outcome": None,
        "head_outcome": None,
        "passed": False,
        "detail": "",
        "elapsed_s": 0.0,
    }

    if not test_patch.strip() and not code_files:
        verdict["passed"] = True
        verdict["base_outcome"] = "SKIPPED"
        verdict["head_outcome"] = "SKIPPED"
        verdict["detail"] = "No Rust source or test changes in range (docs/tools-only commit)."
        verdict["elapsed_s"] = round(time.perf_counter() - t0, 2)
        return verdict

    if mode in ("refactor", "perf") and not test_names and not doctests_touched:
        verdict["passed"] = True
        verdict["base_outcome"] = "SKIPPED"
        verdict["head_outcome"] = "SKIPPED"
        verdict["detail"] = f"{mode.capitalize()} commit with no test changes; full suite verified separately."
        verdict["elapsed_s"] = round(time.perf_counter() - t0, 2)
        return verdict

    if not test_names and not doctests_touched:
        verdict["detail"] = (
            f"Mode `{mode}` touched shipped Rust code ({code_files}) with zero added/modified test functions or doctests. "
            "Add a causal witness test or declare `Causal-Mode: refactor` / `perf` if no behavior changed."
        )
        verdict["elapsed_s"] = round(time.perf_counter() - t0, 2)
        return verdict

    tmp_root = tempfile.mkdtemp(prefix="causal-check-")
    wt_base = os.path.join(tmp_root, "base")
    wt_head = os.path.join(tmp_root, "head")
    try:
        run(["git", "worktree", "add", "--detach", wt_base, base], repo)
        if test_patch.strip():
            patch_path = os.path.join(tmp_root, "test.patch")
            with open(patch_path, "w", encoding="utf-8") as f:
                f.write(test_patch)
            ap = run(["git", "apply", "--whitespace=nowarn", patch_path], wt_base, check=False)
            if ap.returncode != 0:
                verdict["base_outcome"] = "PATCH_CONFLICT"
                verdict["detail"] = (
                    "Could not apply test-only patch cleanly onto BASE (tests may interleave tightly with code edits): "
                    + ap.stderr.strip()
                )
                if mode == "api":
                    verdict["base_outcome"] = "COMPILE_ERROR"
                else:
                    verdict["elapsed_s"] = round(time.perf_counter() - t0, 2)
                    return verdict

        if verdict["base_outcome"] is None:
            base_out, base_ran, _ = run_targeted_tests(wt_base, subdir, test_names, doctests_touched, target_dir, runner)
            verdict["base_outcome"] = base_out
            verdict["base_tests_run"] = base_ran

        run(["git", "worktree", "add", "--detach", wt_head, head], repo)
        head_out, head_ran, _ = run_targeted_tests(wt_head, subdir, test_names, doctests_touched, target_dir, runner)
        verdict["head_outcome"] = head_out
        verdict["head_tests_run"] = head_ran

        if head_out != "PASSED" or head_ran == 0:
            verdict["detail"] = f"HEAD failed witness verification (outcome={head_out}, tests_run={head_ran})."
        elif mode == "fix":
            if verdict["base_outcome"] == "RUNTIME_FAIL":
                verdict["passed"] = True
                verdict["detail"] = f"Causal RED->GREEN confirmed ({head_ran} test(s) failed at runtime on {base} and passed on {head})."
            elif verdict["base_outcome"] == "COMPILE_ERROR":
                verdict["detail"] = (
                    "REJECTED in --mode fix: BASE + test_diff failed to compile. "
                    "A compile error is NOT a semantic kill (even a test with zero assertions fails to compile on BASE). "
                    "Test through the existing public API, or use `Causal-Mode: api` + cross-family fault planting for new APIs."
                )
            elif verdict["base_outcome"] == "PASSED":
                verdict["detail"] = (
                    "REJECTED in --mode fix: all affected tests ALREADY PASSED on BASE! "
                    "The code change did not cause these tests to go from red to green."
                )
            else:
                verdict["detail"] = f"REJECTED in --mode fix: BASE outcome was {verdict['base_outcome']}."
        elif mode == "api":
            if verdict["base_outcome"] in ("RUNTIME_FAIL", "COMPILE_ERROR"):
                verdict["passed"] = True
                verdict["detail"] = (
                    f"API mode passed (BASE={verdict['base_outcome']}, HEAD=PASSED, {head_ran} test(s)). "
                    "Reminder: verify semantic strength via cross-family fault planting (Rule 2)."
                )
            else:
                verdict["detail"] = f"REJECTED in --mode api: BASE outcome was {verdict['base_outcome']} (expected COMPILE_ERROR or RUNTIME_FAIL)."
        elif mode in ("perf", "refactor"):
            verdict["passed"] = True
            verdict["detail"] = f"{mode} commit verified GREEN on HEAD (BASE outcome={verdict['base_outcome']})."
    finally:
        run(["git", "worktree", "remove", "--force", wt_base], repo, check=False)
        run(["git", "worktree", "remove", "--force", wt_head], repo, check=False)
        shutil.rmtree(tmp_root, ignore_errors=True)

    verdict["elapsed_s"] = round(time.perf_counter() - t0, 2)
    return verdict


def main():
    ap = argparse.ArgumentParser(description="SSF Causal Testing — Half 1 deterministic red->green split check.")
    ap.add_argument("--repo", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    ap.add_argument("--subdir", default="", help="Optional Cargo crate subdirectory inside repo (e.g. reference)")
    ap.add_argument("--base", default="HEAD~1", help="Base git ref/SHA (default: HEAD~1)")
    ap.add_argument("--head", default="HEAD", help="Head git ref/SHA (default: HEAD)")
    ap.add_argument("--mode", choices=["fix", "api", "perf", "refactor"], default=None)
    ap.add_argument("--runner", choices=["nextest", "cargo-test"], default="nextest")
    ap.add_argument("--target-dir", default=None, help="Shared Cargo target dir (default: <repo>/<subdir>/target/causal)")
    ap.add_argument("--json", action="store_true", help="Emit machine-readable JSON verdict")
    args = ap.parse_args()

    repo = os.path.abspath(args.repo)
    mode = args.mode or infer_mode(repo, args.base, args.head)
    cargo_root = os.path.join(repo, args.subdir) if args.subdir else repo
    target_dir = args.target_dir or os.path.join(cargo_root, "target", "causal")
    verdict = check_causal(repo, args.base, args.head, mode, target_dir, subdir=args.subdir, runner=args.runner)

    if args.json:
        print(json.dumps(verdict, indent=2))
    else:
        status = "PASS" if verdict["passed"] else "FAIL"
        print(f"causal_check [{status}] mode={verdict['mode']} base={verdict['base_outcome']} head={verdict['head_outcome']} ({verdict['elapsed_s']}s)")
        print(f"  tests:  {verdict['affected_tests']} (doctests={verdict['doctests_touched']})")
        print(f"  detail: {verdict['detail']}")
    sys.exit(0 if verdict["passed"] else 1)


if __name__ == "__main__":
    main()
