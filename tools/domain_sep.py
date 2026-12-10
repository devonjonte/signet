#!/usr/bin/env python3
"""Static domain-separation and key-role boundary check for BLINCS (PID = 0x67)."""

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC_DIR = os.path.join(ROOT, "src")

SECRET_DOMS = {"SK_PRF", "FORS_SK", "WOTS_SK"}
PUB_DOMS = {"H_MSG_FIN", "H_MSG_KEY", "FORS_LEAF", "FORS_NODE", "FORS_ROOT", "WOTS_CHAIN", "WOTS_OTK", "HT_NODE", "HT_ROOT"}
ALL_DOMS = SECRET_DOMS | PUB_DOMS


def dom_role(name):
    return "S" if name in SECRET_DOMS else "P"


def strip_cfg_test_items(src):
    out = []
    lines = src.splitlines()
    i = 0
    while i < len(lines):
        if re.match(r"^\s*#\[cfg\(test\)\]\s*$", lines[i]):
            i += 1
            if i < len(lines) and ";" in lines[i] and "{" not in lines[i]:
                i += 1
                continue
            depth = 0
            started = False
            while i < len(lines):
                depth += lines[i].count("{") - lines[i].count("}")
                if lines[i].count("{") > 0:
                    started = True
                i += 1
                if started and depth <= 0:
                    break
            continue
        out.append(lines[i])
        i += 1
    return "\n".join(out)


def parse_spec_contexts(spec_text):
    m = re.search(r"## (?:\d+\.\s+)?Key-[Dd]erivation [Cc]ontexts(.*?)(?=\n## |\Z)", spec_text, re.S)
    if not m:
        return None, ["Key-derivation contexts table not found in SPEC.md"]
    rows = re.findall(r'^\|\s*`([A-Z0-9_]+)`\s*\|\s*`"([^"]+)"`\s*\|', m.group(1), re.M)
    out, errs = {}, []
    for name, val in rows:
        if name in out:
            errs.append(f"duplicate SPEC.md context row for {name}")
        out[name] = val
    return out, errs


def parse_spec_domains(spec_text):
    m = re.search(r"## (?:\d+\.\s+)?Keyed BLAKE3 Domains(.*?)(?=\n## |\Z)", spec_text, re.S)
    if not m:
        return None, ["Keyed BLAKE3 Domains table not found in SPEC.md"]
    rows = re.findall(r"^\|\s*`(S|P)`\s*\|\s*`0x([0-9A-Fa-f]+)\s+([A-Z0-9_]+)`\s*\|", m.group(1), re.M)
    out, errs = {}, []
    for role, tag_hex, name in rows:
        tag = int(tag_hex, 16)
        if tag in out:
            errs.append(f"duplicate SPEC.md domain tag 0x{tag:x}")
        out[tag] = (name, role)
    return out, errs


def check_static(params_src, spec_text, shipped_sources, verify_src):
    errors = []

    # 1. Exact 1-to-1 CTX_* equality between src/params.rs and SPEC.md.
    ctxs = re.findall(r'const\s+CTX_([A-Z0-9_]+)\s*:\s*&str\s*=\s*"([^"]+)";', params_src)
    if len(ctxs) != 6:
        errors.append(f"expected 6 CTX_* constants in src/params.rs, found {len(ctxs)}")
    rust_ctx_map, seen_vals = {}, {}
    for name, val in ctxs:
        if val in seen_vals:
            errors.append(f"duplicate context string {val!r} for CTX_{name} and CTX_{seen_vals[val]}")
        seen_vals[val] = name
        rust_ctx_map[name] = val

    spec_ctx_map, spec_ctx_errs = parse_spec_contexts(spec_text)
    errors.extend(spec_ctx_errs)
    if spec_ctx_map is not None and rust_ctx_map != spec_ctx_map:
        errors.append(f"src/params.rs CTX_* map != SPEC.md table (rust={sorted(rust_ctx_map.items())}, spec={sorted(spec_ctx_map.items())})")

    # 2. Exact 1-to-1 DOM_* equality across src/params.rs (secret 3) + blincs-verify (public 9) == SPEC.md (12 domains, 0x1 unused).
    s_doms = re.findall(r"const\s+DOM_([A-Z0-9_]+)\s*:\s*u64\s*=\s*(0x[0-9A-Fa-f]+|\d+);", params_src)
    v_doms = re.findall(r"const\s+DOM_([A-Z0-9_]+)\s*:\s*u64\s*=\s*(0x[0-9A-Fa-f]+|\d+);", verify_src)
    if {n for n, _ in s_doms} != SECRET_DOMS:
        errors.append(f"src/params.rs secret DOM_* {sorted(n for n, _ in s_doms)} != {sorted(SECRET_DOMS)}")
    if {n for n, _ in v_doms} != PUB_DOMS:
        errors.append(f"blincs-verify public DOM_* {sorted(n for n, _ in v_doms)} != {sorted(PUB_DOMS)}")

    rust_dom_map = {}
    for name, raw_tag in s_doms + v_doms:
        tag = int(raw_tag, 0)
        if tag == 0x1 or not (0 <= tag <= 0xC):
            errors.append(f"DOM_{name} tag 0x{tag:x} invalid (must be in 0x0..=0xC, != 0x1)")
        if tag in rust_dom_map:
            errors.append(f"duplicate DOM_* tag 0x{tag:x} for {name} and {rust_dom_map[tag]}")
        rust_dom_map[tag] = (name, dom_role(name))

    spec_dom_map, spec_dom_errs = parse_spec_domains(spec_text)
    errors.extend(spec_dom_errs)
    if spec_dom_map is not None and rust_dom_map != spec_dom_map:
        errors.append(f"DOM_* table != SPEC.md table (rust={rust_dom_map}, spec={spec_dom_map})")

    # 3. Secret key boundary: raw sk_seed never leaves SecretKey in src/params.rs.
    for rel, src in shipped_sources.items():
        if rel == "src/params.rs":
            continue
        cleaned = strip_cfg_test_items(src)
        if re.search(r"\bDOM_(?:SK_PRF|FORS_SK|WOTS_SK)\b", cleaned) and rel != "src/one_time.rs":
            errors.append(f"{rel}: direct reference to secret DOM_* outside SecretKey/one_time")
        if re.search(r"\.sk_seed\b", cleaned):
            errors.append(f"{rel}: accesses private SecretKey.sk_seed field directly")

    return errors


def main():
    params_src = open(os.path.join(SRC_DIR, "params.rs"), encoding="utf-8").read()
    spec_text = open(os.path.join(ROOT, "SPEC.md"), encoding="utf-8").read()
    verify_src = open(os.path.join(ROOT, "crates", "blincs-verify", "src", "lib.rs"), encoding="utf-8").read()
    shipped = {}
    for fn in sorted(os.listdir(SRC_DIR)):
        if fn.endswith(".rs") and fn != "test.rs":
            shipped[f"src/{fn}"] = open(os.path.join(SRC_DIR, fn), encoding="utf-8").read()
    shipped["crates/blincs-verify/src/lib.rs"] = verify_src

    errs = check_static(params_src, spec_text, shipped, verify_src)
    if errs:
        for e in errs:
            print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)
    print("domain_sep.py: PASS (6 CTX_* + 12 DOM_* [3 secret, 9 public, 0x1 unused] match SPEC.md; SecretKey boundary intact)")


if __name__ == "__main__":
    main()
