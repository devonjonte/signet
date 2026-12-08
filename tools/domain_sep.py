#!/usr/bin/env python3
"""Static domain-separation and key-role boundary check for BLINCS-128 (PID = 0x63)."""

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC_DIR = os.path.join(ROOT, "src")

SECRET_DOMS = {"FORS_PRF", "WOTS_PRF", "KDF_SALT"}
KV_DOMS = {"K_1", "H_SUBSET"}
PUB_DOMS = {"K_V", "FORS_LEAF", "FORS_NODE", "H_COMMIT", "WOTS_CHAIN", "WOTS_OTK", "HT_NODE", "H_WOTS"}
ALL_DOMS = SECRET_DOMS | KV_DOMS | PUB_DOMS


def dom_role(name):
    if name in SECRET_DOMS:
        return "S"
    if name in KV_DOMS:
        return "K_V"
    return "P"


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
    m = re.search(r"## (?:\d+\.\s+)?Keyed BLAKE3 Counter-Tweak Domains(.*?)(?=\n## |\Z)", spec_text, re.S)
    if not m:
        return None, ["Keyed BLAKE3 Counter-Tweak Domains table not found in SPEC.md"]
    rows = re.findall(r"^\|\s*`(S|K_V|P)`\s*\|\s*`0x([0-9A-Fa-f]+)\s+([A-Z0-9_]+)`\s*\|", m.group(1), re.M)
    out, errs = {}, []
    for role, tag_hex, name in rows:
        tag = int(tag_hex, 16)
        if tag in out:
            errs.append(f"duplicate SPEC.md domain tag 0x{tag:x}")
        out[tag] = (name, role)
    return out, errs


def check_static(params_src, spec_text, shipped_sources, verify_src=None):
    errors = []

    # 1. Exact 1-to-1 CTX_* equality between src/params.rs and SPEC.md.
    ctxs = re.findall(r'const\s+CTX_([A-Z0-9_]+)\s*:\s*&str\s*=\s*"([^"]+)";', params_src)
    if len(ctxs) != 7:
        errors.append(f"expected 7 CTX_* constants in src/params.rs, found {len(ctxs)}")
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

    # 2. Exact 1-to-1 DOM_* equality between src/params.rs and SPEC.md (all 13 domains 0x1..=0xD).
    doms = re.findall(r"const\s+DOM_([A-Z0-9_]+)\s*:\s*u64\s*=\s*(0x[0-9A-Fa-f]+|\d+);", params_src)
    dom_names = {n for n, _ in doms}
    if dom_names != ALL_DOMS:
        errors.append(f"DOM_* constants {sorted(dom_names)} != expected {sorted(ALL_DOMS)}")
    rust_dom_map = {}
    for name, raw_tag in doms:
        tag = int(raw_tag, 0)
        if not (1 <= tag <= 0xD):
            errors.append(f"DOM_{name} tag 0x{tag:x} outside 0x1..=0xD")
        if tag in rust_dom_map:
            errors.append(f"duplicate DOM_* tag 0x{tag:x} for {name} and {rust_dom_map[tag]}")
        rust_dom_map[tag] = (name, dom_role(name))

    spec_dom_map, spec_dom_errs = parse_spec_domains(spec_text)
    errors.extend(spec_dom_errs)
    if spec_dom_map is not None and rust_dom_map != spec_dom_map:
        errors.append(f"src/params.rs DOM_* table != SPEC.md table (rust={rust_dom_map}, spec={spec_dom_map})")

    # 3. Verify standalone #![no_std] blincs-verify defines exact non-secret DOM_* set (10 domains).
    if verify_src is not None and spec_dom_map is not None:
        v_doms = {
            int(t, 0): (n, dom_role(n))
            for n, t in re.findall(r"const\s+DOM_([A-Z0-9_]+)\s*:\s*u64\s*=\s*(0x[0-9A-Fa-f]+|\d+);", verify_src)
        }
        want_v = {t: v for t, v in spec_dom_map.items() if v[1] != "S"}
        if v_doms != want_v:
            errors.append(f"blincs-verify DOM_* {v_doms} != expected {want_v}")

    # 4. Structural key-role boundary: SecretKey never exports a raw key or HashEngine, and secret
    # DOM_* tags (FORS_PRF, WOTS_PRF, KDF_SALT) appear ONLY inside src/params.rs.
    sec_impl = re.search(r"impl\s+SecretKey\s*\{(.*?)\n\}", params_src, re.S)
    if not sec_impl or re.search(r"\bfn\s+(?:engine|hasher)\b|->\s*(?:HashEngine|TreeHasher)\b", sec_impl.group(1)):
        errors.append("SecretKey must not expose a raw HashEngine/TreeHasher (use narrow secret-domain methods)")
    for rel, src in shipped_sources.items():
        code = strip_cfg_test_items(src)
        for name in re.findall(r"\bDOM_([A-Z0-9_]+)\b", code):
            if name in SECRET_DOMS and rel != "src/params.rs":
                errors.append(f"{rel}: secret domain DOM_{name} referenced outside SecretKey in src/params.rs")

    return errors


def self_test(params_src, spec_text, shipped_sources, verify_src):
    bad_ctx = params_src.replace(
        '"BLINCS-BLAKE3-q1e9-128-w4c72-f16a10-t4-7-8-16 secret seed"',
        '"BLINCS 2026-12-08 randomness: mix"',
        1,
    )
    if not any("duplicate context string" in e for e in check_static(bad_ctx, spec_text, shipped_sources, verify_src)):
        raise RuntimeError("self-test failed: duplicate CTX diagnostic not triggered")

    bad_dom = params_src.replace("DOM_KDF_SALT: u64 = 0xD;", "DOM_KDF_SALT: u64 = 0xC;", 1)
    if not any("duplicate DOM_* tag" in e for e in check_static(bad_dom, spec_text, shipped_sources, verify_src)):
        raise RuntimeError("self-test failed: duplicate DOM tag diagnostic not triggered")

    bad_role = dict(shipped_sources)
    bad_role["src/few_time.rs"] = bad_role["src/few_time.rs"] + "\nlet _ = DOM_FORS_PRF;\n"
    if not check_static(params_src, spec_text, bad_role, verify_src):
        raise RuntimeError("self-test failed: secret-domain boundary leak escaped")


def main():
    params_src = open(os.path.join(SRC_DIR, "params.rs")).read()
    spec_text = open(os.path.join(ROOT, "SPEC.md")).read()
    verify_src = open(os.path.join(ROOT, "crates", "blincs-verify", "src", "lib.rs")).read()
    shipped = {
        f"src/{fn}": open(os.path.join(SRC_DIR, fn)).read()
        for fn in sorted(os.listdir(SRC_DIR))
        if fn.endswith(".rs")
    }
    self_test(params_src, spec_text, shipped, verify_src)
    errs = check_static(params_src, spec_text, shipped, verify_src)
    if errs:
        for e in errs:
            print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)
    print("domain_sep.py: PASS (7 CTX_* + 13 DOM_* 0x1..=0xD + blincs-verify 10-domain parity + SecretKey boundary + 3 self-tests)")


if __name__ == "__main__":
    main()
