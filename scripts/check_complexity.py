#!/usr/bin/env python3
"""
Cyclomatic Complexity Gate & Ratchet Checker for idis.

Rules:
  - New / unbaselined functions must satisfy:
      Rust (.rs):              CC <= 20  (warn >= 15)
      Objective-C (.m):        CC <= 20  (warn >= 15)
      TS / MJS (.ts/.mjs/.js): CC <= 20  (warn >= 15)
      Preact JSX (.tsx):       CC <= 35  (warn >= 25)
  - Existing functions recorded in `scripts/complexity_baseline.json` may NOT
    increase above their recorded CC (ratchet: only stay equal or decrease).
  - Run `python3 scripts/check_complexity.py --update-baseline` after
    refactoring to tighten the baseline permanently.

Usage:
  python3 scripts/check_complexity.py --all
  python3 scripts/check_complexity.py --staged
  python3 scripts/check_complexity.py --files src/foo.rs web-ui/src/App.tsx
  python3 scripts/check_complexity.py --update-baseline
"""

import argparse
import json
import re
import statistics
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASELINE_PATH = ROOT / "scripts" / "complexity_baseline.json"

LIMITS = {
    "rust": (15, 20),
    "objc": (15, 20),
    "ts": (15, 20),
    "tsx": (25, 35),
}


def strip_comments_and_strings(src: str, lang: str) -> str:
    """Replace comments and string/char literals with spaces while preserving line numbers."""
    out = []
    n = len(src)
    i = 0
    is_ts = lang in ("ts", "tsx")
    while i < n:
        c = src[i]
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            out.append("  ")
            i += 2
            depth = 1
            while i < n and depth > 0:
                if lang == "rust" and src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    out.append("  ")
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    out.append("  ")
                    i += 2
                else:
                    out.append("\n" if src[i] == "\n" else " ")
                    i += 1
            continue
        if lang == "rust" and (c == "r" or (c == "b" and i + 1 < n and src[i + 1] == "r")):
            j = i + (2 if c == "b" else 1)
            hashes = 0
            while j < n and src[j] == "#":
                hashes += 1
                j += 1
            if j < n and src[j] == '"' and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
                out.append(" " * (j - i + 1))
                i = j + 1
                end_pat = '"' + "#" * hashes
                while i < n:
                    if src.startswith(end_pat, i):
                        out.append(" " * len(end_pat))
                        i += len(end_pat)
                        break
                    out.append("\n" if src[i] == "\n" else " ")
                    i += 1
                continue
        if c == '"':
            out.append(" ")
            i += 1
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    out.append("\n" if src[i + 1] == "\n" else "  ")
                    i += 2
                elif src[i] == '"':
                    out.append(" ")
                    i += 1
                    break
                else:
                    out.append("\n" if src[i] == "\n" else " ")
                    i += 1
            continue
        if c == "'":
            if lang == "rust":
                if i + 2 < n and src[i + 1] == "\\":
                    j = i + 2
                    while j < n and j < i + 12 and src[j] != "'" and src[j] != "\n":
                        j += 1
                    if j < n and src[j] == "'":
                        out.append(" " * (j - i + 1))
                        i = j + 1
                        continue
                elif i + 2 < n and src[i + 2] == "'" and src[i + 1] != "\n":
                    out.append("   ")
                    i += 3
                    continue
                out.append(c)
                i += 1
                continue
            else:
                out.append(" ")
                i += 1
                while i < n:
                    if src[i] == "\\" and i + 1 < n:
                        out.append("\n" if src[i + 1] == "\n" else "  ")
                        i += 2
                    elif src[i] == "'":
                        out.append(" ")
                        i += 1
                        break
                    else:
                        out.append("\n" if src[i] == "\n" else " ")
                        i += 1
                continue
        if is_ts and c == "`":
            out.append(" ")
            i += 1
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    out.append("\n" if src[i + 1] == "\n" else "  ")
                    i += 2
                elif src[i] == "`":
                    out.append(" ")
                    i += 1
                    break
                elif src[i] == "$" and i + 1 < n and src[i + 1] == "{":
                    out.append("  ")
                    i += 2
                    depth = 1
                    while i < n and depth > 0:
                        if src[i] == "{":
                            depth += 1
                            out.append("{")
                        elif src[i] == "}":
                            depth -= 1
                            out.append(" " if depth == 0 else "}")
                        else:
                            out.append(src[i])
                        i += 1
                else:
                    out.append("\n" if src[i] == "\n" else " ")
                    i += 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


def find_matching_brace(s: str, open_idx: int) -> int:
    depth = 0
    n = len(s)
    i = open_idx
    while i < n:
        if s[i] == "{":
            depth += 1
        elif s[i] == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return n - 1


def remove_rust_cfg_test_blocks(clean: str) -> str:
    chars = list(clean)
    for m in re.finditer(r"#\[\s*cfg\s*\(\s*test\s*\)\s*\]", clean):
        idx = m.end()
        brace = clean.find("{", idx)
        semi = clean.find(";", idx)
        if semi != -1 and (brace == -1 or semi < brace):
            continue
        if brace != -1:
            end = find_matching_brace(clean, brace)
            for k in range(m.start(), end + 1):
                if chars[k] != "\n":
                    chars[k] = " "
    return "".join(chars)


def count_cc(body: str, lang: str) -> int:
    cc = 1
    if lang == "rust":
        cc += len(re.findall(r"\b(?:if|for|while)\b", body))
        cc += len(re.findall(r"&&|\|\|", body))
        all_arms = len(re.findall(r"=>", body))
        wild_arms = len(re.findall(r"(?:^|[{,;])\s*_\s*=>", body, re.MULTILINE))
        cc += max(0, all_arms - wild_arms)
    elif lang == "objc":
        cc += len(re.findall(r"\b(?:if|for|while|case|catch)\b", body))
        cc += len(re.findall(r"&&|\|\|", body))
        cc += len(re.findall(r"\?", body))
    else:
        cc += len(re.findall(r"\b(?:if|for|while|case|catch)\b", body))
        cc += len(re.findall(r"&&|\|\||\?\?", body))
        b2 = re.sub(r"\?\.|\?\?|\?:", "  ", body)
        cc += len(re.findall(r"\?", b2))
    return cc


def extract_rust_functions(clean: str, rel_path: str):
    if rel_path.endswith("tests.rs"):
        return []
    prod = remove_rust_cfg_test_blocks(clean)
    funcs = []
    pat = re.compile(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^;{]*?>)?\s*\(")
    covered = []
    for m in pat.finditer(prod):
        if any(s <= m.start() <= e for s, e in covered):
            continue
        name = m.group(1)
        i = m.end() - 1
        pdepth = 0
        while i < len(prod):
            if prod[i] == "(":
                pdepth += 1
            elif prod[i] == ")":
                pdepth -= 1
                if pdepth == 0:
                    break
            i += 1
        brace = -1
        j = i + 1
        while j < len(prod):
            if prod[j] == ";":
                break
            if prod[j] == "{":
                brace = j
                break
            j += 1
        if brace == -1:
            continue
        end = find_matching_brace(prod, brace)
        covered.append((m.start(), end))
        line = prod.count("\n", 0, m.start()) + 1
        cc = count_cc(prod[brace : end + 1], "rust")
        funcs.append((rel_path, name, line, cc, "rust"))
    return funcs


def extract_objc_functions(clean: str, rel_path: str):
    funcs = []
    covered = []
    objc_pat = re.compile(r"(?m)^[ \t]*[-+]\s*\([^)]+\)\s*([A-Za-z_][A-Za-z0-9_:]*)")
    c_pat = re.compile(
        r"(?m)^[ \t]*(?:static\s+)?(?:inline\s+)?(?:const\s+)?[A-Za-z_][A-Za-z0-9_*\s]*?\b([A-Za-z_][A-Za-z0-9_]*)\s*\([^;{}]*\)\s*\{"
    )
    candidates = []
    for m in objc_pat.finditer(clean):
        brace = clean.find("{", m.end())
        semi = clean.find(";", m.end())
        if brace != -1 and (semi == -1 or brace < semi):
            candidates.append((m.start(), m.group(1), brace))
    for m in c_pat.finditer(clean):
        name = m.group(1)
        if name in (
            "if",
            "for",
            "while",
            "switch",
            "catch",
            "sizeof",
            "typeof",
            "dispatch_async",
            "dispatch_sync",
            "CG_INLINE",
        ):
            continue
        candidates.append((m.start(), name, m.end() - 1))
    candidates.sort(key=lambda x: x[0])
    for start, name, brace in candidates:
        if any(s <= start <= e for s, e in covered):
            continue
        end = find_matching_brace(clean, brace)
        covered.append((start, end))
        line = clean.count("\n", 0, start) + 1
        cc = count_cc(clean[brace : end + 1], "objc")
        funcs.append((rel_path, name, line, cc, "objc"))
    return funcs


def extract_ts_functions(clean: str, rel_path: str, lang: str):
    funcs = []
    covered = []
    fn_pat = re.compile(r"\bfunction\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<[^;{]*?>)?\s*\(")
    arrow_pat = re.compile(
        r"\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=>\s*\{"
    )
    candidates = []
    for m in fn_pat.finditer(clean):
        i = m.end() - 1
        pdepth = 0
        while i < len(clean):
            if clean[i] == "(":
                pdepth += 1
            elif clean[i] == ")":
                pdepth -= 1
                if pdepth == 0:
                    break
            i += 1
        brace = clean.find("{", i + 1)
        semi = clean.find(";", i + 1)
        if brace != -1 and (semi == -1 or brace < semi):
            candidates.append((m.start(), m.group(1), brace))
    for m in arrow_pat.finditer(clean):
        candidates.append((m.start(), m.group(1), m.end() - 1))
    candidates.sort(key=lambda x: x[0])
    for start, name, brace in candidates:
        if any(s <= start <= e for s, e in covered):
            continue
        end = find_matching_brace(clean, brace)
        covered.append((start, end))
        line = clean.count("\n", 0, start) + 1
        cc = count_cc(clean[brace : end + 1], lang)
        funcs.append((rel_path, name, line, cc, lang))
    return funcs


def classify_file(rel: str):
    rel = rel.replace("\\", "/")
    if rel.startswith("src/") and rel.endswith(".rs") and not rel.endswith("tests.rs"):
        return "rust"
    if rel.startswith("macos/") and rel.endswith(".m"):
        return "objc"
    if rel.startswith(("web-ui/src/", "web-ui/viewer/src/")):
        if rel.endswith(".tsx"):
            return "tsx"
        if rel.endswith((".ts", ".mjs", ".js")):
            return "ts"
    return None


def analyze_file(rel: str):
    lang = classify_file(rel)
    if not lang:
        return []
    full = ROOT / rel
    if not full.is_file():
        return []
    src = full.read_text(encoding="utf-8", errors="ignore")
    clean = strip_comments_and_strings(src, lang)
    if lang == "rust":
        return extract_rust_functions(clean, rel)
    if lang == "objc":
        return extract_objc_functions(clean, rel)
    return extract_ts_functions(clean, rel, lang)


def list_all_prod_files():
    out = []
    for p in sorted((ROOT / "src").rglob("*.rs")):
        rel = str(p.relative_to(ROOT)).replace("\\", "/")
        if classify_file(rel):
            out.append(rel)
    for p in sorted((ROOT / "macos").rglob("*.m")):
        rel = str(p.relative_to(ROOT)).replace("\\", "/")
        if classify_file(rel):
            out.append(rel)
    for base in [ROOT / "web-ui" / "src", ROOT / "web-ui" / "viewer" / "src"]:
        if not base.exists():
            continue
        for p in sorted(base.rglob("*")):
            rel = str(p.relative_to(ROOT)).replace("\\", "/")
            if classify_file(rel):
                out.append(rel)
    return out


def list_staged_files():
    raw = subprocess.check_output(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"],
        cwd=ROOT,
        text=True,
    )
    return [line.strip() for line in raw.splitlines() if classify_file(line.strip())]


def make_keys(funcs):
    """Assign stable `path::name` keys (adding `#2`, `#3` if overloaded in same file)."""
    counts = {}
    keyed = []
    for rel, name, line, cc, lang in funcs:
        base = f"{rel}::{name}"
        idx = counts.get(base, 0) + 1
        counts[base] = idx
        key = base if idx == 1 else f"{base}#{idx}"
        keyed.append((key, rel, name, line, cc, lang))
    return keyed


def main():
    ap = argparse.ArgumentParser(description="Cyclomatic complexity ratchet checker for idis")
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument("--all", action="store_true", help="Check all production files")
    group.add_argument("--staged", action="store_true", help="Check only git-staged production files")
    group.add_argument("--files", nargs="+", help="Check explicit relative file paths")
    group.add_argument("--update-baseline", action="store_true", help="Regenerate scripts/complexity_baseline.json")
    ap.add_argument("--summary", action="store_true", help="Print aggregate stats")
    args = ap.parse_args()

    if args.update_baseline:
        files = list_all_prod_files()
        all_funcs = []
        for rel in files:
            all_funcs.extend(analyze_file(rel))
        keyed = make_keys(all_funcs)
        over = {}
        for key, _rel, _name, _line, cc, lang in keyed:
            _, hard_limit = LIMITS[lang]
            if cc > hard_limit:
                over[key] = cc
        payload = {
            "limits": {k: {"warn": v[0], "max": v[1]} for k, v in LIMITS.items()},
            "ratchet_overrides": dict(sorted(over.items())),
        }
        BASELINE_PATH.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(
            f"Updated {BASELINE_PATH.relative_to(ROOT)}: {len(over)} legacy functions baselined "
            f"(out of {len(keyed)} total production functions)."
        )
        return 0

    baseline = {}
    if BASELINE_PATH.is_file():
        baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8")).get("ratchet_overrides", {})

    if args.all:
        files = list_all_prod_files()
    elif args.staged:
        files = list_staged_files()
    else:
        files = [f for f in args.files if classify_file(f)]

    if not files:
        if args.staged:
            print("Complexity check: no staged production source files.")
        return 0

    all_funcs = []
    for rel in files:
        all_funcs.extend(analyze_file(rel))
    keyed = make_keys(all_funcs)

    errors = []
    warnings = []
    improved = []
    for key, rel, name, line, cc, lang in keyed:
        warn_limit, hard_limit = LIMITS[lang]
        allowed = baseline.get(key, hard_limit)
        if cc > allowed:
            if key in baseline:
                errors.append(
                    f"  [RATCHET] {rel}:{line} `{name}()` CC={cc} > baseline {allowed} "
                    f"(legacy function grew by +{cc - allowed}; extract helpers instead of adding branches)"
                )
            else:
                errors.append(
                    f"  [LIMIT]   {rel}:{line} `{name}()` CC={cc} > max {hard_limit} "
                    f"(new/unbaselined {lang} function exceeds limit)"
                )
        elif key in baseline and cc < allowed:
            improved.append((key, allowed, cc))
        elif key not in baseline and cc >= warn_limit:
            warnings.append(f"  [WARN]    {rel}:{line} `{name}()` CC={cc} (approaching max {hard_limit})")

    if args.summary and keyed:
        ccs = [x[4] for x in keyed]
        print(
            f"Complexity summary ({len(files)} files, {len(keyed)} funcs): "
            f"avg={statistics.mean(ccs):.2f}, median={statistics.median(ccs):.1f}, max={max(ccs)}"
        )

    if warnings:
        print(f"Complexity warnings ({len(warnings)}):")
        for w in warnings[:15]:
            print(w)
        if len(warnings) > 15:
            print(f"  ... and {len(warnings) - 15} more warnings")

    if improved:
        print(
            f"Complexity improvements detected in {len(improved)} baselined function(s)! "
            f"Run `python3 scripts/check_complexity.py --update-baseline` to lock in lower caps."
        )

    if errors:
        print(f"ERROR: Cyclomatic complexity gate failed ({len(errors)} violation(s)):", file=sys.stderr)
        for e in errors:
            print(e, file=sys.stderr)
        return 1

    print(f"PASS: Complexity gate OK ({len(files)} file(s), {len(keyed)} function(s) checked).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
