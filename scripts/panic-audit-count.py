#!/usr/bin/env python3
"""P2-A (the security round): the panic-site census.

Counts every unwrap/expect/panic!/unreachable!/assert!/assert_eq!/todo!/
unimplemented! and direct slice indexing `x[..]` in NON-TEST code of the
five trees the round owns (src/, kernel-x86_64/src/, pkg/src/, tls/src/,
tcpip/src/).

Method (documented in docs/arch/panic-audit.md):
- A match is TEST code iff its line number is >= the file's first
  `#[cfg(test)]` line (this codebase's discipline: the tests module is
  the file's last block). Matches inside `//!`/`///` doc comments are
  skipped (they are documentation, not code).
- Direct slice indexing is counted only for the `[.. `-style byte-range
  forms (`x[i..j]`, `x[..n]`, `x[a..]`) — plain `x[i]` single-index is
  counted separately as `idx`.
Output: per-file counts + the total, and a TSV of every non-test hit
(file:line:kind:text) for the audit doc.
"""
import re
import sys
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
TREES = ["src", "kernel-x86_64/src", "pkg/src", "tls/src", "tcpip/src"]

PATTERNS = [
    ("unwrap", re.compile(r"\.unwrap\(\)")),
    ("expect", re.compile(r"\.expect\(")),
    ("panic", re.compile(r"\bpanic!\(")),
    ("unreachable", re.compile(r"\bunreachable!\(")),
    ("assert", re.compile(r"\bassert!?_?(?:eq|ne)?!\(")),
    ("todo", re.compile(r"\b(todo!|unimplemented!)\(")),
    ("slice", re.compile(r"\[[^\]]*\.\.([^\]]*)\]")),  # range indexing
    ("idx", re.compile(r"^\s*[^/].*\w\[[0-9a-z_]+\]")),  # plain index
]

SKIP_LINE = re.compile(r"^\s*(///|//!|//)")

def first_test_line(lines):
    for i, l in enumerate(lines):
        if "#[cfg(test)]" in l:
            return i + 1
    return None

def audit(tree):
    rows = []
    for f in sorted((ROOT / tree).rglob("*.rs")):
        text = f.read_text()
        lines = text.splitlines()
        tline = first_test_line(lines)
        rel = str(f.relative_to(ROOT))
        for i, l in enumerate(lines, start=1):
            if SKIP_LINE.match(l):
                continue
            if tline and i >= tline:
                continue  # test code
            for kind, rx in PATTERNS:
                if rx.search(l):
                    rows.append((rel, i, kind, l.strip()[:96]))
    return rows

def main():
    all_rows = []
    for t in TREES:
        all_rows += audit(t)
    # summary per tree/kind
    print("== panic-site census (non-test code) ==")
    for t in TREES:
        sub = [r for r in all_rows if r[0].startswith(t + "/") or r[0] == t]
        if not sub:
            continue
        kinds = {}
        for _, _, k, _ in sub:
            kinds[k] = kinds.get(k, 0) + 1
        print(f"{t:22s} total={len(sub):4d}  " + " ".join(f"{k}={v}" for k, v in sorted(kinds.items())))
    print(f"{'TOTAL':22s} {len(all_rows)}")
    out = ROOT / "download" / "panic-audit-sites.tsv"
    out.parent.mkdir(exist_ok=True)
    with out.open("w") as fh:
        for rel, i, kind, txt in all_rows:
            fh.write(f"{rel}\t{i}\t{kind}\t{txt}\n")
    print("full TSV:", out)

if __name__ == "__main__":
    sys.exit(main())
