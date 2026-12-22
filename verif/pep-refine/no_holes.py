#!/usr/bin/env python3
"""Fail if a Lean file has a proof hole in its code: `sorry`, `admit`, an `axiom`
declaration, `native_decide`, `implemented_by` or `extern`.

Comments are removed first (`--` line comments and nested `/- -/` block comments, doc
comments included), and string literals are blanked. A word such as "admit" in prose is
not a hole, but the same word in code is. Usage: no_holes.py FILE...; exit 1 on any hit."""
import re
import sys

HOLE = re.compile(r"(?<![\w.'])(sorry|admit|native_decide|implemented_by|extern)(?![\w.'])|^\s*(private\s+|protected\s+)?axiom\b",
                  re.M)


def strip(src: str) -> str:
    out, i, depth, n = [], 0, 0, len(src)
    while i < n:
        if depth == 0 and src.startswith("--", i):
            j = src.find("\n", i)
            i = n if j < 0 else j
        elif src.startswith("/-", i):
            depth += 1
            i += 2
        elif depth > 0 and src.startswith("-/", i):
            depth -= 1
            i += 2
        elif depth > 0:
            out.append("\n" if src[i] == "\n" else " ")
            i += 1
        elif src[i] == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            out.append('""')
            i = j + 1
        else:
            out.append(src[i])
            i += 1
    return "".join(out)


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    bad = 0
    for path in sys.argv[1:]:
        code = strip(open(path, encoding="utf-8").read())
        for k, line in enumerate(code.split("\n"), 1):
            if HOLE.search(line):
                print(f"{path}:{k}: proof hole: {line.strip()}")
                bad += 1
    print(f"no_holes: {len(sys.argv) - 1} files, {bad} holes")
    return 1 if bad or len(sys.argv) < 2 else 0


if __name__ == "__main__":
    sys.exit(main())
