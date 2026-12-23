#!/usr/bin/env python3
"""Fail unless LOG has exactly N `#print axioms` answers and each uses only the standard three.

Usage: check_axioms.py LOG N
"""
import re
import sys

ALLOWED = {"propext", "Classical.choice", "Quot.sound"}


def main() -> int:
    text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
    want = int(sys.argv[2])
    bad, seen = [], 0
    if re.search(r"\berror\b", text):
        bad.append("an error is in the log")
    for name, axs in re.findall(r"'([^']+)' depends on axioms: \[([^\]]*)\]", text):
        seen += 1
        extra = {a.strip() for a in axs.split(",") if a.strip()} - ALLOWED
        if extra:
            bad.append(f"{name}: {sorted(extra)}")
    seen += len(re.findall(r"'[^']+' does not depend on any axioms", text))
    if seen != want:
        bad.append(f"{seen} answers, expected {want}")
    for b in bad:
        print("AXIOM CHECK FAILED:", b)
    if not bad:
        print(f"axiom check: {seen} theorems, only {sorted(ALLOWED)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
