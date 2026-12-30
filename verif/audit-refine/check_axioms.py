#!/usr/bin/env python3
"""Check `#print axioms` output: every expected declaration is reported, and each depends only on
propext, Classical.choice and Quot.sound (or on nothing).

Lean wraps a long axiom list over several lines; the output is joined before it is read, so a
wrapped list is still checked (a line-based grep would miss it and pass or fail by accident).

usage: check_axioms.py <axioms log> <name> [<name> ...]     exit 0 iff all good
"""
import re
import sys

ALLOWED = {"propext", "Classical.choice", "Quot.sound"}


def main() -> int:
    text = open(sys.argv[1], encoding="utf-8").read()
    want = sys.argv[2:]
    flat = re.sub(r"\s+", " ", text)
    found = {}
    for m in re.finditer(r"'([^']+)' depends on axioms: \[([^\]]*)\]", flat):
        found[m.group(1)] = {a.strip() for a in m.group(2).split(",") if a.strip()}
    for m in re.finditer(r"'([^']+)' does not depend on any axioms", flat):
        found[m.group(1)] = set()
    bad = 0
    for n in want:
        if n not in found:
            print(f"MISSING {n}: no `#print axioms` line")
            bad += 1
        elif found[n] - ALLOWED:
            print(f"BAD {n}: {sorted(found[n] - ALLOWED)}")
            bad += 1
        else:
            print(f"ok {n}: {sorted(found[n]) or 'no axioms'}")
    if re.search(r"\berror\b", text):
        print("the axioms file did not elaborate cleanly")
        bad += 1
    print(f"{len(want) - bad}/{len(want)} declarations with standard axioms only")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
