#!/usr/bin/env python3
"""Turn Aeneas's *External_Template.lean files (if any) into FunsExternal.lean / TypesExternal.lean.

The chain core is written so that it calls nothing outside the Aeneas subset: the expected count of
externals is 0. Any external Aeneas still emits becomes an `opaque` constant (adds no axiom and
gives Lean no information about it), and is REPORTED: a nonzero count means the proof would be
about an unconstrained function, so the workflow prints it in the summary.

usage: gen_externals.py <dir with the generated .lean files>
"""
import pathlib
import re
import sys

d = pathlib.Path(sys.argv[1])
total = 0
for kind in ("Funs", "Types"):
    src = d / f"{kind}External_Template.lean"
    if not src.exists():
        print(f"{kind}External: no template (no externals)")
        continue
    s = src.read_text(encoding="utf-8")
    n = len(re.findall(r"^axiom\b", s, flags=re.M))
    total += n
    s = re.sub(r"^axiom\b", "opaque", s, flags=re.M)
    if re.search(r"^axiom\b|\bsorry\b", s, flags=re.M):
        sys.exit(f"{src}: axiom/sorry left after rewrite")
    (d / f"{kind}External.lean").write_text(s, encoding="utf-8")
    names = re.findall(r"^opaque\s+(\S+)", s, flags=re.M)
    print(f"{kind}External.lean: {n} externals -> opaque: {' '.join(names) or '-'}")
print(f"externals total: {total}")
