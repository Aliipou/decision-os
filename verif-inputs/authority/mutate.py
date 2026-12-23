#!/usr/bin/env python3
"""Apply one named mutant of the authority attenuation core to the tree at ROOT
(status/refine-authority.md).

Usage: python3 mutate.py <name> [ROOT]     (ROOT defaults to the repo root)
       python3 mutate.py --list
Each mutant is ONE exact replacement in shipped code; the pattern must occur exactly once, or the
script fails (so a refactor cannot silently turn a mutant into a no-op). CI requires every mutant
to break BOTH the Lean refinement proof (Aeneas) and the Verus proof.
"""
import pathlib
import sys

ATTN = "crates/dos-authority/src/attn.rs"

MUTANTS = {
    # The rights subset check dropped: a child may hold rights its parent lacks.
    "drop_rights_subset": (ATTN,
        "    if !rights_subset(&child.rights, &parent.rights) {\n        return Some(AttnError::RightsAmplified);\n    }\n",
        ""),
    # Expiry dropped from the liveness scan: an expired link no longer kills the chain.
    "drop_expiry": (ATTN,
        "        Lives::Cons(expires, _, tl) => {\n            if now >= *expires {\n                true\n            } else {\n                any_expired(now, tl)\n            }\n        }",
        "        Lives::Cons(_, _, tl) => any_expired(now, tl),"),
    # Attenuation flipped on expiry: a child may outlive its parent (and a shorter one is refused).
    "flip_attenuation_expiry": (ATTN,
        "    if child.expires > parent.expires {",
        "    if child.expires < parent.expires {"),
    # The context binding skipped: a link's parent field is no longer bound to the previous link.
    "skip_context_binding": (ATTN,
        "    if !parent_is_prev {\n        return Some(AttnError::ParentMismatch);\n    }\n",
        ""),
}


def main() -> int:
    if sys.argv[1:] == ["--list"]:
        print(" ".join(MUTANTS))
        return 0
    if len(sys.argv) not in (2, 3) or sys.argv[1] not in MUTANTS:
        print(__doc__, file=sys.stderr)
        return 2
    root = pathlib.Path(sys.argv[2] if len(sys.argv) == 3 else pathlib.Path(__file__).resolve().parents[2])
    rel, old, new = MUTANTS[sys.argv[1]]
    path = root / rel
    src = path.read_text(encoding="utf-8")
    n = src.count(old)
    if n != 1:
        print(f"mutant {sys.argv[1]}: pattern occurs {n} times in {rel} (need exactly 1)", file=sys.stderr)
        return 1
    path.write_text(src.replace(old, new), encoding="utf-8", newline="\n")
    print(f"mutant {sys.argv[1]}: applied to {rel}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
