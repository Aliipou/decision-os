#!/usr/bin/env python3
"""Planted mutants of the Lean link (AuditRefine.lean.in): each must make `lean` fail on the
assembled file. Counted only if the unmutated file checks first in the same run.

usage: python formal/refine/audit/mutants.py [path/to/lean]
"""
import pathlib
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import assemble  # noqa: E402

MUTANTS = {
    # ignore rollback failure: a failed rollback no longer poisons
    "ignore_rollback_failure": ("def poisonedAfterFailure (p rolledBack : Bool) : Bool := p || !rolledBack",
                                "def poisonedAfterFailure (p rolledBack : Bool) : Bool := p"),
    # the poison flag is not checked
    "poison_not_checked": ("def mayAppend (p : Bool) : Bool := !p", "def mayAppend (p : Bool) : Bool := true"),
    # the appended line skips a seq (seq gap)
    "append_seq_gap": ("  ⟨some es.length, some (head M es),", "  ⟨some (es.length + 1), some (head M es),"),
    # the appended line does not chain to the head (prev-hash check skipped)
    "append_prev_genesis": ("  ⟨some es.length, some (head M es),", "  ⟨some es.length, some M.genesis,"),
    # off-by-one next seq in the tail head
    "tail_next_seq_off_by_one": ("    else some (s + 1, h)", "    else some (s, h)"),
}


def check(lean: str, text: str) -> tuple[int, str]:
    with tempfile.TemporaryDirectory() as d:
        f = pathlib.Path(d) / "AuditRefine.lean"
        f.write_text(text, encoding="utf-8", newline="\n")
        r = subprocess.run([lean, str(f)], capture_output=True, text=True, encoding="utf-8", errors="replace")
        first = next((l for l in r.stdout.splitlines() if ": error" in l), "")
        return r.returncode, first


def main() -> int:
    lean = sys.argv[1] if len(sys.argv) > 1 else "lean"
    base = assemble.build()
    rc, err = check(lean, base)
    if rc != 0:
        print(f"base does not check ({err}): no mutant counted")
        return 1
    print("base: checks")
    killed = 0
    for name, (old, new) in MUTANTS.items():
        if base.count(old) != 1:
            print(f"  PATTERN  {name}: found {base.count(old)} times")
            continue
        rc, err = check(lean, base.replace(old, new))
        if rc != 0:
            killed += 1
            print(f"  killed   {name}: {err[err.find('error'):][:110]}")
        else:
            print(f"  SURVIVED {name}")
    print(f"{killed}/{len(MUTANTS)} killed")
    return 0 if killed == len(MUTANTS) else 1


if __name__ == "__main__":
    sys.exit(main())
