#!/usr/bin/env python3
"""The proof target of F3-AUDIT, by git blob SHA (what `git hash-object` gives, the id rust/integrate
will hold after the merge). The proofs (Verus on chain.rs, Kani on entry.rs/sink.rs, the Lean link)
are claims about exactly these blobs: `--check` (CI) fails if any file differs from the recorded
blob, so a change to a proved file cannot keep a green proof label without a new recorded run.
On rust/integrate (after the merge) the same check states proof target SHA == shipped SHA.

usage: proof_target.py --write | --check
"""
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
RECORD = pathlib.Path(__file__).resolve().parent / "proof-target.txt"
FILES = [
    "crates/dos-audit/src/chain.rs",        # the proved core (Verus specs and lemmas inside)
    "crates/dos-audit/src/sink.rs",         # shipped caller: scan_tail -> tail_head, append_locked -> may_append / poisoned_after_failure
    "crates/dos-audit/src/verify.rs",       # shipped caller: verify_line -> link, verify_bytes -> anchor_check / finish
    "crates/dos-audit/src/entry.rs",        # shipped caller: hash_of -> hashed (and the Kani target)
    "crates/dos-audit/src/kani_proofs.rs",  # the Kani harnesses
    "formal/refine/audit/AuditRefine.lean", # the Lean link (assembled)
]


def blob(rel: str) -> str:
    return subprocess.run(["git", "hash-object", rel], cwd=ROOT, check=True,
                          capture_output=True, text=True).stdout.strip()


def main() -> int:
    now = {f: blob(f) for f in FILES}
    if sys.argv[1:] == ["--write"]:
        RECORD.write_text("".join(f"{now[f]} {f}\n" for f in FILES), encoding="utf-8", newline="\n")
        print(f"wrote {RECORD}")
        return 0
    if sys.argv[1:] != ["--check"]:
        print(__doc__)
        return 2
    rec = dict(reversed(l.split(" ", 1)) for l in RECORD.read_text(encoding="utf-8").splitlines() if l.strip())
    bad = 0
    for f in FILES:
        r = rec.get(f)
        ok = r == now[f]
        bad += not ok
        print(f"{'ok  ' if ok else 'DIFF'} {now[f]} {f}" + ("" if ok else f" (recorded {r})"))
    print("proof target: " + ("every proved file is the recorded blob" if not bad else f"{bad} file(s) differ"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
