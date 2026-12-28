#!/usr/bin/env python3
"""Weakened-hypothesis mutants of Stack.no_unauthorized_effect (CI: formal-stack.yml).

Each mutant replaces ONE hypothesis of the top theorem (13 obligations, FpNoCollision,
JNoCollision) by `True`. A mutant is killed when Lean fails to prove the theorem without it.

The base is Stack.lean cut before section 10b (the demo instances and necessity examples, which
call the top theorem and would fail for an unrelated reason), closed with `end Stack`.

  mutants.py base STACK OUTDIR   compile the base; write OUTDIR/base_proof_ok only if it has
                                 0 errors and no `sorry`; exit 1 otherwise
  mutants.py run  STACK OUTDIR   needs OUTDIR/base_proof_ok (else prints NOT evaluated, exit 1);
                                 a kill counts only if the mutant differs from the base in exactly
                                 one line, Lean exits non-zero, and the first error is at or after
                                 the theorem's line, at a line where the base has no error.
                                 Exit 0 only if every mutant is killed.

The Lean command is $LEAN (default `lean`), split on spaces.
"""
import os
import re
import shlex
import subprocess
import sys

BINDERS = [
    "(hFdk : FdkOblig S I.fdk)", "(hAuth : AuthOblig S I.authEval I.leaf)", "(hK : KernelOblig I)",
    "(hP : PepOblig I)", "(hPer : PersistOblig I)", "(hFC : FailClosed I)", "(hX : ExecOblig I)",
    "(hT : NoLateRemote I)", "(hD : ChainAnchor I)", "(hM : Mediation I)",
    "(hCan : CanonOblig I)", "(hL : AuditOblig I)", "(hE : EufCma I)",
]
CONCL = "∀ c, Reach I c → FpNoCollision I c.tr → JNoCollision I c.tr → NoUnauthorizedEffect I c"
TRACE = [
    ("(FpNoCollision I c.tr)", "∀ c, Reach I c → True → JNoCollision I c.tr → NoUnauthorizedEffect I c"),
    ("(JNoCollision I c.tr)", "∀ c, Reach I c → FpNoCollision I c.tr → True → NoUnauthorizedEffect I c"),
]
THM = "theorem no_unauthorized_effect (I : Impl S)"
ERR = re.compile(r":(\d+):\d+: error")


def lean(path):
    cmd = shlex.split(os.environ.get("LEAN", "lean")) + [path]
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    out = r.stdout + r.stderr
    lines = [int(m.group(1)) for m in ERR.finditer(out)]
    return r.returncode, out, lines


def base_text(stack):
    src = open(stack, encoding="utf-8").read()
    cut = src.index("/-! ## 10b.")
    return src[:cut] + "end Stack\n"


def thm_line(text):
    return text[: text.index(THM)].count("\n") + 1


def mutants(base):
    i = base.index(THM)
    out = []
    for b in BINDERS:
        name = b[1 : b.index(":")].strip()
        if base[i:].count(b) < 1:
            sys.exit(f"binder not found in the top theorem: {b}")
        out.append((b, base[:i] + base[i:].replace(b, f"({name} : True)", 1)))
    if base[i:].count(CONCL) < 1:
        sys.exit("conclusion not found in the top theorem")
    for label, new in TRACE:
        out.append((label, base[:i] + base[i:].replace(CONCL, new, 1)))
    return out


def main():
    mode, stack, outdir = sys.argv[1], sys.argv[2], sys.argv[3]
    os.makedirs(outdir, exist_ok=True)
    marker = os.path.join(outdir, "base_proof_ok")
    base = base_text(stack)
    bpath = os.path.join(outdir, "MutBase.lean")
    if mode == "base":
        if os.path.exists(marker):
            os.remove(marker)
        open(bpath, "w", encoding="utf-8").write(base)
        rc, out, errs = lean(bpath)
        sorry = "declaration uses 'sorry'" in out
        open(os.path.join(outdir, "base_errors.txt"), "w").write("\n".join(map(str, errs)))
        print(f"base: exit={rc} errors={len(errs)} sorry={sorry}")
        if rc == 0 and not errs and not sorry:
            open(marker, "w").write("ok\n")
            print("base proof: CLEAN (base_proof_ok written)")
            return 0
        print(out[-4000:])
        print("base proof: NOT clean, no marker")
        return 1
    if mode != "run":
        sys.exit("mode must be base or run")
    if not os.path.exists(marker):
        print("mutants: NOT evaluated (no base_proof_ok: the base proof did not build cleanly)")
        return 1
    base_errs = set()
    p = os.path.join(outdir, "base_errors.txt")
    if os.path.exists(p):
        base_errs = {int(x) for x in open(p).read().split()}
    tl = thm_line(base)
    killed = 0
    ms = mutants(base)
    blines = base.split("\n")
    for label, text in ms:
        mlines = text.split("\n")
        diff = [k for k in range(max(len(blines), len(mlines)))
                if k >= len(blines) or k >= len(mlines) or blines[k] != mlines[k]]
        mpath = os.path.join(outdir, "Mut.lean")
        open(mpath, "w", encoding="utf-8").write(text)
        rc, out, errs = lean(mpath)
        first = errs[0] if errs else None
        ok = (len(diff) == 1 and rc != 0 and first is not None and first >= tl
              and first not in base_errs)
        killed += ok
        msg = out[out.find("error"):][:60].replace("\n", " ") if errs else "NONE"
        print(f"{'KILLED' if ok else 'SURVIVED'}  weaken-to-True {label:42s} exit={rc} "
              f"changed_lines={len(diff)} first_error_line={first} (theorem at {tl}) {msg}")
    print(f"mutants killed: {killed}/{len(ms)}")
    return 0 if killed == len(ms) == 15 else 1


if __name__ == "__main__":
    sys.exit(main())
