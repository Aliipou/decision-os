#!/usr/bin/env python3
"""Mutants of the closing layer: each one weakens a definition or drops a hypothesis, and the
proofs must stop checking. A theorem that survives its mutant proves nothing about that line.

  python formal/stack/closed_mutants.py      # exit 0 only if the base checks and all are killed

A mutant is one exact replacement that occurs once. A kill needs a Lean error; the unmutated files
must check first. $LEAN is the Lean command (default `lean`).
"""
import os
import pathlib
import shlex
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
FORMAL = HERE.parent
LEAN = shlex.split(os.environ.get("LEAN", "lean"))
CANON, BYPASS, CLOSED = "canon/Canon.lean", "mediation/Bypass.lean", "stack/Closed.lean.in"

MUTANTS = [
    # encoding
    ("quote_not_escaped", CANON, "if c = '\"' then ['\\\\', '\"'] else if c = '\\\\'", "if c = '\\\\'"),
    ("tab_and_newline_alike", CANON, "else if c = '\\n' then ['\\\\', 'n']", "else if c = '\\n' then ['\\\\', 't']"),
    ("members_unsorted", CANON, "    | .cons k v ms => ins k (norm v) (normM ms)", "    | .cons k v ms => .cons k (norm v) (normM ms)"),
    ("nested_members_unsorted", CANON, "    | .arr xs => .arr (normT xs)", "    | .arr xs => .arr xs"),
    ("numbers_may_share_a_text", CANON, "  inj : ∀ a b, text a = text b → a = b\n", "  inj : ∀ a b : N, text a = text b → True\n"),
    ("actor_left_out_of_view", CANON, "(.str a.actor) (.cons \"capability\".toList (.str a.capability)\n    (.cons \"action_purpose\"", "(.str a.purpose) (.cons \"capability\".toList (.str a.capability)\n    (.cons \"action_purpose\""),
    # boundary: one mutant per rule the invariant leans on
    ("deputy_writes_anywhere", BYPASS, "(S.adv p ∨ S.says p c ∨ ∀ q, S.adv q → ¬ S.canRead q o)", "(S.adv p ∨ S.says p c ∨ True)"),
    ("deputy_tells_agent", BYPASS, "s.knows p c → (S.adv p ∨ S.says p c ∨ ¬ S.adv q) →", "s.knows p c → (S.adv p ∨ S.says p c ∨ True) →"),
    ("admin_installs_bad_config", BYPASS, "S.canConfig p q → (S.adv p ∨ S.goodCfg q k) →", "S.canConfig p q → (S.adv p ∨ True) →"),
    ("effect_ignored_by_sound", BYPASS, "S.accepts d c (S.eff r) → ¬ S.prot (S.eff r)\n\n/-- The run", "S.accepts d c (S.eff r) → True\n\n/-- The run"),
    # kernel
    ("sign_limit_too", CLOSED, "      = .allow then some ⟨fp, legit, authority, .allow, tok, now + lifetime⟩", "      ≠ .deny then some ⟨fp, legit, authority, .allow, tok, now + lifetime⟩"),
    ("legitimacy_not_met_in", CLOSED, "(toPep authority :: toPep legit :: extra.map toPep)", "(toPep authority :: extra.map toPep)"),
    ("authority_not_met_in", CLOSED, "Pep.composeWith (toPep authority) (toPep authority :: toPep legit", "Pep.composeWith .allow (toPep legit"),
    ("no_time_window", CLOSED, "if now < 0 ∨ maxSafe < now + lifetime then none", "if now < 0 then none"),
    ("binds_another_action", CLOSED, "mint (fp a) (if ok then .allow else .deny) l extra now tok = some b", "mint 0 (if ok then .allow else .deny) l extra now tok = some b"),
    # executor
    ("no_binding_check", CLOSED, "  if fpE a = w.binding then\n", "  if fpE a = fpE a then\n"),
    ("minter_transforms", CLOSED, "Wire P := ⟨d.body.fp, none⟩", "Wire P := ⟨d.body.fp + 1, none⟩"),
    # dropped hypotheses of the top theorem
    ("without_key_secrecy", CLOSED, "    (hE : (∀ b b', kSign b = kSign b' → b = b') ∧ ∀ b b', kSign b ≠ aSign b')\n", "    (hE : True)\n"),
    ("without_arrival_order", CLOSED, "    (hA : ∀ a, Canon.SameM (enc a).payload (arrived a))\n    (hB", "    (hA : True)\n    (hB"),
    ("without_the_eleven_facts", CLOSED, "    (hB : ∀ f, Bypass.Holds D d0 f) (hF : Bypass.Fresh d0) :\n    ∀ c, Reach", "    (hB : True) (hF : Bypass.Fresh d0) :\n    ∀ c, Reach"),
    ("without_fresh_tokens", CLOSED, "      TokNoRepeat c.tr →\n      NoUnauthorizedEffect\n", "      True →\n      NoUnauthorizedEffect\n"),
]


def text(rel):
    return (FORMAL / rel).read_text(encoding="utf-8")


def check(path, env, out=None):
    cmd = LEAN + (["-o", out.name] if out else []) + [path.name]
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env,
                       cwd=path.parent)
    return r.returncode, [l for l in (r.stdout + r.stderr).splitlines() if ": error" in l]


def main():
    with tempfile.TemporaryDirectory() as d:
        d = pathlib.Path(d)
        env = dict(os.environ, LEAN_PATH=str(d))

        def build(tag, canon, bypass, closed):
            """compile the three layers against the unchanged Discharge; first error line or None"""
            for name, src in (("Canon", canon), ("Bypass", bypass)):
                p = d / f"{name}{tag}.lean"
                p.write_text(src, encoding="utf-8")
                rc, err = check(p, env, d / f"{name}{tag}.olean")
                if rc or err:
                    return f"{name}: {err[0].split(': ', 1)[-1] if err else rc}"
            p = d / f"Closed{tag}.lean"
            p.write_text(f"import Discharge\nimport Canon{tag}\nimport Bypass{tag}\n" + closed, encoding="utf-8")
            rc, err = check(p, env)
            return f"Closed: {err[0].split(': ', 1)[-1] if err else rc}" if rc or err else None

        (d / "Discharge.lean").write_text(text("stack/Discharge.lean"), encoding="utf-8")
        rc, err = check(d / "Discharge.lean", env, d / "Discharge.olean")
        if rc or err:
            print("base: Discharge does not check"); return 1
        srcs = {CANON: text(CANON), BYPASS: text(BYPASS), CLOSED: text(CLOSED)}
        e = build("Base", srcs[CANON], srcs[BYPASS], srcs[CLOSED])
        if e:
            print("base does not check:", e); return 1
        print("base: checks")
        survived = 0
        for i, (name, rel, old, new) in enumerate(MUTANTS):
            n = srcs[rel].count(old)
            if n != 1:
                print(f"  INVALID  {name}: the text occurs {n} times"); survived += 1; continue
            m = dict(srcs); m[rel] = srcs[rel].replace(old, new)
            e = build(f"M{i}", m[CANON], m[BYPASS], m[CLOSED])
            print(f"  {'killed  ' if e else 'SURVIVED'} {name}{': ' + e[:90] if e else ''}")
            survived += 0 if e else 1
        print(f"{len(MUTANTS) - survived}/{len(MUTANTS)} killed")
        return 1 if survived else 0


if __name__ == "__main__":
    sys.exit(main())
