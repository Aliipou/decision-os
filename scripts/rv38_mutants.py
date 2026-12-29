# rv38: does each rule of spec/INVARIANT_MAP.md have a test that fails when the rule is broken?
import pathlib, subprocess, sys

A = "crates/dos-authority/src/"
K = "crates/dos-kernel/src/"
P = "crates/dos-pep/src/lib.rs"
S = "crates/dos-core/src/store.rs"
auth = [("dos-authority", "revocation"), ("dos-authority", "rv_rev_findings")]
kern = [("dos-kernel", "revocation")]
pep = [("dos-pep", "revocation"), ("dos-kernel", "revocation")]

M = [
 ("HOLDER-1 anyone in the chain may revoke", A+"revocation.rs", [(".get(..=target)", ".get(..)")], auth+kern),
 ("HOLDER-2 a reinstatement undoes revocations", A+"log.rs",
   [("Determination::Reinstate => self.disqualified.remove(&kid),",
     "Determination::Reinstate => { self.revoked.clear(); self.disqualified.remove(&kid) }")], auth+kern),
 ("CASCADE-1 only the leaf id is asked", A+"chain.rs",
   [(".any_revoked(&id_hex, now_unix_ms)", ".any_revoked(&id_hex[id_hex.len() - 1..], now_unix_ms)")], auth+kern),
 ("CASCADE-2 subjects are not principals", A+"chain.rs",
   [("String::from(l.capability().subject()),\n        ] {", "l.capability().kid().to_hex(),\n        ] {")], auth+kern),
 ("CASCADE-3 an old determination is accepted", A+"log.rs", [("if n.at_ms <= last {", "if n.at_ms < 0 && last < 0 {")], auth+kern),
 ("USE-1 no re-check after the spend", P,
   [("Ok(_) => checked.live.check(self.revocations, after_spend),", "Ok(_) => { let _ = after_spend; Ok(()) }")], pep),
 ("USE-2 epoch read after row 21 instead of before", P,
   [("let intent = audit::intent(", "let epoch_before = self.revocations.revocation_epoch().unwrap_or(epoch_before);\n        let intent = audit::intent(")], pep),
 ("USE-3 minter does not check the chain", K+"minter.rs",
   [("if decision.verdict != Verdict::Allow {", "if decision.reason.is_empty() {")], kern),
 ("USE-4 failed epoch re-read allows", P,
   [("Err(_) => Err(Code::RevocationUnavailable),\n        };\n        if let Err(code) = recheck {",
     "Err(_) => Ok(()),\n        };\n        if let Err(code) = recheck {")], pep),
 ("FRESH-1 never stale", S, [("Some(age) => age <= max_staleness_ms,", "Some(age) => age <= max_staleness_ms || true,")], auth+kern),
 ("FRESH-2 sync time not clamped", K+"revocation.rs", [("fetch_max(at_ms.min(clock), Ordering::SeqCst)", "fetch_max(at_ms, Ordering::SeqCst)")], kern),
]

for name, path, edits, tests in M:
    p = pathlib.Path(path)
    orig = p.read_text()
    new = orig
    bad = [o for o, _ in edits if orig.count(o) != 1]
    if bad:
        print(f"MUTANT {name}: NOT-APPLIED (pattern count != 1)", flush=True)
        continue
    for o, n in edits:
        new = new.replace(o, n)
    p.write_text(new)
    failed, invalid, names = False, False, []
    for crate, test in tests:
        r = subprocess.run(["cargo", "test", "--locked", "-p", crate, "--test", test],
                           capture_output=True, text=True)
        out = r.stdout + r.stderr
        if "could not compile" in out:
            invalid = True
            print(out[-3000:])
        elif r.returncode != 0:
            failed = True
            names += [f"{test}::{l.split()[1]}" for l in out.splitlines() if l.startswith("test ") and l.endswith("FAILED")]
    p.write_text(orig)
    verdict = "INVALID" if invalid else ("KILLED" if failed else "SURVIVED")
    print(f"MUTANT {name}: {verdict} {names[:6]}", flush=True)
