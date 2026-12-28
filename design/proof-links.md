# proof/links: compose the per-layer proofs through the real call sites

Goal (LAYER_PLAN.md "Composition"): every boundary of the live path has a row tied to the exact
call-site line and blob sha; a Lean link theorem per boundary where both sides have a Lean
statement; the F1 theorem re-derived from per-layer theorems + link theorems only, with every
remaining assumption named; a checker that fails when code, rows or theorems drift, including an
automated side-path scan.

## Two approaches

1. Lake project with `import` of the per-layer files. Rejected: every `formal/**/*.lean` is
   checked standalone by `formal.yml` (axiom gate `--all formal`), so a file with an `import` of
   another formal file does not elaborate there; the repository's import mechanism is verbatim
   assembly with a sha per section (`formal/stack/assemble.py`).
2. Verbatim assembly (chosen): `formal/links/Links.lean` = `formal/stack/Closed.lean` (itself
   verbatim) + `Links.lean.in`; `formal/links/Stack.lean` = `Links.lean` + `Stack.lean.in`. The
   link theorems are stated over the same constants (`Stack.*`, `StackDischarge.*`,
   `StackClosed.*`), nothing restated. Kernel, executor, canonicalization and mediation are cited
   from Closed.lean, not re-proved (owner instruction 12-25).

## Failure modes (each must refuse)

| Drift | Refused by |
|---|---|
| a check deleted / an argument changed at a call site | blob sha + call-site line (check-links) |
| a new caller of the PEP, minter, store, audit sink or authority outside its crate | side-path scan ([[guard]]) |
| a link theorem removed, renamed, `sorry`, custom `axiom` | check-links name + text scan; `#print axioms` (--lean); axiom gate |
| generated link file edited by hand or stale | `assemble.py --check` |
| a row or layer claims PROVED/REFINED on a sha other than the shipped one | proof-target blob check |

## Test plan

`scripts/check-links.py --self-test`: base must pass, an unmutated copy must pass, then 10 planted
mutants each must fail for the expected reason. CI: `.github/workflows/proof-links.yml`.
