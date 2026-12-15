# Status: workstream H (docs), 2026-12-15

Branch `ws/docs` off `origin/rust/integrate` (7c82417), worktree `D:\dos-wt\ws-docs`. Not pushed.

## Delivered

- `docs/ASSUMPTIONS.md`: 34 assumption rows (A0.1-A0.6, H1-H7, R1-R8, F1-F6, E1-E7) with plain
  meaning, what breaks, how checked (model / code / nothing); explicit non-imports.
- `docs/DEVIATIONS.md`: D1-D5 and E36-E42 with book line cites (from judge reports), reason,
  basis, status (D1-D4 owner-accepted per lead record; D5 and E36-E42 provisional).
- `docs/AXIOM_TABLE.md`: 11 merged invariants with evidence and axiom dependencies; 8 planned
  rows (A-G, PR #25); the A0-free core and the overlapping-consensus table.
- `docs/vision/`: THEORY, POSITIONING, SCENARIOS, AMENDMENT-RFC (defers to workstream G's
  `docs/RFC-PROCESS.md`), NOTE-TO-AUTHOR (draft, not sent), POSITION-PAPER, POLICY-BRIEF.
- `docs/README-draft.md` (does not overwrite `README.md`).
- `tests/docs/test_claims.py`; ESCALATION E-DOCS-1; INDEX and PROJECT pointers.
- Sluicegate: `formal/lean4/FreedomKernel/A0FiniteModel.lean` + mutation script on local branch
  `ws/a0-model` (4291bfe).

## Evidence

- `python -m pytest tests/docs/test_claims.py -q --basetemp <tmp>`: 64 passed.
- Test mutants (11 + 1): 11 killed; 1 survived by design (removing one of two cites from the D2
  row; the rule is at least one cite per row); removing all cites from the row is killed.
- A0 model: `lean A0FiniteModel.lean` exit 0 (Lean 4.37.0); `#print axioms` over all 25
  declarations: only `propext`, `Classical.choice` or none; `run-a0-mutants.sh`: 6 of 6 killed.

## Open

- Book line cites were taken from the judge reports, not re-read against the book text.
- The A0 model is not in any CI (that branch has no Lean job).
- `docs/RFC-PROCESS.md` (workstream G) does not exist yet; AMENDMENT-RFC names it in code, not
  as a link, so the link check stays green until it lands.
- README-draft must be re-measured against the merged state before it replaces README.md.
