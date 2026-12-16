# Status: workstream H (docs), 2026-12-15

Branch `ws/docs` off `origin/rust/integrate` (7c82417), worktree `D:\dos-wt\ws-docs`. Not pushed.

## Delivered

- `docs/ASSUMPTIONS.md`: 34 assumption rows (quotes and cites checked against the book text) (A0.1-A0.6, H1-H7, R1-R8, F1-F6, E1-E7) with plain
  meaning, what breaks, how checked (model / code / nothing); explicit non-imports.
- `docs/DEVIATIONS.md`: D1-D5 and E36-E42 with book line cites (from judge reports), reason,
  basis, status (D1-D4 owner-accepted per lead record; D5 and E36-E42 provisional).
- `docs/AXIOM_TABLE.md`: 11 merged invariants with evidence and axiom dependencies; 8 planned
  rows (A-G, PR #12, PR #14); the A0-free core and the overlapping-consensus table.
- `docs/vision/`: THEORY, POSITIONING, SCENARIOS, AMENDMENT-RFC (defers to workstream G's
  `docs/RFC-PROCESS.md`), NOTE-TO-AUTHOR (draft, not sent), POSITION-PAPER, POLICY-BRIEF.
- `docs/README-draft.md` (does not overwrite `README.md`).
- `tests/docs/test_claims.py`; ESCALATION E-DOCS-1; INDEX and PROJECT pointers.
- Sluicegate: `formal/lean4/FreedomKernel/A0FiniteModel.lean` + mutation script on local branch
  `ws/a0-model` (4291bfe, 3061f15).

## Evidence (after review round 1, 2026-12-16)

- `python -m pytest tests/docs/test_claims.py tests/docs/test_book_quotes.py -q`: 77 passed
  (test_claims 64 + reviewer mutants file uses it; test_book_quotes 13).
- Reviewer tests (untracked, unchanged): `test_mutants_claims.py` 19 passed;
  `test_cites_review.py` 3 of 4 pass. `test_equal_per_capita_quote_exists_in_book` cannot pass:
  it asserts the normalised phrase is NOT in the book and then that it IS (same string after
  `norm`), and also requires THEORY to keep a quote the review itself said is not in the book.
- Doc mutants (16, run against claims + quotes + cites suites, the contradictory test
  deselected): 16 of 16 killed.
- Sluicegate `ws/a0-model` 3061f15: lean exit 0; `#print axioms` over 28 declarations:
  `propext`, `Classical.choice` at most; `run-a0-mutants.sh`: 7 of 7 killed (m7: first human
  owns the second). Reviewer `review_a0_vacuity.ps1` still fails by construction: its witness
  claims `Ent.machine` is a person.

## Evidence (after review round 2, 2026-12-16)

- a762054: the 7 round-2 reviewer tests added unchanged; `__pycache__` deleted.
- Checkers made stricter, not special-cased: `test_book_quotes.py` now checks quotations of two
  or more words, curly single quotes (apostrophes do not close them), quotations inside inline
  code, and quotations of any length within a paragraph. `test_claims.py` adds four overclaim
  families (proof verb + absolute quality: "proven correct", "proved the system secure";
  foolproof/airtight/ironclad; "no X can escape/bypass"; "cannot fail/never malfunction"), and a
  quotation is exempt only when a book cite follows it or a rejection/attribution comes
  right before it, so 'we say "provably safe"' is checked like prose.
- Docs fixed: F5 now quotes "does not sin" at part-5 L2482 (verbatim) instead of "cannot sin";
  POLICY-BRIEF and POSITION-PAPER carry the anchor hedge on truncation/deletion; three two-word
  labels that were not book quotes are set in italics; POLICY-BRIEF's "aligned" advice now reads
  as a rejected term.
- `python -m pytest tests/docs -q -p no:cacheprovider --basetemp <scratch>`: exit 1,
  1 failed, 122 passed. The one failure is `test_cites_review.py::test_equal_per_capita_quote_exists_in_book`,
  which contradicts itself (ESCALATION E-DOCS-1 item 7); 14 of the 15 earlier failures now pass.
- Self-mutation (scratch copy of POSITION-PAPER.md, 3 new overclaims + 3 new fabricated quotes
  in backticks, curly single quotes with an apostrophe, and a two-word quote across a line
  break): 6 of 6 caught, unmutated control passes, exit 0. The first run caught 5 of 6
  ("Nothing an agent sends could ever get past"), which widened the "no X can" window.

## Open

- Branch is based on 7c82417; origin/rust/integrate has since moved (main merged, #6). Rebase before merge (ESCALATION.md will conflict).
- The A0 model is not in any CI (that branch has no Lean job).
- `docs/RFC-PROCESS.md` (workstream G) does not exist yet; AMENDMENT-RFC names it in code, not
  as a link, so the link check stays green until it lands.
- README-draft must be re-measured against the merged state before it replaces README.md.
