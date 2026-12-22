# Status: F3-PEP, refinement of the PEP layer (`refine/pep`)

Branch `refine/pep` off `origin/rust/integrate` @ 18cd1e6 (local; the lead pushes it to the
private proof CI). Design: `design/refine-pep.md`. **A proof is valid only for the exact
implementation and assumptions it covers**: here, `crates/dos-pep/src/gate.rs` at this commit,
against the world model in `verif/pep-refine/PepTable.lean`.

## Round 1 (2026-12-22): what ran where

| Check | Result | Where |
|---|---|---|
| dos-pep tests, incl. `gate_equivalence` (new code vs pre-refactor code, verbatim copy) | all pass; equivalence 3711 calls / 1500 scenarios identical | locally (Windows, 1.96.0-gnu) |
| clippy `-p dos-pep --lib -D warnings`, rustfmt `--check`, `scripts/check-rust-policy.sh` | clean / clean / `check-rust-policy: ok` | locally |
| Verus on the shipped gate.rs + code.rs (byte for byte; dos-core stand-in of 3 enums) | **20 verified, 0 errors** | locally, Verus 0.2026.12.20.7c69201 (Windows zip, rustc 1.100.1) |
| 15 mutants under Verus | **15/15 killed** by a verification error | locally (`verif/pep-refine/verus/mutants.sh`) |
| `formal/pep/Pep.lean` + `verif/pep-refine/PepTable.lean` | 0 errors; 15 theorems, axioms only propext / Quot.sound / Classical.choice | locally, Lean 4.36.0 |
| Aeneas extraction of gate.rs; `Refinement.lean`; axioms; lean4checker; 15 mutants under Lean | NOT RUN | needs CI (`.github/workflows/refine-pep.yml`, job `aeneas`) |
| Verus on the real crate (real dos-core, Linux); 15 mutants there | NOT RUN | needs CI (job `verus`) |

`Refinement.lean` is written against the Aeneas output shapes seen for the chain layer and has
NOT been elaborated: it needs the extraction (round 1 CI prints the real shapes in the probe).

## Evidence (local)

Tests (`cargo +1.96.0-x86_64-pc-windows-gnu test -p dos-pep -- --nocapture`, target dir on C:
because D: had 20 MB free):
```
attacks 10 passed; crash 5 passed; gate_equivalence 2 passed; props 6 passed;
redteam_pep 12 passed; refusals 6 passed; 0 failed
3711 calls in 1500 scenarios; outcomes: {"already_spent": 26, "audit_unavailable": 8,
 "bad_signature": 137, "bad_time": 181, "bad_token_id": 3, "binding_mismatch": 72,
 "capability_mismatch": 118, "contain_not_allowed": 157, "expired": 252, "key_store_unavailable": 79,
 "limit_without_payload": 79, "malformed_decision": 606, "missing_token": 152, "not_yet_valid": 156,
 "ran": 50, "revocation_unavailable": 79, "revoked": 73, "spent_store_unavailable": 11,
 "stale_epoch": 114, "token_mismatch": 207, "verdict_defer": 353, "verdict_deny": 798}
```
Every call compares: result, refusal code, audit receipt, all audit entries byte for byte, spent set,
revocation queries and effect count. The reference (`tests/gate_equiv/reference.rs`) is the
pre-refactor value.rs, audit.rs, check.rs and lib.rs (Permit, Pep) at 18cd1e6, with only the
`crate::` paths changed (blob ids in its header). Second test: the gate's fold against
`dos_core::verdict::{meet, compose_with}` for 5 x 5 x 156 inputs (every list up to length 3).

Verus (`verif/pep-refine/verus/run.sh`): `verification results:: 20 verified, 0 errors`.
Verus mutants (`verif/pep-refine/verus/mutants.sh`, each: a verdict with errors > 0 is required):
```
KILLED no_spent_check, skip_store_down, reorder_spend_first, reorder_defer_deny, no_expiry,
       expiry_boundary, no_verdict_deny, deny_not_absorbing, fold_skips_last, no_revoked,
       no_stale_epoch, ignore_intent_failure, no_limit_owed, no_contain, clock_goes_back
verus mutants killed 15/15
```

## The 10-point bar (MASTERPIECE-BAR.md)

| # | Point | Status | Evidence / what is missing |
|---|---|---|---|
| 1 | SPEC | partly | `PepTable.table` (rows 15-25 of design/pep.md) and its theorems against `Pep.step`/`Pep.final`; not yet reviewed against the theory by a fresh reviewer |
| 2 | REFINEMENT | NOT MET | `Refinement.lean` written, not run (needs the CI extraction) |
| 3 | SECOND METHOD | partly | Verus on the shipped file: 20 verified locally; real-crate run needs CI |
| 4 | NO HOLES | partly | PepTable: standard axioms only (local); Refinement axioms + lean4checker need CI |
| 5 | BITES | partly | 15/15 mutants killed under Verus locally; Lean side and CI runs pending |
| 6 | NON-VACUOUS | partly | PepTable `witness_*` (permit, replay refused, deny, store down, expired; local); Verus `lemma_witnesses`; Lean witnesses on the extraction need CI |
| 7 | GATED | NOT MET | refine-pep.yml runs on pushes to refine/pep and PRs touching the covered paths; it is not yet a required check |
| 8 | REPRODUCIBLE | partly | Aeneas/Charon/Lean/Verus/lean4checker pinned in the workflow; one command per tool documented; no single top-level script yet |
| 9 | COMPOSED | NOT MET | `Stack.lean`'s `PepOblig` hypothesis is not yet replaced (F3-COMPOSE; needs this layer green first) |
| 10 | INDEPENDENTLY REVIEWED | NOT MET | no red-team / verifier yet |

## Trusted base and limits (also in the design doc)

- The world model: the proofs say what the PEP does given each store answer. That the real store
  answers like `Pep.trySpend` (atomic, durable) is F3-PERSIST.
- `Live` (lib.rs) forwards the four calls; `check::run` builds `Facts` (rows 17, 20, 22, payload are
  computed there, covered by tests, not proofs).
- `meet` in gate.rs duplicates `dos_core::verdict::meet` (Aeneas cannot see foreign bodies); the
  exhaustive test pins them together.
- Gain over the model: row 23 (a LIMIT from ANY input owes a minimized payload, E14) is now part of
  the proved table; PROJECT.md noted the Lean composition model did not state it.
- Deviation: the build target dir is on C: (scratchpad), not D:\dos-target-shared\f3pep (D: full).
