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

## Round 2 (2026-12-22): CI run 51045074049 on 9517bd1, and the fixes

Every red step in round 1 came from workflow scripting. No proof step returned a verdict:

| Job / step | Round-1 failure (from run.log) | Fix |
|---|---|---|
| model | the hole grep matched the word "admit" in two PepTable comments | `verif/pep-refine/no_holes.py`: removes comments and strings, then looks for `sorry`/`admit`/`axiom`/`native_decide`/`implemented_by`/`extern` in code (`gate.admit` is a name, not a hole); tested on files with planted holes |
| verus mutants | `bash -e` stopped the loop after the first mutant: `no_spent_check` was KILLED (`19 verified, 1 errors`), and Verus's exit code 1 then ended the step | `set +e` in the loop |
| aeneas extraction | all 16 variants extracted (charon 0, aeneas 0, sorry 0, 0 externals). The gate line `grep -c ... \|\| echo missing` printed `0` plus `missing` because grep exits 1 at count 0 | `count_sorry` helper; same fix in the Lean mutant loop |
| aeneas refinement | the same comment false positive ran before `lake build`, so the proof never ran | build first, then hole check; both exits reported |
| aeneas lean4checker | `leanprover/lean4checker` has no tag past v4.29 | the Lean 4.36 toolchain ships `bin/leanchecker` (local: rc=0 on PepTable, rc=1 on a missing module); the workflow uses it on DosPep.Refinement, PepTable, DosPep.Funs, plus a check that it can fail |
| aeneas Lean mutants | `bash -e` + `lake build` failing = abort | `set +e` |

Typecheck of the shipped extraction passed in round 1 (`Build completed successfully`); the probe
confirmed the shapes `Refinement.lean` assumes (`gate.Ports` field order, loop state
`(acc, limit, i)`, `Facts` fields). `admit_eq` is rewritten as staged case splits: the effective
verdict and the LIMIT flags become case variables, and each goal closes by evaluation. This
copes with Aeneas copying the continuation into both arms of `if contain` and `if limit`.

Expiry (model red-team: the stack obligation lacked `t < exp`). The spec refined against already
had it (`Pre`: `issuedAt <= now`, `expiresAt = some exp`, `now < exp`; `Pep.step` refuses at
`exp <= max clock n`). It is now an explicit theorem: `PepTable.table_grant_unexpired`,
`table_expired_refused`, `witness_last_valid_tick` (9999 granted, 10000 = exp refused), and on
the extracted code `admit_grant_unexpired`. F3-COMPOSE should add the clause to `PepOblig` from
these. Local: PepTable 0 errors; 18 theorems, axioms only propext / Quot.sound /
Classical.choice. The in-memory high-water clock (restart replay) is outside this layer's proof:
the theorems take the clock value `now` as given, and the Rust side is checked separately.

## Round 3 (2026-12-22): CI run 51093953033 on 5327f33

tests, verus (15/15 mutants) and model are green in CI. `Refinement.lean` elaborated for the first
time: 13 errors. The Lean mutant step reported "killed" for every mutant while the base proof
itself failed, so those kills were **vacuous** (most mutants failed at the base's own error,
line 158). Fixes:
- 158 (max recursion): `simp [List.drop_eq_getElem_cons hlt]` keeps rewriting `drop`. The lemma
  is now used as a term, as in the chain layer's passing proof; the loop step uses `rw [hx]` and
  `bind_tc_ok`.
- 206 (`generalize` not type correct): tuple binds `let (a, b) ← ..` stayed as
  `match (x, y) with ..` after `simp only`, so the effective verdict was not visible.
  `bind_tc_ok` plus `dsimp only` now reduce them first (the chain layer's approach). The probe
  now tests both reductions.
- 263, 287, 352: `rfl` after a closing `rw`; `(absF f).signed` vs `absV f.signed`
  (rewritten by an rfl lemma); `by cases hv, hsd.2` parsed as one tactic (now parenthesized).
- 387, 407: `Slice.mk` is not (list, proof) in this Aeneas. The witnesses now take a slice whose
  contents a hypothesis fixes; the probe prints `Slice` and tries closed slices for round 4.
- Mutant gating (chain-layer pattern): kills count only if `base_proof_ok` was written in the
  same run. The marker needs a clean base build, no `sorry` warning, a clean hole check and 22
  standard-axiom reports. Each mutant's Refinement.lean must equal the base proof up to the
  library rename. A kill must be an error inside `Mut_<v>/Refinement.lean`; it is reported with
  line:col and the theorem it is in. Since the base file has no error, any such location is one
  the base proof passes. An empty mutant list fails the step (0/0 no longer passes; Verus too).
  Simulated locally with stub `lake`: kill, outside-failure, survivor, tampered-proof and
  no-marker cases all classified correctly.

## Round 4 (2026-12-22): CI run 51103793100 on 070ea35

Green in CI: tests, model, Verus (real crate), Verus mutants 15/15. The loop proof
(`fold_evaluators_spec`, `fold_evaluators_eq`) and the lattice lemmas now build. Remaining errors:
- `admit_eq` `generalize`: the probe and the Aeneas source (rev 6aaefc2,
  `Std/Primitives.lean`) show that Aeneas's do-elaborator turns `let (a, b) ← m` into
  `bind m (Aeneas.Std.uncurry fun a b => ..)`. This prints like a tuple `let`, but neither
  `simp only [bind_ok]` nor `dsimp only` reduces it. The reduction lemma is
  `Aeneas.Std.uncurry_apply_pair`, now in the preprocessing set and in the closing macro.
- Witnesses (`_` world placeholders): the computations moved into pure PepTable lemmas
  `table_deny_wit` and `table_permit_then_replay` (checked locally, Lean 4.36: 0 errors).
  The extracted-code witnesses carry them over through `admit_eq`. Concrete slices are back:
  `Slice` is `mk leng (list : ListN α leng) bound`, so the closed witnesses use `Slice.new` and
  `Slice.from [Deny]`. `witness_closed_permit_then_replay` (grant, then the replay refused) and
  `witness_closed_deny` run on concrete facts `f0`, world `w0`, clock 50. Axiom list: 26 names.
- Pipefail audit: GitHub's default shell is `bash -e` without pipefail. Every `run:` now sets
  `-o pipefail` (16 blocks lacked it). The Axioms step captures Lean's exit explicitly, and a
  failure withdraws `base_proof_ok`. The Probe step captures its exit (it was aborting under -e).
  The mutant gating simulation (stub lake, bash -e) gives the same verdicts with pipefail.
- Pending upstream (#42): dos-pep gains `time_ceiling()`, a re-check at the mark and
  `try_spend_at`. Once #42 merges, the `Live` port in lib.rs and the `Ports::try_spend`
  contract (Verus `spend_answer`, Lean `ports.try_spend`) must follow it, and the gate's spend
  row needs re-proving against the new call.

## Round 5 (2026-12-23): CI run 51165549171 on 662a15c

One error left in Refinement.lean: `witness_closed_deny`'s slice bound. `first | simp | scalar_tac`
took the `simp` branch, which made progress but left `1 ≤ Usize.max` (an irreducible_def), so
the goal stayed open. Every alternative is now a closing one: `scalar_tac`, which knows the
Usize bounds (as in the chain layer), and a numBits case split as fallback. Everything else
(admit_eq, the fold loop, all corollaries, the other closed witness) built. Axioms, leanchecker
and the Lean mutants failed only because the module did not build.

## Round 6 (2026-12-23): CI run 51222232528 on fa73079

The step's `tail -200` hid the real error, in rounds 4 and 5 alike: both logs carry the same huge
pretty-printed table goal, so round 5's note that admit_eq built was wrong. The cause was found by
reproducing locally against a mock of the Aeneas library (real generated Funs/Types, tuple binds
emulated as `bind m (uncurry ..)`; D:\dos-target-shared\pepmock, never shipped). That run fails
the same way, fast: `generalize` of the effective verdict
"result is not type correct". Fixed in admit_eq:
- E is introduced with `obtain ⟨E, hE⟩ : ∃ E, .. = E` plus `simp only [hE]` (no type-correct
  abstraction needed);
- `absF` is now an `abbrev`: the table's `decide (..signed = .limit)` carries its instance at
  `(absF f).signed`, which simp and generalize compare at instances transparency;
- `owed_ite` folds the code's `if s then true else if a then true else any_limit` into
  `s || a || any_limit`, so one Bool `O` is split instead of three;
- a non-closing `norm_step` after each split replaces `close_or_skip` (a closing `simp ..; done`
  is rolled back when it does not close, so goals never shrank; the full product timed out).
Mock result: the whole Refinement.lean elaborates with 0 errors (only unused-simp-arg lints).
Workflow: the step now prints every `error` line with 15 lines of context before the tail, and
refinement.log is also uploaded on its own (`refine-pep-refinement-log`).

## Round 7 (2026-12-23): CI run 51267392975 on 477040e

One error left: `simp only [owed_ite, ..]` made no progress on the real library (in CI
`bind_tc_ok` is unused at the first simp while the mock uses it, so the bind shapes differ).
`owed_ite` and the folded flag are gone. The tail splits `s` and `a` instead, so each of the
code's `if`s becomes `ok ..` whatever the bind shape. Mock: 0 errors (27 s); admit_eq needs
50k-200k heartbeats there, so it gets `maxHeartbeats 1000000`. Every other step uses only generic
lemmas present in both (bind_ok, bind_tc_ok, uncurry_apply_pair, ↓reduceIte, ...) inside `try`.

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
| 8 | REPRODUCIBLE | partly | Aeneas/Charon/Lean (incl. its leanchecker)/Verus pinned in the workflow; one command per tool documented; no single top-level script yet |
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
