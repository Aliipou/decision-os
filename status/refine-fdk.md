# Status: F3-FDK, the legitimacy layer on the shipped Rust (`refine/fdk`)

Branch `refine/fdk` = `origin/rust/integrate` (faf0415, consent merged, #35) plus this work. Local
commits only. Design: `design/refine-fdk.md`. Round 2: E-F3-1 and E-F3-2 done (ESCALATION.md).
**A proof is valid only for the exact implementation and assumptions it covers.**

## What the layer is, exactly
- `crates/dos-consent/src/legit.rs`: `gate_core` (consent gate rule order, CoreV2 `decideN`, E-B7),
  `missing_reason` (order-independent, E-F3-1), `class_of`, `outcome_refusal`, and the record judge
  `judge_record` (+ `term_rule`, `len_within`, `cap_holds`, `caps_*`, `revocs_verdict`,
  `disavs_verdict`): every `ValidV2` check in `check_record`'s order, over facts (E-F3-2).
- `gate::check_record = judge_record(record_facts(..))`; `record_facts` only reads.
- `crates/dos-core/src/verdict.rs::meet`/`rank`: the verdict lattice, DENY absorbing (E2E-15).
- Remaining assumption: `FdkJudge.FactsFaithful` (each fact read correctly: store lookups, Ed25519,
  SHA-256, the renderer, id comparison, the k-of-n attestor count) and `FdkJudge.WF` (unique
  principal and manifest ids). `CoreV2.evaluate` as a whole has no Rust implementation.

## The theorems
| Where | Theorem | Says | Checked |
|---|---|---|---|
| `FdkSpec.lean` | `gate_deny_absorbing*`, `gate_waiver_denies`, `gate_allow_iff`, `gate_stale_defers`, `gate_silence_not_consent` | DENY absorbs; signed waiver DENY (E-B7); ALLOW iff support; stale before missing | locally, Lean 4.36.0 |
| same | `missingRec_eq`, `missingReason_perm` | the Rust recursion computes the rule; the reason is order-independent | locally |
| same | `gate_bridge`, `gateC_bridge` | over a world's records the gate is EXACTLY `decideN`/`decideC` (no `coarse`) | locally |
| same | `reason_agreement_witness`, `gate_witnesses`, `bridge_witnesses` | the old E-F3-1 case now agrees, both orders; every outcome reached | locally |
| `FdkJudge.lean` | `judge_classes` | on `Nice` facts the judge's class is `classify`'s three-way table | locally |
| same | `judge_bridge`, `classifyFaithful_of_facts`, `judged_gate_is_decideN` | on a world's facts (`WF`) the judge's class IS `classify`; the gate over judged facts is `decideN` | locally |
| same | `judge_waiver`, `judge_witnesses` | E-B7 at record level; every class reached on CoreV2's vector world | locally |
| `Refinement.lean` | `gate_core_spec`, `gate_core_refines`, `gate_core_complete`, `missing_reason_spec` | the EXTRACTED gate returns `ok (spec)` for every input, both directions | **needs CI** |
| same | `rust_refines_decideN` | under `ClassifyFaithful`, the extracted gate returns exactly `decideN`'s outcome | **needs CI** |
| same | `judge_record_spec`, `term_rule_spec`, `len_within_spec`, `*_verdict_spec`, `rust_judge_waiver`, `rust_judge_classifies` | the extracted judge returns the model judge's answer; under `FactsFaithful` its class is `classify` | **needs CI** |
| same | `meet_spec`, `rust_meet_*`, `witness_*` | meet and concrete outcomes on the extraction | **needs CI** |
| Verus (`legit.rs`, `verdict.rs`) | ensures of every function above | `== s_*` specs plus DENY absorbing, ALLOW iff, stale rule, judge E-B7 clause | locally: **91 verified, 0 errors** |

## Evidence (local, this machine, round 2)
```
$ verus lib.rs ... (verif-inputs/fdk-verus; Verus 0.2026.12.20.7c69201)
verification results:: 91 verified, 0 errors
$ 9 mutants (mutate.py --list), each: mutate + verus
every one: "verification results:: 90 verified, 1 errors"  (9/9 killed)
$ lean (4.36.0) CoreV2, FdkSpec, FdkJudge -> no error, no warning
$ check_axioms.py (#print axioms of all FdkSpec + FdkJudge theorems)
axiom check: 70 theorems, only ['Classical.choice', 'Quot.sound', 'propext']
$ grep sorry/admit/axiom/native_decide FdkSpec.lean FdkJudge.lean -> none
$ cargo test -p dos-core -p dos-consent  -> every binary "test result: ok", 0 failed (see commit round)
  gate::equiv: 6 passed (vectors exact; 600 generated worlds, 2983 records check_record == reference,
  2 E-F3-1 reason changes, each checked field by field; 20 000 class lists vs spec_fold and old_fold;
  order reversal; term rule vs Consent::term_ok on 40 000 edge cases incl. i64 extremes)
$ wire.sh simulated on the CI artifacts of run 51044717878 (lakefile.lean and lakefile.toml): exit 0
```
CI run 51044717878 (538eed3): rust, lean-model, verus SUCCESS; aeneas FAILED at the wiring step:
Aeneas at the pinned rev emits Lean module headers (`public import DosConsent.Types`) and `wire.sh`
matched only `^import`, so `prefix()` returned nothing and `set -e` exited silently. Fixed (both
forms accepted, failures now print the line and the imports).
CI run 51094806051 (2ecc9f0): rust, lean-model, verus (86/0) SUCCESS; wiring fixed; aeneas FAILED
because the generated `Funs.lean` did not parse (540:89 "expected '=>'", every variant): the single
long early-return chain of `judge_record` made Aeneas nest the Lean 30+ levels and wrap a match
pattern (`DisavsFact.Read` / `l2 =>`) onto the next line, which the indentation-sensitive `match`
syntax rejects. Fixed by splitting the judge into shallow steps `judge_terms`, `judge_manifest`,
`judge_caps`, `judge_sources`, `judge_uses` (same checks, same order; Verus spec per step,
`Refinement.lean` spec per step). Verus now 91 verified, 0 errors.
CI run 51104932955 (8ab4fd4): the extraction PARSES, all 9 mutants apply; rust, verus, lean-model green.
Refinement errors (round 4 fixes): `ok x >>= f` is not `rfl` at this Aeneas rev (Result is an
interaction tree) -> Aeneas's `bind_ok`/`bind_tc_ok`; `cases` on `ok a = ok b` -> injectivity via
simp; `step` needs a `WP.spec` goal -> `len_within_wp` + `eq_ok_of_spec` (chain layer's helper);
`if c then ok a else ok b = ok (if c then ..)` leaves -> `fdk_arith` (split both sides, `omega`
on contradictory scalar hypotheses); `whnf` timeouts from destructuring the 20-field
`RecordFacts` -> per-field `rfl` lemmas `af_*` and `cases` only on the fields a step reads; the
model's `judgeTail` split into `judgeSources`/`judgeUses` to mirror the Rust steps (FdkJudge
re-checked: 70 theorems, standard axioms). Workflow: `defaults.run.shell: bash` (pipefail on
every step) plus explicit `set -o pipefail` where exit codes matter; the erasure step's
`cargo build | tail -3` had masked failures.
CI run 51165513673 (0b4570b): rust, verus (9/9), lean-model green; aeneas base refinement FAILED
(first error `len_within_wp` 465 `split`; last `judge_record_spec`: `cases h : f.person_matches`
-> "generalize: result is not type correct"); the log was `tail -80`, so the rest was hidden.
GATE BUG in that run: the Aeneas mutant step reported "killed 9/9" while the base proof failed;
those kills were vacuous. Round 5:
- gating copied from the chain/PEP layers: the base step writes `base_proof_ok` only if
  `lake build V_original.Refinement` exits 0, the log has no `sorry` warning and `no_holes.py`
  is clean (generated files, Refinement, FdkSpec, FdkJudge, CoreV2); the axiom step deletes it on
  any axiom failure; without it the mutant step prints "NOT evaluated" and FAILS. A kill counts
  only if the mutant's `Refinement.lean` equals the base modulo `import V_<m>.`, its extraction
  is clean and typechecks, and the FIRST error of its build is inside its own `Refinement.lean`
  at a line where the base log has no error. Full refinement log kept in the artifact.
- `lean4checker` (no v4.36 tag) replaced by the toolchain's `bin/leanchecker` (as PEP), with a
  can-fail check on a missing module.
- the judge proofs rewritten without `step`/`progress`/`split`/`cases h : term`: case lemmas
  (`bool_cases`, `prin_cases`, `mf_cases`, ...) + `simp only [h]`, every scalar comparison split in
  generated and `.val` form and rewritten with `eq_true`/`eq_false`; `len_within` via
  `I64.sub_spec`/`I64.add_spec` + `eq_ok_of_spec` + `omega`. Checked locally against a MOCK of
  the Aeneas library (`Result`, scalars, `bind_ok`, `WP.spec`, the two scalar specs; Funs/Types
  of the round-3 artifact verbatim except `partial_fixpoint` -> structural): 0 errors; the only
  `sorry`s are the mock's `scalar_tac` (bounds of an `I64`). The mock is not the real library
  (simp set, `ok` as an interaction tree, literal lemmas), so this is NOT the CI result.

## Behaviour equivalence of the rewrite (owner-approved direction, E-F3-4)
`gate::equiv` (`crates/dos-consent/src/gate_equiv.rs`) holds `decide_reference` and
`check_record_reference`, the pre-split functions copied verbatim (renamed; the reference decide
calls the reference check). `decide` must equal the reference except the owner-approved E-F3-1
reason change, which is asserted case by case; `check_record` must equal its reference on every
record. Required: identical `ConsentDecision` (verdict, reason, detail, asks,
relied-on) on all 63 named worlds of `tests/vectors/gate.json` (file unchanged), on 600 generated worlds
(three named worlds merged, extra and duplicate persons, irreversible flips, inalienable needs, per-person
store failures, stale and erroring freshness; the run must reach ALLOW, DEFER and DENY and at least 12
distinct reasons), and `gate_core` against the old fold on 20 000 generated classifications (all 5 rule
outcomes reached). The existing tests `gate_vectors.rs`, `consent_props.rs`, `rv_render_fields.rs` are
unchanged.

Rust constructs avoided in `legit.rs`, and why:
| construct | problem | replacement |
|---|---|---|
| closures (`map_err`, `is_some_and`, `get_or_insert` chains) | higher-ranked closure bounds are not translated (refine-aeneas round 1) | none in the core; the shell keeps them, outside the proof |
| `Vec` + `for` loops with mutable flags | loop translation and its proof shape vary by Aeneas version | structural recursion over owned `Box` lists (`Records`, `Persons`) |
| generic store traits (`Registry`, `ConsentSources`) | trait dictionaries in the translation | the core takes plain values; the shell does the I/O |
| derived `PartialEq` on the recursive types | Verus rejects derives on recursive types (cycle via `dyn Debug`) | no derives on `Records`/`PersonScan`/`Persons` |
| `==` on enums inside the core | pulls the derived `PartialEq` impl into the translation | `match` only |

## Mutants (`verif-inputs/fdk/mutate.py`, one exact replacement each, must occur exactly once)
`deny_overridable`, `drop_waiver`, `flip_stale_order`, `waiver_misclassified`, `meet_deny_rank`,
and round 2: `missing_reason_first` (E-F3-1 regression), `judge_drop_not_terminable`,
`judge_ignore_disavowal`, `judge_act_cap_off_by_one`. Verus: 9/9 killed locally. Aeneas: a kill
counts only with a clean, typechecking extraction and a failing `Refinement.lean`. **Needs CI.**

## CI: `.github/workflows/refine-fdk.yml` (NOT run yet; no credentials here)
Jobs `rust`, `lean-model`, `verus`, `aeneas`, `verdict`. Every step after checkout has `if: always()`
(none is skipped, none is `continue-on-error`); `verdict` fails unless all four jobs succeeded.
Pins: Lean 4.36.0 (model job), Verus 0.2026.12.20.7c69201 + rustc 1.100.1, Aeneas 6aaefc2b (Charon from
its pin; same as refine-aeneas), lean4checker v4.36.0. Expected first-run risks: Charon's flags
(`--start-from` repeated, `-- --ignore-rust-version`), Aeneas's names for the generated items, the module
prefix (read from the generated `Funs.lean`), whether `Box` is erased in the Lean types, the lean4checker
tag. `Probe.lean` prints the generated definitions on every run so the next round can fix shapes.

## The 100/100 bar
| # | Point | Status | Evidence |
|---|---|---|---|
| 1 | SPEC | MET locally | `FdkSpec.gate` exact bridge to `decideN`; `FdkJudge.judge` bridge to `classify` |
| 2 | REFINEMENT both directions | NOT MET until CI | `Refinement.lean` (gate, judge, meet) written against the generated shapes; unchecked |
| 3 | SECOND METHOD | MET locally (CI verus job passed on 538eed3) | Verus 91 verified, 0 errors |
| 4 | NO HOLES | PARTIAL | model: 70 theorems, standard axioms; Refinement axioms/lean4checker need CI; `FactsFaithful` + `WF` remain |
| 5 | BITES | PARTIAL | Verus 9/9 locally; Aeneas mutants need CI |
| 6 | NON-VACUOUS | MET for the model; extraction witnesses need CI | `*_witnesses`, `witness_*` |
| 7 | GATED | NOT MET | required-check status is branch protection (owner) |
| 8 | REPRODUCIBLE | PARTIAL | pinned tools; one workflow; no single local command |
| 9 | COMPOSED | NOT MET | `Stack.no_unauthorized_effect` still takes `FdkOblig` over `CoreV2.evaluate` |
| 10 | INDEPENDENTLY REVIEWED | NOT MET | no red-team round yet |
