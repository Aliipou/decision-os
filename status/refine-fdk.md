# Status: F3-FDK, the legitimacy layer on the shipped Rust (`refine/fdk`)

Branch `refine/fdk` = `origin/rust/integrate` fast-forwarded to `origin/ws/consent` (69e3c43; integrate
has no `dos-consent`, E-F3-3) plus this work. Local commits only. Design: `design/refine-fdk.md`.
**A proof is valid only for the exact implementation and assumptions it covers.**

## What the layer is, exactly
- `crates/dos-consent/src/legit.rs` (NEW): `gate_core` (the rule order of the consent gate, CoreV2
  `decideC`/`decideN` with the E-B7 order), `class_of` (refusal -> record class), `outcome_refusal`.
  `gate::decide` takes its verdict and reason from `gate_core` and nothing else.
- `crates/dos-core/src/verdict.rs::meet` (and `rank`): the verdict lattice, DENY absorbing (E2E-15).
- NOT covered: `CoreV2.evaluate` as a whole has no Rust implementation (E-F3-2). `check_record`
  (signatures, rendering, manifest, capacity, revocation, fraud, disavowal) is not translated; its
  per-record classification is the explicit interface `FdkSpec.ClassifyFaithful` (a limiting part).

## The theorems (statements in the files)
| Where | Theorem | Says | Checked |
|---|---|---|---|
| `formal/fdk-aeneas/FdkSpec.lean` | `gate_deny_absorbing`, `gate_deny_absorbing_append`, `gate_waiver_denies` | an inalienable action or any signed waiver is DENY whatever else holds (E2E-15, E-B7) | locally, Lean 4.36.0 |
| same | `gate_allow_iff`, `gate_stale_defers`, `gate_silence_not_consent` | ALLOW iff positive support from every needed person; stale before missing | locally |
| same | `gate_bridge`, `gate_bridge_exact`, `gateC_bridge` | over a world's records, the Rust table gives `CoreV2.decideN`/`decideC`'s outcome: exact for ALLOW, DENY, DEFER(stale); DEFER reasons modulo E-F3-1 | locally |
| same | `reason_discrepancy_witness` | the E-F3-1 case is real (Rust `missing`, Lean `disavowed`) | locally |
| same | `gate_witnesses`, `bridge_witnesses` | every outcome reached, on CoreV2's vector world | locally |
| same | `meetS_*`, `foldl_meetS_deny` | meet: DENY absorbs, ALLOW identity, no amplification; a fold with DENY is DENY | locally |
| `formal/fdk-aeneas/Refinement.lean` | `gate_core_spec` | the EXTRACTED `gate_core` returns `ok (spec outcome)` for EVERY input: no panic, no divergence | **needs CI** |
| same | `gate_core_refines`, `gate_core_complete` | both directions: every result is the spec's; every spec input (via `concPs`) gets its outcome | **needs CI** |
| same | `rust_deny_absorbing`, `rust_waiver_denies`, `rust_allow_iff`, `rust_stale_defers` | the security properties on the extracted code | **needs CI** |
| same | `rust_refines_decideN` | layer theorem: under `ClassifyFaithful`, the extracted gate returns `decideN`'s outcome (as above) | **needs CI** |
| same | `class_of_*`, `outcome_refusal_spec`, `meet_spec`, `rust_meet_*` | classification, reported reason, meet on the extraction | **needs CI** |
| same | `witness_*` | concrete ALLOW / DENY / DEFER on the extraction; `witness_layer_allow`: the hypothesis is satisfiable | **needs CI** |
| `legit.rs`, `verdict.rs` (Verus) | ensures of `gate_core`, `class_of`, `outcome_refusal`, `has_*`, `any_*`, `first_missing`, `rank`, `meet` | `gate_core == s_gate` plus DENY absorbing, ALLOW iff support, stale rule stated separately; `meet` DENY absorbing, identity, selects an operand, no amplification | locally: **30 verified, 0 errors** |

## Evidence (local, this machine)
```
$ verus lib.rs --crate-type=lib --edition=2021 --crate-name fdk_verus     (verif-inputs/fdk-verus; Verus 0.2026.12.20.7c69201)
verification results:: 30 verified, 0 errors                                 exit 0
$ for m in $(mutate.py --list): mutate + verus
deny_overridable: verus exit 1 :: 29 verified, 1 errors :: error: postcondition not satisfied
drop_waiver: verus exit 1 :: 29 verified, 1 errors :: error: postcondition not satisfied
flip_stale_order: verus exit 1 :: 29 verified, 1 errors :: error: postcondition not satisfied
waiver_misclassified: verus exit 1 :: 29 verified, 1 errors :: error: postcondition not satisfied
meet_deny_rank: verus exit 1 :: 29 verified, 1 errors :: error: postcondition not satisfied
$ lean -o CoreV2.olean formal/core-v2/CoreV2.lean; lean -o FdkSpec.olean formal/fdk-aeneas/FdkSpec.lean   (Lean 4.36.0)
exit 0, no output (no error, no warning)
$ check_axioms.py (35 x #print axioms FdkSpec.*)
axiom check: 35 theorems, only ['Classical.choice', 'Quot.sound', 'propext']       exit 0
$ grep -nE "\bsorry\b|\badmit\b|^axiom|native_decide" formal/fdk-aeneas/FdkSpec.lean   -> exit 1 (none)
$ cargo +1.96.0-x86_64-pc-windows-gnu test -p dos-consent --lib
test gate::equiv::gate_core_handles_ten_thousand_records ... ok
test gate::equiv::gate_core_equals_the_old_fold_on_generated_classes ... ok
test gate::equiv::equivalent_on_every_gate_vector ... ok
test gate::equiv::equivalent_on_generated_worlds ... ok
test result: ok. 4 passed; 0 failed                                          exit 0
$ cargo +1.96.0-x86_64-pc-windows-gnu test -p dos-core -p dos-consent       (full, before rustfmt)
18 test binaries (doc tests included), every one "test result: ok"; 157 passed, 0 failed, 4 ignored (pre-existing)   exit 0
$ rustfmt --check (changed files) -> clean; then test -p dos-consent --lib --test gate_vectors -> 4 + 1 passed, exit 0
$ cargo clippy -p dos-core -p dos-consent --lib --tests -- -D warnings      exit 0, no warning
$ sanity: gate.rs mutated (detail dropped) -> equivalent_on_every_gate_vector FAILED ("vector rendering_forged"); restored
```

## Behaviour equivalence of the rewrite (owner-approved direction, E-F3-4)
`gate::equiv` (`crates/dos-consent/src/gate_equiv.rs`) holds `decide_reference`, the pre-split `decide`
copied verbatim (only renamed). Required: identical `ConsentDecision` (verdict, reason, detail, asks,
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
`deny_overridable` (a person's valid consent cancels their own waiver), `drop_waiver` (record-level
E-B7 rule removed), `flip_stale_order` (stale before waiver, the pre-E-B7 order), `waiver_misclassified`
(`InalienableRight` classified `Other`), `meet_deny_rank` (DENY ranked with DEFER: not absorbing).
Verus: 5/5 killed locally. Aeneas: each mutant is re-extracted; a kill counts only if the extraction is
clean (exit 0, no `sorry`, typechecks) and `Refinement.lean` then fails. **Needs CI.**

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
| 1 | SPEC | MET locally (review pending) | `FdkSpec.gate`, bridge to `CoreV2.decideN` (`gate_bridge*`); CI run: none yet |
| 2 | REFINEMENT both directions | NOT MET (written, unchecked) | `Refinement.lean`; needs the CI extraction. Covers `gate_core`/`class_of`/`outcome_refusal`/`meet`, not `check_record`, not `evaluate` |
| 3 | SECOND METHOD | MET locally | Verus 30 verified, 0 errors; CI job `verus` not run |
| 4 | NO HOLES | PARTIAL | FdkSpec: standard axioms only, no sorry; Refinement axioms and lean4checker need CI; `ClassifyFaithful` is an interface outside the irreducible ledger (limiting part) |
| 5 | BITES | PARTIAL | Verus 5/5 locally; Aeneas mutants need CI |
| 6 | NON-VACUOUS | MET for the model; extraction witnesses need CI | `gate_witnesses`, `bridge_witnesses`, `witness_*`, `witness_layer_allow` |
| 7 | GATED | NOT MET | the workflow triggers on every PR touching the code; making it a REQUIRED check is branch protection (owner) |
| 8 | REPRODUCIBLE | PARTIAL | pinned versions; one command per method (`verif-inputs/fdk/verus.sh`, the workflow); no single top-level command yet |
| 9 | COMPOSED | NOT MET | `Stack.no_unauthorized_effect` still takes `FdkOblig` over `CoreV2.evaluate`; this layer refines `decideC`, a part of it (E-F3-2) |
| 10 | INDEPENDENTLY REVIEWED | NOT MET | no red-team or verifier round yet |
