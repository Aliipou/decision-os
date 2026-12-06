# Status: derivation checker spike (`dos-derive`)

Design: `design/derivation.md`. Branch `spike/derivation`, base `rust/integrate`.

## What changed

- New crate `crates/dos-derive` (no runtime dependencies; dev-dependency `proptest 1.12.0`,
  already in `Cargo.lock`):
  - `src/model.rs` (238 lines): Core v2 facts, request, policy, verdicts, and one function per
    CoreV2.lean definition (`active`, `covers`, `narrower`, `root_link`, `link`, `trusted`,
    `ownership_clear`, `valid_consent`, `consents_ok`, `hard_denied`, `learned_denied`, ...).
  - `src/derivation.rs` (70): `Derivation { rules, claim, steps }`, `Step { rule, premises,
    fact }`, rule names.
  - `src/check.rs` (307, TRUSTED): `check(policy, facts, request, derivation) ->
    Result<Verdict, CheckError>`. The rule-to-Lean table is in its module doc and in the design.
  - `src/eval.rs` (144, untrusted): reference evaluator `evaluate` that emits derivations.
  - `tests/unit.rs` (15 tests), `tests/props.rs` (5 tests, 4 of them proptest properties
    at 512 cases each).
- `Cargo.lock`: adds the `dos-derive` package entry only.
- No existing test, spec, vector or Lean file was touched; `CoreV2.lean` is not on this
  branch and was only read from `origin/design/formal-core-v2`.

Previous agent's leftovers: an untracked `spikes/derivation` (separate workspace, generic
Datalog checker with a parser) and a one-step addition to `.github/workflows/formal.yml`
running Kani on it. Both were discarded from the worktree (the workflow edit reverted; the
directory moved to a temp folder outside the repo); see the design for why approach B was
chosen instead.

## Evidence

Gate (with `CARGO_TARGET_DIR=D:\dos-target-shared\derive-spike`):

```
PS> $env:CARGO_TARGET_DIR = "D:\dos-target-shared\derive-spike"; powershell -NoProfile -ExecutionPolicy Bypass -File C:\Users\admin\.claude\hooks\dos-gate.ps1 -RepoPath C:\Users\admin\dos-wt\derive-spike; "gate exit code: $LASTEXITCODE"
gate exit code: 0
```

Clippy (`cargo +1.96.0-x86_64-pc-windows-gnu clippy --offline -j 1 -p dos-derive --all-targets --no-deps -- -D warnings`):

```
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 1.84s
```

Tests (`cargo +1.96.0-x86_64-pc-windows-gnu test --offline -j 1 -p dos-derive`):

```
     Running tests\props.rs
running 5 tests
test reference_derivations_accepted ... ok
test stale_derivations_refused_or_sound ... ok
test random_derivations_sound ... ok
test scenarios_cover_every_row ... ok
test single_mutations_refused_or_sound ... ok
test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.17s
     Running tests\unit.rs
running 15 tests
test claim_alone_is_not_trusted ... ok
test empty_facts_never_allow ... ok
test hard_deny_and_untrusted ... ok
test lean_consistent ... ok
test lean_witness_defer_consent_missing ... ok
test lean_witness_defer_ownership_unclear ... ok
test lean_witness_defer_rule_conflict ... ok
test lean_witness_deny_no_grant ... ok
test omitted_coowner_refused ... ok
test oversized_refused ... ok
test revoked_grant_stale_derivation_refused ... ok
test rule_set_and_unused_step ... ok
test stale_allow_under_new_deny_or_unknown_effects_refused ... ok
test two_link_chain_with_consent_allows ... ok
test unknown_rule_cycle_fact_not_in_set ... ok
test result: ok. 15 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.43s
```

No `unwrap(`, `expect(`, `panic!` or `unsafe` in `src/` (search of `crates/dos-derive/src/*.rs`
finds only the doc comment that says so); the workspace lints (`unsafe_code = forbid`, clippy
`unwrap_used`, `expect_used`, `panic`, `indexing_slicing` = deny) apply to the crate.

### Mutation check of the checker

Six deliberate bugs in `check.rs`, one at a time, then the file was restored (script output):

| Mutant | Bug | Caught by |
|---|---|---|
| m1 | `allow` skips the deny queries | `stale_derivations_refused_or_sound` |
| m2 | `consents_ok` does not enumerate who must consent | `stale_derivations_refused_or_sound` |
| m3 | any grant counts as in the set | `stale_derivations_refused_or_sound` |
| m4 | `root_link` skips `Active` | `stale_derivations_refused_or_sound` |
| m5 | refusal claim trusted | `single_mutations_refused_or_sound`, `random_derivations_sound`, `stale_...` |
| m6 | `ownership_clear` skips "effects known" | `stale_derivations_refused_or_sound` |

```
== m0_none
test result: ok. 5 passed; 0 failed; ...
test result: ok. 15 passed; 0 failed; ...
== m1_no_deny_query
test stale_derivations_refused_or_sound ... FAILED
== m2_no_consent_enum
test stale_derivations_refused_or_sound ... FAILED
== m3_any_fact
test stale_derivations_refused_or_sound ... FAILED
== m4_no_active
test stale_derivations_refused_or_sound ... FAILED
== m5_trust_refusal_claim
test random_derivations_sound ... FAILED
test single_mutations_refused_or_sound ... FAILED
test stale_derivations_refused_or_sound ... FAILED
== m6_no_effects_known
test stale_derivations_refused_or_sound ... FAILED
```

(cargo stops at the first failing test binary, so the unit tests were not run under the
mutants by this script.) Lesson recorded: the first version of the property tests (mutations
of a derivation checked against the SAME facts) caught only m5; m1 to m4 were caught only by
unit tests and m6 by nothing. The stale-replay property (derive under one fact set, check
under a perturbed one) was added for that reason, together with the unit test
`stale_allow_under_new_deny_or_unknown_effects_refused`.

## Not done

- Optional Lean soundness file: NOT written. The gate compiles each changed `.lean` file
  standalone (`lean.exe file`), so a new file cannot import `CoreV2.lean`; a soundness proof
  would have to be stated against a copy of the definitions, which proves nothing about the
  real model. The right target is a Lake package importing `CoreV2` (spec 8.3).
- Wire format (JCS JSON), fact digests and signatures, action fingerprint, `choose` (spec 6
  step 7), the live path. Facts are cited by value and checked by membership.
- Red team and verifier rounds (CLAUDE.md steps 3 to 5) have not run on this change.

## Open risks

- The evaluator and the checker share `model.rs`; a wrong predicate there would pass the
  property tests. The unit tests pin the five Lean `decide` witnesses, which covers each
  row once, not each predicate in depth.
- A producer may present a would-be DEFER as `DENY(no_grant)` by omitting the chain. Safe
  (lower verdict) but loses the escalation; callers that need the precise row must run the
  evaluator.
- Chain search in the evaluator is exponential in the worst case (all simple paths); fine
  for a spike, not for the live path. The checker itself never searches.
