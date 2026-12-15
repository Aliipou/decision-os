# pep-formal: the E14 obligation in Lean, dos-pep Kani and fuzz

## Goal

Close three open items from `docs/PROJECT.md` sections 6 and 7:

1. The Lean composition model (`formal/pep/Pep.lean`) states only the final verdict. E14
   showed the meet keeps one verdict, not every input's obligation. State the per-input
   obligation fixed in the PEP (a LIMIT from any input owes a minimized payload, otherwise
   `limit_without_payload`) and prove the effect runs with the raw payload only if no
   input is LIMIT.
2. `dos-pep` has no Kani harness.
3. `dos-pep` has no fuzz target.

Out of scope: the other refusal rows in Lean (signature, binding, expiry, revocation), a
refinement proof, changing any existing theorem statement, dos-authority (E15, E16).

## Approaches

Lean:
- A. Add a `LimitOwed` premise to the existing `final` theorems. Changes existing statements
  (forbidden, rule 7).
- B. **Chosen.** A new function `gate` over `final` that models rows 15, 16, 22 and 23 in
  the order of `check.rs`, with the obligation on every input, and new theorems about it.
  Its core `gateCore` is over finite types, so its lemmas are proved by exhaustive cases
  and the list part is reduced to `decide (LimitOwed ...)`.

Kani:
- A. Harness `Pep::execute` end to end. Ed25519, SHA-256 and JSON parsing make it
  intractable for bounded model checking.
- B. **Chosen.** Move rows 15/16, 23 and the spend into pure functions
  (`effective_verdict`, `limit_obligation`, `spend_once`) that `check::run` and
  `Pep::execute` call, behavior unchanged (all dos-pep tests pass), and harness those plus
  the clock.

Fuzz: one target for raw bytes (parsers up to signature verification, and the rows after
it when the fuzzed decision is signed), one structured target that builds signed decisions
bound to the action so the verdict, obligation, expiry and spend rows are reached, and one
for `unknown_outcomes`.

## Failure modes (each must refuse)

- A LIMIT from any input without `transformed_payload`: `limit_without_payload`.
- Any non-permitting input: `verdict_defer` / `verdict_deny`.
- A replayed token, an invalid id, an unavailable store: `already_spent`, `bad_token_id`,
  `spent_store_unavailable`; the effect never runs.

## Test plan

- Lean CI job: the file elaborates, standard axioms only. Mutation: drop the per-input
  condition from `gate` and see the job fail.
- Kani CI job: the 4 new harnesses verify and every `cover!` is satisfied. Mutation: drop
  `limit_owed` from `limit_obligation` and see the harness fail.
- Fuzz smoke job: the 3 new targets build and run 60 s each without a crash.
- `cargo test -p dos-pep`: unchanged results after the refactor.
