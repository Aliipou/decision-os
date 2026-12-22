# Design: F3-FDK, the legitimacy layer proved on the shipped Rust

## Goal
Discharge `FdkOblig` at IMPLEMENTATION level for the Rust that exists: the consent gate's
decision (`dos_consent::gate::decide`, Lean `CoreV2.decideC`/`decideN`) and the verdict meet
(`dos_core::verdict::meet`, E2E-15). Two methods on the same source (Aeneas to Lean, Verus in
the file), mutants that must break both, non-vacuity witnesses, standard axioms only.

Out of scope (and why): `CoreV2.evaluate` as a whole (grants, chains, ownership, deny rules) has
NO Rust implementation (`status/f1-stack.md`); there is nothing to refine. Round 2 (E-F3-2): the
record-level rules are the Aeneas-subset `legit::judge_record` over facts; only the fact reads
(stores, Ed25519, SHA-256, renderer, id comparison, attestor count) stay outside, as
`FdkJudge.FactsFaithful`. The DEFER reason is order-independent (E-F3-1), so the bridge is exact.

## Approaches
1. Translate `gate.rs` as is. Rejected: traits with generic stores, closures (`map_err`,
   `is_some_and`), `String`/`format!`, Ed25519/SHA-256 and the renderer are all reached; Aeneas
   does not translate higher-ranked closure bounds (seen on dag.rs, refine-aeneas round 1) and the
   proof would sit on the I/O plumbing, not on the rule order.
2. CHOSEN: split the rule order into `legit.rs`, in the Aeneas subset (enums, `match`, structural
   recursion over `Box` lists; no closures, traits, iterators or arithmetic). `decide` reads the
   sources, classifies each record (`class_of`) and takes the verdict from `gate_core` and nothing
   else. The pre-split `decide` is kept verbatim as `decide_reference` in a test module, and the
   two must return identical `ConsentDecision`s on the 63 gate vectors, 600 generated worlds and
   20 000 generated classifications.

## Failure modes (each must refuse)
- A waiver next to a valid consent, an unreadable person or a stale source: DENY (E-B7).
- An unreadable person: DEFER(stale), never skipped into ALLOW.
- No needed person / no records: ALLOW only when nobody is needed; a person with no record blocks.
- Deep record lists: recursion depth = records per person (10 000 tested).

## Test plan
`cargo test -p dos-core -p dos-consent` (equivalence tests in `gate::equiv`); Verus locally and in
CI; Lean model locally (Lean 4.36) and in CI; Aeneas extraction + refinement + mutants in CI only.
