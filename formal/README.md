# Formal models and bounded proofs

Everything here is a model of the design or a bounded check of the code, not a proof of the
whole Rust program. Lean 4.36.0, core only (no Mathlib), no `sorry`; every theorem depends at
most on `propext`, `Quot.sound`, `Classical.choice` (`.github/workflows/formal.yml` prints and
checks this for every `theorem` in every `formal/**/*.lean`). Check one file with
`lean formal/<dir>/<File>.lean`: no output and exit 0 means it checks. Theorem statements are
never edited to make something pass (RUST_REWRITE.md rule 7).

## Lean models

| File | Models | Theorems (names) |
|---|---|---|
| `audit/Audit.lean` | hash chain of `crates/dos-audit` | `append_valid`, `seq_eq_index`, `fork_free`, `valid_prefix`, `anchor_binds`, `truncation_visible` |
| `audit/Verdict.lean` | `crates/dos-core/src/verdict.rs` | `meet_comm`, `meet_assoc`, `meet_idem`, `deny_absorbs`, `allow_identity`, `meet_permitting`, `composeWith_permitting`, `composeWith_rank`, `composeWith_deny`, `parse_other_is_deny` |
| `core-v2/CoreV2.lean` | decision semantics of `spec/formal-core-v2.md` (a specification, not yet code) | `consistent`, `allow_has_positive_support`, `no_allow_from_empty_facts`, `silence_is_not_consent`, `allow_antitone`, `revocation_never_grants`, `deny_never_grants`, `coowner_never_grants`, `allow_respects_every_person`, `violation_never_chosen`, `chain_within_root`, `delegation_within_owner_rights`, `owner_cannot_delegate_forbidden`, `halt_when_nothing_permissible`, `layer0_frozen`, `witness_*` (full list in the file header) |
| `authority/Authority.lean` | attenuation and delegation chain of `crates/dos-authority` | `attenuates_monotone`, `covers_trans`, `narrower_trans`, `chain_narrower_root`, `chain_narrower_ancestor`, `chain_delegate_on_parents`, `grants_within_root`, `expired_chain_invalid`, `revoked_chain_invalid`, `revoked_prefix_invalid`, `stale_epoch_invalid`, `empty_chain_invalid`, `empty_chain_grants_nothing`; OWNER-DOMAIN on `verifyOwned` (the Rust `verify_chain`, owned-only since E15): `owned_chain_within_domain`, `machine_anchor_refused`, `empty_domain_refused`, `unknown_anchor_refused`, `root_outside_domain_refused`, `grants_within_domain`, `grantsOwned_within_root`, `verifyOwned_verify`, `verifyOwned_of_verify_false`, `grantsOwned_grants`, `empty_chain_owned_invalid`, `empty_chain_grantsOwned_nothing`, `expired_owned_invalid`, `revoked_owned_invalid`, `stale_epoch_owned_invalid`; `witness_*`, `witness_owned_*` |
| `pep/Pep.lean` | verdict composition and one-time spend of `crates/dos-pep` | `final_rank_authority`, `final_rank_evaluator`, `final_rank_signed`, `final_permitting`, `final_allow_needs_authority`, `empty_evaluators_allow_needs_authority`, `second_spend_refused`, `step_held`, `held_after_trace`, `no_second_grant`, `effect_failure_irrelevant`, `store_down_refuses`, `witness_*`, `reuse_after_expiry_with_new_expiry` |

What each theorem group says, in one line:

- Authority: a valid child is never more permissive than its parent (rights, scope, expiry,
  epoch) and the parent holds DELEGATE; along a valid chain every link is narrower than the
  root and every ancestor, so what the chain grants is within the root; an expired link, a
  revoked ancestor or a stale epoch invalidates the whole chain; the empty chain grants nothing.
- Authority, owner domain (E15): Rust `verify_chain` is owned-only and is modelled by
  `verifyOwned` (Rust `BuiltinPdp::decide` by `grantsOwned`). A chain it accepts has a human
  anchor with a non-empty domain and every capability at every depth inside that domain; a
  root resource outside the domain refuses; it inherits every refusal of the chain checks.
  E15 removed the un-owned Rust path but no theorem: `verify` and `grants` stay in the model,
  with their statements unchanged, as the chain checks without the owner check (a lemma-level
  predicate, no longer a Rust entry point), and every result about them lifts to the owned
  verifier through `verifyOwned_verify` and `grantsOwned_grants`. No theorem was deleted or
  restated.
- Pep composition: the final verdict is `meet(signed, compose_with(authority, evaluators))`;
  it is never less restrictive than the authority verdict, any evaluator, or the signed
  verdict; it permits only if all of them permit; ALLOW needs the authority to ALLOW, also
  with no evaluators.
- Pep spend: a second spend of a token id is refused; once spent, a token stays spent or
  expired through any trace of later operations (garbage collection, failing effects, store
  errors, any clock values); the effect outcome never changes the spent set.

## Kani harnesses (bounded, on the real code, `#[cfg(kani)]` next to the code)

Run `cargo kani -p <crate>`; CI installs Kani (`formal.yml`). Not installable locally, so
**the dos-authority harnesses below have never been run**; `dos-core` harnesses are the
earlier ones.

| Crate / file | Harnesses | Bound |
|---|---|---|
| `dos-core/src/verdict.rs` | meet and compose properties | up to 4 evaluators |
| `dos-authority/src/cap.rs` | `covers_is_reflexive`, `covers_is_transitive_on_valid_items`, `exact_covers_only_itself`, `star_covers_everything`, `right_set_subset_is_a_preorder` | strings of at most 3 ASCII bytes; rights over all 256 bit sets |
| `dos-authority/src/anchor.rs` | `owner_check_accepts_exactly_human_covered_roots` (E15) | kind arbitrary, domain 0 to 2 items and one root resource, each at most 3 ASCII bytes |
| `dos-authority/src/chain.rs` | `expiry_narrowing_is_monotone`, `epoch_narrowing_is_monotone`, `scope_within_means_some_parent_covers`, `rights_subset_does_not_amplify` | all `i64`/`u64`; scope: 2 parent items, 1 child item, at most 3 ASCII bytes |

Each harness has `kani::cover!` checks so that a vacuous pass (assumptions excluding every
case) shows up as an unsatisfied cover.

## Assumptions

- Ed25519 signatures are unforgeable and verified strictly; SHA-256 is collision resistant.
  Neither is modelled: the authority model takes every link as correctly signed by its stated
  issuer, and capability ids are an arbitrary function.
- The key store and revocation source answer honestly (their errors refuse in the Rust code;
  the model only has the honest case).
- Time is a caller-supplied integer; the PEP clock only goes up (modelled by `max`).
- A token id is bound to one expiry (kernel-minted unique ids). Without it, replay after
  expiry is possible: `reuse_after_expiry_with_new_expiry` is the concrete trace.
- The store's `try_spend` is an atomic test-and-set (concurrency is not modelled).
- Resources are in parsed normal form (`exact s` or `pat p`); the Kani harnesses check the real
  string function on bounded strings.

## What is NOT proved

- That the Rust code implements the models. The Lean files follow the Rust checks in the same
  order and the Kani harnesses check the pure functions, but the link is tests and conformance
  vectors, not a refinement proof.
- The wire format, canonical JSON, set ordering and size bounds, the cycle check, actor
  equality in the PDP, audit entry contents, crash consistency between audit and spend, the
  other rows of the PEP refusal table.
- Anything about the Kani harnesses beyond their stated bounds.

## Route from the models to the Rust code (decided 2026-11-29)

Prior art, from the owner's lab repos (`sg-rust-verif-lab`, `sg-iris-lab`; all about the OLD
`dag.rs`, not these crates): Rocq/Iris HeapLang models (machine-checked, model only); a Verus
proof of the walk (9 verified, 4 of 4 mutants fail, on a hand copy); Kani on a model (bounded,
4 nodes); a differential test of the real function against the model (about 180k cases);
Aeneas extraction whose Lean output elaborates in CI but has no theorem; RefinedRust whose
toolchain builds but produced no proof; Flux, Creusot and Prusti specs never run (Flux is
weak on 64-bit bit-set reasoning, which is the core of attenuation).

What we do, in order, smallest first. Each step must not weaken a theorem statement.

1. **Keep Kani on the pure helpers** (`covers`, `scope_within`, `expiry_narrows`,
   `epoch_narrows`, rights subset). Already in CI, with non-vacuity covers.
2. **Differential test, Lean model against the real crate** (RUST_REWRITE Phase 6): the
   lab's `model_conformance` approach, which found real bugs. Cheapest link between a model
   and code.
3. **Aeneas on the same pure helpers**, then prove they refine `Authority.lean`
   (`Narrower`, `covers`). Lean is already in CI and the Aeneas Lean output already elaborates
   there. This is the first real proof about the Rust source.
4. **Verus** only if step 3 stalls on bit-set lemmas (it handled u64 well in the lab).

Not doing now: extending the Iris/Rocq models (old design, about one hour cold build, no
Rust-level proof), RefinedRust and Flux (no working proof, or weak for this property). The
imported `formal/iris` stays as prior art. New facets (E16: `not_before`, depth counter) get
their Lean lemma and Kani harness first, then enter steps 2 and 3.
