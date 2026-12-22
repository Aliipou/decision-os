# F3-PEP: prove the shipped PEP spend/refusal logic refines `formal/pep/Pep.lean`

## Goal

`PepOblig` in the stack theorem (`Stack.no_unauthorized_effect`, F1) is discharged only at MODEL
level, by `Pep.final_permitting`, `Pep.step_held`, `Pep.held_refuses` and `Pep.store_down_refuses`.
This task proves that the REAL dos-pep code implements that model, twice, on the same source:

1. Lean: the Aeneas translation of the shipped functions refines the model, both directions, no
   panic, no divergence.
2. Verus: specs inside the same Rust file, attribute style, behind `cfg(verus_keep_ghost)`.

Both proofs must break on each mutant of the security logic, in CI
(`.github/workflows/refine-pep.yml`). Bar: the owner's 10 points (status/refine-pep.md).

Out of scope: rows 1 to 14 (parsing, Ed25519, fingerprint: canonicalization and crypto layers),
the spent store's own atomicity and durability (F3-PERSIST), the audit sink (F3-AUDIT).

## What is proved, exactly

The PEP decision after the signature and binding checks, rows 15 to 25 of the refusal table in
`design/pep.md`, moves into one module, `crates/dos-pep/src/gate.rs`:

- `fold_evaluators` (the meet of the authority with every evaluator, and "any evaluator said
  LIMIT"), `meet`, `permits`, `clock_max` (the high-water clock);
- `admit<P: Ports>`: rows 15 to 25 in table order. Its I/O (revocation source, audit intent,
  `try_spend`) goes through the trait `Ports` (`&mut self`), so the ORDER of the calls, and the
  fact that the store is reached only after every other row passed and the intent is durable,
  are part of the function the proofs are about.

`check::run` keeps rows 1 to 14 and gathers the inputs of rows 15 to 23 into `gate::Facts` by pure
lookups (no I/O, no refusal). `Pep::execute` builds the adapter `Live` (it forwards each `Ports`
call to the trusted store and remembers the intent receipt; it decides nothing) and maps the
gate's result to the audit entries exactly as before.

Lean statement (`verif/pep-refine/Refinement.lean` + `PepTable.lean`): against a world whose
revocation and audit answers are arbitrary and whose spent store is the model's (`Pep.trySpend`,
or down, or rejecting the id), the extracted `gate.admit` returns exactly `PepTable.table`, and:
- `admit_grant_iff`: it grants iff every row before the spend passes AND
  `(Pep.step ⟨spent, now⟩ now (spend id exp | storeDown)).2 = true`; the verdict is `Pep.final`;
- `table_spent_pre` / `table_spent_refused`: the spent set after the call is `Pep.step`'s, or
  unchanged if an earlier row refused (the store is never called);
- `admit_grant_permitting` (`Pep.final_permitting`), `admit_store_down` (`store_down_refuses`),
  `admit_held_refuses` (`held_refuses`), `admit_keeps_held` (`step_held`), `admit_total`.

Verus statement (gate.rs): `admit` ensures `(r, *final(p)) == admit_spec(*old(p), ..)`, where the
world is uninterpreted (`revoked_answer`, `spend_after`, ...: nothing assumed about the stores)
and `admit_spec` is the same table; lemmas `lemma_grant` (final permits and so does every input,
token unexpired), `lemma_only_first_grants`, `lemma_refused_early_no_spend`, `lemma_witnesses`.

## Two approaches, and the choice

A. Extract `check::run` and `Pep::execute` as they are. Rejected: they parse JSON, call Ed25519,
   use closures, iterators, `?`, `catch_unwind`, `String` and `HashSet`; Aeneas translates none of
   those usefully, and the chain layer (REFINEMENT_AENEAS.md) showed `Iterator::find` alone stops it.
B. Move the decision rows into a small module in the subset both tools translate, keep the I/O
   behind a trait so the call order is inside the proved function, and prove the old and new code
   behave identically on generated cases. CHOSEN (owner-approved direction, with equivalence tests).

Constructs avoided in gate.rs, and why:

| construct | problem | replacement |
|---|---|---|
| `evaluators.iter().copied().fold(authority, meet)` (dos-core `compose_with`) | iterator + closure | index `while` loop (`fold_evaluators`), `#[allow(clippy::indexing_slicing)]` with the bound proved by both tools |
| `dos_core::verdict::meet` / `is_permitting` / `==` on `Verdict` | foreign bodies are opaque to Charon | local `meet` (a match table), `permits`, `matches!` helpers; exhaustive equivalence test against dos-core |
| `?`, `map_err`, `ok_or` | Try trait plumbing | explicit `match` / early `return` |
| `AtomicI64::fetch_max(..).max(now)` | atomics | the atomic stays in lib.rs; the max is `gate::clock_max` (proved) |
| `revs.any_revoked(&ids, now)`, `audit::intent(..)`, `spent.try_spend(..)` | trait objects over strings and stores | `Ports` with `&mut self`, `Option`/`bool`/`Result<Spend, StoreError>` answers |
| strings (token, capability compares) | `Str` equality is an external | computed in `check::run` as row outcomes `Option<Code>` |

## Failure modes (each must refuse)

- A store or source error at rows 21, 24, 25: `revocation_unavailable`, `audit_unavailable`,
  `spent_store_unavailable` (proved: only `Spend::First` grants; store-down never grants).
- The gate grants without a durable intent: impossible by `admit`'s proved order; `execute` still
  refuses with `audit_unavailable` if it ever saw `Ok` without a receipt.
- A refusal after the intent (row 25): closed by an `outcome` entry, as before.
- A replay: `already_spent` (proved: a held token is never granted).
- A reordering, a dropped row, a weakened meet: each is a mutant both proofs must reject.

## Trusted (not proved here)

- The adapter `Live` (lib.rs, 30 lines): forwards each call, stores the intent receipt.
- `check::run` building `Facts` correctly (rows 17, 20, 22, payload): covered by the equivalence
  test and the existing refusal tests, not by the proofs.
- Charon + Aeneas + Lean kernel (re-checked by the toolchain's leanchecker), Verus + Z3, rustc.
- The world model of the store: the proofs say what the PEP does given the store's answer;
  that the real store answers as `Pep.trySpend` is F3-PERSIST.

## Test plan

- `tests/gate_equivalence.rs`: the shipped `execute` against the pre-refactor pipeline copied
  verbatim (`tests/gate_equiv/reference.rs`), 1500 scenarios of 1 to 4 calls (replays included),
  comparing results, codes, audit bytes, spent set, revocation queries and effect count after every
  call; it must hit every outcome of rows 15 to 25 and a grant. Plus an exhaustive check of the
  gate's fold against `dos_core::verdict::{meet, compose_with}` (every list up to length 3).
- All existing dos-pep tests unchanged.
- Proofs and mutants in CI (refine-pep.yml); Verus and the pure-Lean half also locally.
