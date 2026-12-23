# status/formal: Lean models of authority and PEP, Kani harnesses

## What changed
- `formal/authority/Authority.lean`, `formal/pep/Pep.lean`, `formal/README.md` (index, assumptions, non-claims).
- `crates/dos-authority/src/chain.rs`: pure helpers `scope_within`, `expiry_narrows`, `epoch_narrows` extracted from `check_attenuation` (same checks, same order, same error codes) so Kani can check them; `#[cfg(kani)]` harnesses in `chain.rs` and `cap.rs`.
- `.github/workflows/formal.yml`: it was only on the local `rust/integrate` (commit 340fb00, not on origin); cherry-picked here. Added a Kani step for `dos-authority`; nothing weakened.

## Evidence
- `lean formal/authority/Authority.lean`, `lean formal/pep/Pep.lean`, `Verdict.lean`, `Audit.lean`: no output, exit 0. `grep -w 'sorry|admit'`: none.
- Axioms (scratch copy with `#print axioms`): every theorem is `[propext]`, `[propext, Quot.sound]`, `[propext, Classical.choice, Quot.sound]` or "does not depend on any axioms". No other axiom.
- Mutation tests (scratch copies, each makes the file fail to check): rights clause dropped from `Narrower` (errors in `attenuates_monotone` users, `linksOk_narrower`); expiry check dropped from `verify` (`verify_parts`, `expired_chain_invalid` users, `witness_expired_rejected` "decide proved the proposition is false"); revocation check dropped (`verify_parts`); empty chain valid (`empty_chain_invalid`, `empty_chain_grants_nothing` rfl fails); DELEGATE check dropped (`attenuates_monotone`); expiry clause dropped from `Narrower` (`attenuates_monotone`); evaluators ignored in `final` (`final_rank_evaluator`, `final_permitting`); `meet` flipped to join (lattice lemmas, decide fails); spend that never checks `present` (`second_spend_refused`, `no_second_grant`); GC dropping every record (`step_held`, `witness_replay_refused`).
- `cargo +stable-x86_64-pc-windows-gnu test -p dos-authority`: all suites ok (16, 34, 24, 6, 31 passed; 0 failed).
- `cargo fmt --all` clean; `clippy --workspace --all-targets --no-deps -- -D warnings -A clippy::chunks_exact_to_as_chunks`: Finished, no warnings.

## NOT done / open
- The Kani harnesses were never run and never compiled (no Kani locally; `cfg(kani)` code is not type-checked by `cargo check`). Harnesses: cap.rs `covers_is_reflexive`, `covers_is_transitive_on_valid_items`, `exact_covers_only_itself`, `star_covers_everything`, `right_set_subset_is_a_preorder`; chain.rs `expiry_narrowing_is_monotone`, `epoch_narrowing_is_monotone`, `scope_within_means_some_parent_covers`, `rights_subset_does_not_amplify`. Unwind bounds (6) are guesses; CI may need adjustment.
- Models are of the design, not proofs of the Rust code. Signatures, hashes, wire format, cycle check, concurrency are assumed or out of scope.
- Finding (assumption, not a false theorem): replay protection needs one expiry per token id. `reuse_after_expiry_with_new_expiry` shows a record garbage-collected after expiry lets a second signed decision with the same id and a later expiry be spent. Holds only if the signer reuses ids; the kernel must mint unique ids.
- No theorem statement was false.
