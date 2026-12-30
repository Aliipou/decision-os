# Status: dos-pep (policy enforcement point)

Branch task/pep-impl. Crate `crates/dos-pep` (src ~690 lines incl. blank/doc lines; TCB budget 1,500 for core + pep).

## What exists
Pure check pipeline (`check.rs`, refusal table of design/pep.md), private fingerprint copy, intent/outcome audit,
`Pep::execute` with a `Permit` only the PEP can build, monotone clock, `catch_unwind` around the effect, `unknown_outcomes`.
Reuses dos_core: canon, sign (strict verify, kid check), verdict (`meet`, `compose_with`), store traits.

## Evidence
Tests were written first; with a fail-closed stub 9 of 10 attack tests failed (every case that needs an ALLOW or a specific code).

### cargo test -p dos-pep (command: cargo +stable-x86_64-pc-windows-gnu test --offline -p dos-pep --no-fail-fast)
```
     Running unittests src\lib.rs (target\debug\build\dos-pep/8edfe568f3c3efba\out\dos_pep-8edfe568f3c3efba.exe)
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
     Running tests\attacks.rs (target\debug\build\dos-pep/5b7f7f70dd7e0413\out\attacks-5b7f7f70dd7e0413.exe)
test decision_for_one_action_cannot_authorize_another ... ok
test clock_moved_backwards_cannot_revive_expired_token ... ok
test decision_resigned_by_untrusted_key_is_refused ... ok
test epoch_comes_from_trusted_source ... ok
test label_order_is_not_a_binding_difference ... ok
test nan_and_unsafe_integers_in_decision_are_refused ... ok
test replay_through_a_second_pep_sharing_the_store ... ok
test revocation_is_asked_about_capability_ids_and_token ... ok
test swapping_the_transformed_payload_after_signing_is_refused ... ok
test trusted_kid_holding_the_conformance_test_key_is_refused ... ok
test result: ok. 10 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.08s
     Running tests\crash.rs (target\debug\build\dos-pep/10bac8435c293dbc\out\crash-10bac8435c293dbc.exe)
test failed_spend_after_intent_writes_a_not_run_outcome ... ok
test audit_down_means_no_effect_and_token_stays_unspent ... ok
test outcome_write_failure_does_not_unrun_the_effect_but_is_reported ... ok
test panicking_effect_is_caught_after_the_spend_and_recorded ... ok
test unknown_outcomes_is_empty_for_complete_pairs ... ok
test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.05s
     Running tests\props.rs (target\debug\build\dos-pep/136ac029ad04bf23\out\props-136ac029ad04bf23.exe)
test garbage_never_executes ... ok
test sixteen_threads_one_decision_exactly_one_effect ... ok
test validity_window_is_exact ... ok
test effect_runs_only_if_every_input_permits ... ok
test evaluator_order_is_irrelevant ... ok
test replays_run_the_effect_at_most_once ... ok
test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 7.68s
     Running tests\refusals.rs (target\debug\build\dos-pep/71a1a88c7e6c7e82\out\refusals-71a1a88c7e6c7e82.exe)
test allow_runs_once_and_audits_intent_then_outcome ... ok
test contain_runs_when_tool_allowlisted ... ok
test already_spent_on_replay_and_classes ... ok
test limit_runs_with_transformed_payload_not_original ... ok
test live_authority_can_only_lower_a_signed_allow ... ok
test every_refusal_path_refuses_with_its_code_and_audits ... ok
test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.55s
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
```
27 tests: 10 attacks, 5 crash, 6 props (4 proptest properties x256 cases + garbage + 16-thread race), 6 refusals
(one table test covers 55 mutations over 30 of 31 codes; `already_spent` and `effect_panicked` have their own tests).

### fmt / clippy
`cargo +stable-x86_64-pc-windows-gnu fmt -p dos-pep` clean; `clippy --offline -p dos-pep --all-targets --no-deps -- -D warnings -A clippy::chunks_exact_to_as_chunks`: `Finished` with no warnings.

## Not done / open
- ESCALATION candidate: intent+outcome entries (approach B) differ from "exactly one audit entry per call" in U-AUDIT; Ali to confirm.
- `dos_core::fingerprint` is a stub: private copy used. Oracle cross-check not run (no Python); tests use an independent derivation.
- No conformance vectors/adapter for area `executor`; no Kani/fuzz target yet; sqlite/file spent stores not exercised here (disk was nearly full, tests use an in-memory fake; the SpentStore contract is the trait).
- Wire format v1 is a proposal (no spec/decision.md).
- The high-water clock is ratcheted by any in-range `now`, so a host passing an absurd future time expires everything until restart; `now` must come from the host clock, not the request.
- Non-ASCII action keys: JCS orders by UTF-16 and the oracle by code point (design says ASCII).
