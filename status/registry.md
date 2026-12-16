# Status: workstream F, ownership registry (`ws/registry`)

Branch `ws/registry`, based on `origin/task/td3-td8-td9` (PR #25, Formal Core v2 Lean), so the
Lean model stacks on `CoreV2.lean`. E15 (`task/e15-owned`, owned-only `verify_chain`) is NOT
merged in: the registry uses `verify_chain_owned` and `BuiltinPdp::decide_owned`, which already
exist on `rust/integrate`. Design and threat model: `design/registry.md`.

## What is implemented

- `crates/dos-registry` (new): evidence records (closed list of 18 kinds plus the genesis),
  the state machine (`state.rs`), the title lookup (`lookup.rs`), the replicated and anchored log
  (`log.rs`, reusing `dos_audit::Anchor`/`Head`/`FileAnchor`), the E15 chain verdict
  (`chain_verdict`) and the `dos_pep::TitleSource` implementations.
- `crates/dos-pep`: `Pep::execute_titled` and `TitleSource`/`TitleQuery`/`Access`; four new
  refusal codes (`title_missing`, `title_unavailable`, `title_defer`, `title_deny`). `execute`
  is unchanged.
- `crates/dos-decision`: `with_title` meets the gateway authority result with the registry's
  answer in every mode.
- `formal/core-v2/CoreV2.lean` part 3: registry model and 33 theorems (names in
  `formal/README.md`).
- Docs: `design/registry.md`, spec note in `spec/formal-core-v2.md` 4.2, ESCALATION E36 (relied
  on), E-REG-1..4, `docs/PROJECT.md` row.

## Evidence (commands run on this machine, PowerShell, `CARGO_TARGET_DIR=D:\dos-target-shared\registry`, `CARGO_INCREMENTAL=0`, debug off)

| Command | Result |
|---|---|
| `cargo +1.97.0-x86_64-pc-windows-gnu test -p dos-registry -p dos-pep -p dos-decision` | 126 passed, 0 failed, 20 test binaries, no warnings (before the two last registry tests were added; registry suite now 29 tests) |
| `cargo +1.97.0-x86_64-pc-windows-gnu test -p dos-registry --test registry` | 29 tests; one failure seen came from mutant M01, which the mutant script had applied at the same time. A clean re-run is still owed. |
| `cargo +1.96.0-x86_64-pc-windows-gnu clippy -p dos-registry -p dos-pep -p dos-decision --all-targets -- -D warnings` | exit 0 |
| `cargo +1.96.0-x86_64-pc-windows-gnu fmt -p dos-registry -p dos-pep -p dos-decision` | applied |
| `lean formal/core-v2/CoreV2.lean` (4.36.0) | exit 0, no output |
| same file plus `#print axioms` for every part-3 theorem | only `propext`, `Classical.choice`, `Quot.sound` (some none) |
| `grep sorry/admit/native_decide` on part 3 | none |

Tests by file: `dos-registry` lib 1, `tests/registry.rs` 29, `tests/log.rs` 11,
`tests/props.rs` 2 proptests x 128 cases; `dos-pep/tests/titled.rs` 10;
`dos-decision/tests/titled.rs` 4. Existing tests were not edited.

## Mutants

27 hand-written mutants of this workstream's code. Each was applied to the source, then
`cargo +1.97.0-x86_64-pc-windows-gnu test -p <crate> --no-fail-fast` ran, then the file was
restored. Result: 23 killed, 0 survived, 4 not run yet (see below).

| Mutant | File | Result: killed by |
|---|---|---|
| M01 | `dos-registry/src/state.rs` | `a_dead_persons_key_cannot_accept_or_sign` |
| M02 | `state.rs` | `no_operator_admin_or_attestor_path_changes_title`, `registering_a_person_needs_the_key_and_an_attestor_quorum` |
| M04 | `state.rs` | `an_artifact_named_like_an_existing_object_opens_a_dispute`, `artifacts_vest_in_the_delegating_principal_never_the_agent` |
| M05 | `state.rs` | `a_challenge_freezes_the_title_for_everyone_until_an_appointed_arbiter_decides`, `an_estate_without_a_will_stays_frozen_unless_the_deceased_appointed_the_arbiter` |
| M06 | `state.rs` | `a_challenge_freezes_the_title_for_everyone_until_an_appointed_arbiter_decides` |
| M07 | `state.rs` | `no_operator_admin_or_attestor_path_changes_title` |
| M08 | `state.rs` | `state_class_entities_never_hold` |
| M10 | `lookup.rs` | `lookup_invariants_hold_in_every_reachable_state` (proptest), `commons_is_never_appropriated_or_exclusively_granted` |
| M11 | `lookup.rs` | `lookup_invariants_hold_in_every_reachable_state`, `no_record_means_defer_with_nobody_to_route_to`, `owned_chain_verdict_needs_a_decidable_owner` |
| M12 | `lookup.rs` | `a_mandate_lapses_when_the_roots_behind_an_entity_change` |
| M13 | `lookup.rs` | `first_registration_waits_out_the_window_and_a_rival_makes_it_disputed` |
| M14 | `lookup.rs` | `lookup_invariants_hold_in_every_reachable_state`, `artifacts_vest_in_the_delegating_principal_never_the_agent`, `owned_chain_verdict_needs_a_decidable_owner`, `registry_is_a_title_source`, `transfer_needs_every_root_and_the_recipient_and_cannot_be_replayed` |
| M15 | `log.rs` | `losing_or_truncating_replicas_is_deny` |
| M16 | `log.rs` | `a_different_genesis_is_refused` |
| M17 | `log.rs` | `anchor_rollback_and_conflict` |
| M19 | `state.rs` | `transfer_needs_every_root_and_the_recipient_and_cannot_be_replayed` |
| M20 | `state.rs` | `a_dead_persons_key_cannot_accept_or_sign`, `transfer_needs_every_root_and_the_recipient_and_cannot_be_replayed` |
| M22 | `dos-pep/src/check.rs` | `every_title_verdict_meets_correctly` |
| M23 | `dos-pep/src/check.rs` | `every_title_verdict_meets_correctly`, `title_deny_refuses` |
| M24 | `dos-pep/src/check.rs` | `title_source_error_refuses_indeterminate` |
| M25 | `dos-decision/src/eval.rs` | `unavailable_registry_is_deny` |
| M26 | `dos-registry/src/lib.rs` | `owned_chain_verdict_needs_a_decidable_owner` |
| M27 | `state.rs` | `artifact_evidence_must_be_a_real_chain_to_this_agent` |

Not run yet. The first run did not apply three of these because rustfmt had changed the text
they matched, and M09 did not compile. They are rewritten against the current source in
`C:\Users\admin\AppData\Local\Temp\claude\s\701855941505\scratchpad\ws-registry-mutants2.ps1`,
which writes `ws-registry-mutants2-result.txt` next to it. They were not run because D: had
0.93 GB free, below the 1.5 GB build threshold:

| Mutant | File | Change |
|---|---|---|
| M03 | `state.rs` | An `Acquire` of an object that already has a record overwrites the title, where it should open a dispute (`if self.objects.contains_key(&o)` becomes `if false`). |
| M09 | `lookup.rs` | A disputed title returns `Allow Owner`, where it should return `Defer Disputed`. |
| M18 | `log.rs` | A failed replica append does not poison the registry. |
| M21 | `state.rs` | `check_object` drops the per-object version (nonce) check, so replayed records are accepted. |

Expected killers (not yet shown): M03 `first_registration_waits_out_the_window_and_a_rival_makes_it_disputed`;
M09 `a_challenge_freezes_the_title_for_everyone_until_an_appointed_arbiter_decides` and the lookup
proptest; M18 the torn-tail/failing-replica tests in `tests/log.rs`; M21
`transfer_needs_every_root_and_the_recipient_and_cannot_be_replayed`.

## What remains, and why

- No Kani harness: the pure core here (`roots`, the lookup) works on `BTreeMap`/`String`
  graphs, which Kani handles poorly at useful bounds; property tests and the Lean model cover
  it instead. Kani is not installable on this machine either (formal/README).
- No conformance vectors: there is no `registry` vector area or adapter yet; adding one means a
  runner change (`dos-conformance`), out of this workstream.
- Not wired into `dos-gateway`/`dos-exec`: the gateway would need to know the object each tool
  call touches (an effect typing question, workstream C). The seams exist (`with_title`,
  `execute_titled`).
- The Lean model abstracts signatures, look-through, the challenge window and the log; the Rust
  link is the tests (no refinement proof), as for every other model.
- Escalations E-REG-1..4 need owner decisions.
- Mutants M03, M09, M18 and M21 must still be run, once D: has more than 1.5 GB free. After
  them, run the full `test -p dos-registry -p dos-pep -p dos-decision` once more: the rustfmt
  pass and the last two registry tests came after the last full clean run, and the 29-test
  registry run overlapped with the mutant script.
- `CoreV2.lean` part 3 is appended at the end of the file, so it may conflict with other
  workstreams that also append there.
