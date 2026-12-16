# Status: workstream C (veto, floor, effect typing)

Branch `ws/veto` (worktree `D:\dos-wt\veto`), based on `origin/task/td3-td8-td9` (PR #25,
Formal Core v2) so the Lean model sits beside `CoreV2.lean`. Not pushed.
Spec `spec/floor.md`, design `design/veto.md`, decisions E36 and E38 in `ESCALATION.md`
(PROVISIONAL).

## What changed

Round 1 (81d5a68):

- `dos-core`: signing domain `effect-table` (`Domain::EffectTable`), with a cross-domain test.
- `dos-decision::floor`: signed versioned effect table (`table.rs`), the floor decision with
  E36 veto reasons, reversibility hard stops and the unwaivable floor class (`mod.rs`),
  never-deduplicated hard-stop alerts (`alert.rs`), facilitation chains (`facilitation.rs`),
  E38 DEFER cases and resolution (`resolve.rs`), `with_core` (meet with the core decision).

Round 2 (review REJECT of 81d5a68), each finding with its proving tests:

| Finding | Fix | Proving tests |
|---|---|---|
| V1 expired sessions lock the ledger | global sweep of every principal's expired entries on that principal's clock; cap per principal (4096 live entries); `ledger_full` only for tagged calls | `rv_veto::expired_sessions_do_not_lock_the_ledger`, `veto_fixes::v1_one_caller_cannot_fill_the_ledger_for_everyone`; Lean `other_principals_cannot_fill`, `untagged_never_full` |
| V2 resolved DEFER skips later rows | `decide_resolved` re-runs every row with the case's parties as agreed; early DEFERs name chain parties; resolved ALLOW is recorded; case bound to the action fingerprint | `rv_veto::resolved_defer_does_not_bypass_facilitation`, `veto_fixes::v2_resolution_needs_the_party_a_later_row_adds_and_then_records`, `v2_a_party_affected_after_the_case_opened_is_asked_before_allow`, `v2_resolution_never_lifts_the_irreparable_row`; Lean `resolved_reruns_facilitation`, `resolved_never_lifts_irreparable`, `early_defer_names_chain_parties`, `allow_is_recorded`, `resolved_needs_resolution` |
| V3 consent judged on a shared clock | consent judged on the call's own `now_ms`; high-water clock per principal (shared clock removed); skew refusal rejected, see E36.4 | `rv_veto::consent_not_prior_to_call_time_is_refused_even_after_a_later_call`, `veto_fixes::v1_v3_a_fast_clock_does_not_sweep_other_principals_history` |
| V4 malformed floor call has no alert | floor row first; malformed irreparable call alerts; spec row order updated | `rv_veto::floor_effect_with_empty_session_still_alerts`, `veto_fixes::v4_malformed_irreparable_call_alerts`; Lean `floor_alerts_even_malformed`, `malformed_irreparable_alerts` |
| V5 subject chains keyed per session | subject index across sessions and principals; spec section 6 | `rv_veto::subject_chain_split_across_sessions_is_detected`, `veto_fixes::v5_subject_chain_across_principals_is_detected`; Lean `subject_hit_ignores_session` |
| duplicate argument keys | DENY `bad_input` at any depth | `duplicate_argument_keys_are_refused_at_any_depth` |
| table digest in outcome | `FloorOutcome.table_version`, `table_digest` | `outcome_records_the_table_version_and_digest` |
| same-version table fork | `Pin {version, digest}`, `verify_table_pinned`, `TableError::Fork` | `a_different_table_at_the_pinned_version_is_a_fork` |
| arbiter of several sides | counts for the first appointment by time; owner item E38.4 | `an_arbiter_of_several_sides_counts_for_the_first_appointment_only` |
| hints classify unknown tools | `classify_tool_strict`/`evaluate_strict`, gateway uses them; oracle functions unchanged, `classify_like_oracle` untouched; owner item E36.1 | `veto_fixes::hints_never_classify_an_unknown_tool`, `dos-gateway/tests/strict_hints.rs::readonly_hint_does_not_make_an_unknown_tool_a_read` |
| Lean does not constrain the ledger | ledger modelled (matching, session/subject keys, per-principal cap, recording); what is still not modelled is stated in `spec/floor.md` section 8 | 55 theorems |

The reviewer's tests (`crates/dos-decision/tests/rv_veto.rs`) are copied in unchanged.

## Evidence (Windows, this machine)

| Check | Command | Result |
|---|---|---|
| dos-decision all | `cargo +1.97.0-x86_64-pc-windows-gnu test -p dos-decision` | all suites ok: lib 17, floor 24 (50 vectors, 2 proptests), rv_veto 5, veto_fixes 12, oracle vector suites unchanged and passing |
| dos-gateway | `cargo +1.97.0-x86_64-pc-windows-gnu test -p dos-gateway --no-fail-fast` | lib 2, fixes 4, redteam_gateway 7, wire 8, strict_hints 1 ok (`rt_fail_ask_flood_must_not_starve_allowed_calls`, a timing test with a fake engine, RT-GW-03, failed once and passed on rerun) |
| clippy | `cargo +1.96.0-x86_64-pc-windows-gnu clippy -p dos-decision -p dos-gateway --all-targets -- -D warnings` | clean |
| fmt | `cargo +1.96.0-x86_64-pc-windows-gnu fmt -p dos-decision -p dos-gateway -p dos-core --check` | clean except `rv_veto.rs` (reviewer's file, formatted in a separate layout-only commit) |
| Lean | `lean formal/core-v2/VetoFloor.lean` (Lean 4.37.0) | exit 0, no output |
| axioms | `#print axioms` on all 55 theorems (scratch copy) | only `propext`, `Classical.choice`, `Quot.sound` (5 use none) |
| no escape hatches | grep `sorry|admit|native_decide` in `VetoFloor.lean` | 0 |

## Mutants

Rust round 2 (each applied, `cargo test -p dos-decision --test floor --test rv_veto --test
veto_fixes`, restored). Killed, 36: R01-R19, R21, R23-R25, R27-R30 (R20 is gone with the shared
clock), N01 duplicate keys unchecked, N02 nested duplicate keys unchecked, N07 early case misses
chain parties, N09 untagged call refused when full, N10 no sweep, N11 sweep by the fastest
clock, N15 resolution lifts irreparable, N16 no outcome stamp.

**Not yet verified, 10** (the machine ran out of virtual memory, os error 1455, during these
builds, so the results are void): R22 allowed calls not recorded, R26 subject index replaced by
session, N03 malformed irreparable silent, N04 malformed floor silent, N05 case not bound to the
action, N06 resolution skips facilitation, N08 global instead of per-principal cap, N12 fork
accepted, N13 arbiter counts for every side, N14 hint classifies unknown. Each has a named test
that targets it (see the table above); rerun with
`scratchpad/mutants3.ps1` when memory allows.

Lean (each on a scratch copy, `lean` must fail): 23 of 23 killed. L1 floor row removed; L2
irreparable accepts standing consent; L3 irreparable skips parties; L4 unresolved-party row
removed; L5 veto ignored; L6 vague claims count; L7 law without a right vetoes; L8 arbiter may be
a party; L9 single-party case resolves; L10 unresolvable case resolves; L11 timeout allows; L12
facilitation allows; L13 unknown effect allows; L14 any one side suffices; L15 input check before
the floor row; L16 malformed irreparable silent; L17 early case drops chain parties; L18
resolution skips rows; L19 subject keyed by session; L20 global cap; L21 untagged call full; L22
allow not recorded; L23 case not bound to the action.

## Not done, and why

- **Not wired into the live gateway/PEP path.** The floor needs a principal, an operator id, a
  party registry, consent records and a claims source; the local gateway has none of these yet
  (they come with workstreams B and F). Seam: the PEP `evaluators` slice; `with_core` is the
  meet. Until wired, the floor protects nothing at runtime. (The strict classification is live
  in the gateway.)
- No conformance area (the runner validates areas against adapters); vectors are crate-local.
- No Kani harness (Kani not installable here); property tests and Lean cover the pure logic.
- Bash gate scripts not run: Bash is broken on this machine. Protected paths checked by hand
  with `git diff --stat`: no change under `oracle/`, `.claude/`, `docs/agents/`, `CLAUDE.md`,
  `RUST_REWRITE.md`, existing vectors or tests.
- Owner items: E36.1 (hint rule kept in the oracle functions), E36.2-E36.5, E38.1-E38.5.

## Open risks

- Calls the floor allowed but the core refused are recorded in the facilitation ledger (more
  DEFERs, never fewer).
- Subject-bound windows compare times across principals and so trust each caller's clock until
  the floor is behind the PEP's trusted clock (E36.4).
- Evidenced claims by unidentified holders still DEFER; bonding claim submission is the claims
  service's job.
- The ledger is in memory: a restart forgets the history (a durable ledger belongs with
  workstream E).
