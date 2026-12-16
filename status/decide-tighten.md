# status: decide-tighten

Branch `task/decide-tighten`. Design: `design/decide-tighten.md`. Owner questions: ESCALATION.md E17.

## What changed

- `dos-decision`: new `closed.rs` with `evaluate_closed` (drops `hint:readonly`; no profile
  allows an unclassified tool name; any Allow with a `..` segment in a string argument, raw or
  after expansion, becomes Ask) and `undefined_path_vars`. `path.rs`: `has_parent_segment`,
  `undefined_vars`. `policy.rs`: `[paths]` table (`PathConfig`: `home`, `user_profile`, `vars`).
  `evaluate` (oracle parity) is unchanged; all 331 policy vectors still pass.
- `dos-gateway`: `PolicyEngine` uses `evaluate_closed`; the path environment comes from
  `[paths]`, with only `HOME`/`USERPROFILE` read from the process once, when `[paths]` lacks
  them (`std::env::vars()` removed); a path pattern with an undefined variable fails closed;
  in degraded mode (corrupt learned file) a call the parity rules would allow is still denied.
  `FileApprovals::with_client` writes the agent into each pending record.
- `dos-ui`: approval records carry `client`; `write_pending_for`, `resolve_for`/`Resolved`,
  `learned::record_for` (refuses empty or `*`), `learned::remember` (per agent; legacy `*`
  only for a record without a client). Dashboard and `decision-os approve --always` use it.
  `write_atomic` retries a rename refused with PermissionDenied (Windows, a poller holds the
  file) up to 40 x 5 ms.
- No existing file under `tests/`, `spec/`, `conformance/vectors/` was modified. The previous
  WIP edited five existing test files; those edits were reverted (WIP saved outside the repo
  in `C:\Users\admin\dos-wt\_tighten-wip-backup\`).

## Evidence

Definition-of-done gate (it prints nothing on success; the exit code is appended):

```
> $env:CARGO_TARGET_DIR = "D:\dos-target-shared\gate-decide-tighten"; $env:CARGO_INCREMENTAL = "0"
> powershell -NoProfile -ExecutionPolicy Bypass -File C:\Users\admin\.claude\hooks\dos-gate.ps1 -RepoPath C:\Users\admin\dos-wt\decide-tighten
EXIT=0
```

The tests were seen failing first. With `evaluate_closed` temporarily reduced to
`return evaluate(...)` (the old live behaviour), `cargo test -p dos-decision --test decide_tighten`:

```
test a_dotdot_path_is_never_auto_allowed ... FAILED
test a_dotdot_path_is_not_allowed_by_a_profile_or_a_learned_choice ... FAILED
test a_readonly_hint_never_upgrades_an_unclassified_tool ... FAILED
test no_profile_allows_an_unclassified_tool ... FAILED
test prop_closed_never_more_permissive ... FAILED
test result: FAILED. 8 passed; 5 failed
```

(`decide_tighten.proptest-regressions` holds the shrunk case from that run: `frobnicate`,
`/tmp/..`, profile `open`.) Before the dos-ui code existed, the ui test did not compile:
`unresolved imports dos_ui::approvals::resolve_for, write_pending_for, dos_ui::learned::record_for, remember; no field client on Pending`.

New tests and the oracle vectors after the change:

```
     Running tests\decide_tighten_cli.rs
test approve_always_records_for_the_asking_agent ... ok
test result: ok. 1 passed; 0 failed
     Running tests\decide_tighten.rs
test a_deny_on_a_dotdot_path_stays_a_deny ... ok
test a_choice_learned_for_one_agent_is_not_used_for_another ... ok
test a_dotdot_path_is_never_auto_allowed ... ok
test a_dotdot_path_is_not_allowed_by_a_profile_or_a_learned_choice ... ok
test a_pattern_with_an_unlisted_variable_is_reported ... ok
test a_readonly_hint_never_upgrades_an_unclassified_tool ... ok
test an_explicit_rule_still_allows_an_unclassified_tool ... ok
test bad_paths_tables_are_policy_errors ... ok
test has_parent_segment_cases ... ok
test no_profile_allows_an_unclassified_tool ... ok
test paths_table_parses_and_builds_the_environment ... ok
test prop_other_agents_choices_never_change_a_decision ... ok
test prop_closed_never_more_permissive ... ok
test result: ok. 13 passed; 0 failed
     Running tests\policy_vectors.rs
test policy_vectors_match_the_oracle ... ok
     Running tests\decide_tighten_gateway.rs
test a_dotdot_path_asks_through_the_engine ... ok
test a_listed_variable_comes_from_the_policy_not_the_process ... ok
test a_pattern_with_an_unset_variable_fails_closed ... ok
test a_readonly_hint_does_not_allow_an_unknown_tool ... ok
test another_agents_always_allow_is_not_a_grant ... ok
test the_engine_reads_only_home_and_userprofile_and_only_without_paths ... ok
test file_approvals_write_the_client_into_the_record ... ok
test prop_unrelated_process_variables_change_no_verdict ... ok
test result: ok. 8 passed; 0 failed
     Running tests\decide_tighten_ui.rs
test record_for_refuses_no_agent_or_every_agent ... ok
test resolve_for_reports_the_client_and_remember_uses_it ... ok
test dashboard_always_is_recorded_for_the_asking_agent_only ... ok
test result: ok. 3 passed; 0 failed
```

Item to test map: (1) per agent: `prop_other_agents_choices_never_change_a_decision`,
`another_agents_always_allow_is_not_a_grant`, `file_approvals_write_the_client_into_the_record`,
`dashboard_always_is_recorded_for_the_asking_agent_only`, `record_for_refuses_no_agent_or_every_agent`,
`approve_always_records_for_the_asking_agent`. (2) unknown -> ask:
`a_readonly_hint_never_upgrades_an_unclassified_tool`, `no_profile_allows_an_unclassified_tool`,
`a_readonly_hint_does_not_allow_an_unknown_tool`. (3) env-independent:
`prop_unrelated_process_variables_change_no_verdict`, `the_engine_reads_only_home_and_userprofile_and_only_without_paths`,
`a_listed_variable_comes_from_the_policy_not_the_process`, `a_pattern_with_an_unset_variable_fails_closed`.
(4) `..`: `a_dotdot_path_is_never_auto_allowed`, `a_dotdot_path_is_not_allowed_by_a_profile_or_a_learned_choice`,
`a_dotdot_path_asks_through_the_engine`, `prop_closed_never_more_permissive`.

Flake diagnosis (`rt_fail_one_approval_releases_one_call`): with temporary eprintln
instrumentation (removed), the failing round showed `resolve read none ... appr14 ... exists=false`
logged before the waiter's first record write completed. The waiter thread wrote its record
after the test's fixed 300 ms sleep. The six runs on unmodified HEAD (worktree at HEAD, own
target dir) were `test result: FAILED. 6 passed; 1 failed` every time.

## Not done / open risks

- Legacy `*|server|tool` allow entries still grant every agent, and a clientless approval
  record still records `*` (existing tests require it). E17 asks the owner.
- Default profile stays `balanced` (read-named tools auto-allowed by name). E17.
- `HOME`/`USERPROFILE` fallback still reads two process variables at start.
- Symlinks are not resolved; only `..` is refused (theory-gap B3 is the real fix).
- `..` check covers every string argument, so content containing `../` asks under an allow
  rule (conservative, may add prompts).
- `rt_fail_one_approval_releases_one_call` (existing, `redteam_gateway.rs`) is flaky under
  load on Windows: it failed 6 of 6 runs on unmodified HEAD (separate target dir) while other
  builds ran on the machine; its 300 ms sleep is a timing assumption.
- The `write_atomic` rename retry is hardening only. I did not show that it fixes anything,
  and it does not fix the flake above.
- Source change is about 470 lines (over the 400 guideline): the `[paths]` parser is 110.
