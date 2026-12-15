# Status: task/safety (design/safety.md items 1 to 4)

Date 2026-12-06. Branch `task/safety`, base `origin/rust/integrate` 7c82417.
Not yet red-teamed or verified. The gate does not pass: one existing red-team test is
timing-flaky on Windows and also fails on the base (ESCALATION.md E18).

Scope note: the brief pointed to items 1 to 4 of section 8 of `design/theory-gap.md`. That
list is owner decisions, Formal Core v2, trusted path and effects, not this task. This branch
does the four items of `design/safety.md`, which is what the earlier WIP implemented.

## What changed

1. **Untrusted `readOnlyHint`.** New policy key `trust_annotations` (a list of plain server
   names; wildcards, empty strings or non-lists are a `PolicyError`). The gateway engine sends
   hints through `GatewayPolicy::admitted_hints`, which drops `hint:readonly` unless the
   server is trusted. This applies to `decide` and `static_decision`. The pure `classify_tool`,
   `evaluate` and `authority_verdict` keep the oracle's semantics, so all existing vectors
   pass. Changed from the WIP, which changed the pure classifier and therefore needed edits to
   `tests/policy_vectors.rs` and an existing unit assertion. That approach was reverted.
2. **Self-protection** (`crates/dos-gateway/src/selfprotect.rs`). A built-in deny ahead of
   rules, learned choices, approvals and observe mode for any argument naming the gateway home,
   key, policy, audit, anchor, approvals, learned file or the wrapped client configs, and for
   shell text running `decision-os approve/deny/policy/...`. On Unix the home is 0700, and the
   gateway refuses to start if the home or the policy is group- or other-writable.
3. **Closed method table** (`dos_exec::classify_method`). Relay, Gate, ExplicitOnly or Drop in
   both directions. Unknown methods, non-strict JSON or scalar server lines are dropped and
   audited. `sampling/createMessage` and `elicitation/create` need an explicit allow: the first
   matching rule must be `allow` and must name the method exactly. Tightened from the WIP:
   `tool = "*"` and other wildcard allows no longer count.
4. **Observe mode needs an end date.** It requires `observe_until`, which may not be past or
   more than 30 days ahead; otherwise the policy is refused and every call is denied. When the
   window expires mid-run the gateway enforces again. The startup banner says
   `ENFORCEMENT IS OFF`, and every audit reason starts with `[ENFORCEMENT OFF: ...]`.

Cleanup of the WIP: edits to five existing test files (`e2e.rs`, `proxy.rs`, `wire.rs`,
`fixes.rs`, `policy_vectors.rs`) were reverted. Their new assertions moved to new files. The
three new conformance vectors were removed because the pure functions no longer change. UTF-8
BOMs that the WIP added to nine files were stripped.

## Tests (all in new files)

| Item | Tests |
|---|---|
| 1 | `crates/dos-decision/tests/safety.rs`: `an_untrusted_readonly_claim_is_not_admitted`, `balanced_profile_asks_about_a_self_described_read_only_tool`, `trust_annotations_names_the_servers_whose_hints_count`, `trust_annotations_is_validated_like_the_other_keys`; `crates/dos-gateway/tests/safety_wire.rs`: `an_untrusted_read_only_hint_asks_and_a_trusted_one_runs` |
| 2 | `safety_wire.rs`: `the_gateway_home_is_out_of_reach_of_every_tool_even_with_open_policy_and_a_learned_allow`; unit tests in `selfprotect.rs` (POSIX/NT, `..`, `~`, env vars, case, `file://`, shell text); `dos-ui` `home.rs` mode tests (the 0700 test is Unix-only and did not run here) |
| 3 | `crates/dos-exec/tests/safety_methods.rs` (8 tests: table, unknown client methods, other gated methods, sampling/elicitation denied by default, explicit allow, allow needs audit, non-JSON server lines (POSIX only), ENFORCEMENT OFF entries); `safety_wire.rs`: `server_requests_need_an_explicit_allow_rule` (includes wildcard and other-server rules) |
| 4 | `safety.rs`: date and window tests; `safety_wire.rs`: observe window, refused/expired/too far, `an_expired_window_means_enforcing_not_observing`, `corrupt_learned_file_ignores_a_live_observe_window`; `crates/dos-cli/tests/safety_e2e.rs`: banner and refusal at start |

### Tests fail without the fixes

Each fix was disabled on purpose (`admitted_hints` kept every hint, `check_observe_window`
always passed, `SelfProtection::check` returned `None`, `classify_method` returned `Relay`), and
the new tests were run against that code:

```
safety_e2e:     FAILED. 0 passed; 2 failed
safety (dec):   FAILED. 3 passed; 4 failed   (an_untrusted_readonly_claim_is_not_admitted, balanced_profile_asks..., observe_needs_a_date..., trust_annotations_names...)
safety_methods: FAILED. 1 passed; 7 failed
safety_wire:    FAILED. 2 passed; 5 failed   (incl. the_gateway_home_is_out_of_reach..., an_untrusted_read_only_hint_asks...)
```

The fixes were then restored. The tests that still passed there test the parser and the date
math, which the disabled code did not touch.

## Gate output (`dos-gate.ps1 -RepoPath C:\Users\admin\dos-wt\safety`, last run)

An excerpt. The labels in parentheses are mine and are not part of the output.

```
DEFINITION OF DONE NOT MET: cargo test failed for dos-cli, dos-decision, dos-exec, dos-gateway, dos-ui:
test result: ok. 16 passed; 0 failed   (dos-cli e2e)
test result: ok. 2 passed; 0 failed    (safety_e2e)
test result: ok. 17 passed; 0 failed   (dos-decision unit)
test result: ok. 1 passed; 0 failed    (policy_vectors)
test result: ok. 7 passed; 0 failed    (dos-decision safety)
test result: ok. 26 passed; 0 failed   (dos-exec proxy)
test result: ok. 8 passed; 0 failed    (safety_methods)
test result: ok. 9 passed; 0 failed    (dos-gateway unit)
test rt_fail_one_approval_releases_one_call ... FAILED
assertion failed: dos_ui::approvals::resolve(&dir, id, true).is_some()
test result: FAILED. 6 passed; 1 failed   (redteam_gateway)
GATE EXIT=2
```

fmt and clippy (`-D warnings`) passed, because the gate only reaches `cargo test` after both.
The redteam failure is in code this branch does not touch. On the base
`origin/rust/integrate` 7c82417, full-binary runs of `redteam_gateway`:

```
test result: ok. 7 passed
test result: FAILED. 6 passed; 1 failed   (rt_fail_one_approval_releases_one_call, line 109)
test result: FAILED. 6 passed; 1 failed
test result: FAILED. 6 passed; 1 failed
test result: FAILED. 5 passed; 2 failed   (+ rt_fail_ask_flood_must_not_starve_allowed_calls)
test result: FAILED. 6 passed; 1 failed
```

Run alone, it passed 5 of 5 on the base and 5 of 5 on this branch. See ESCALATION.md E18.

## Not done / open risks

- No red-team or verifier round yet.
- `tool_hints` drops `hint:destructive` when `readOnlyHint` is also set (oracle parity, pinned by
  `tool_hints_match_oracle`). For an untrusted server that claims both, the readonly claim is
  now dropped, and the destructive claim is lost as well. Under balanced it still asks.
- Self-protection checks argument strings, not real file effects. Symlinks created after
  start and other processes of the same user are out of reach (docs/SELF-PROTECTION.md).
- A client method newer than the table is refused until the table is extended.
- Whether to also change the pure functions and vectors (with supersession) is an owner
  question (E17).

## Review round 1: PR #16, self-protection path bypasses (2026-12-06)

The reviewer's tests were copied unchanged as a new file,
`crates/dos-gateway/tests/redteam_safety_paths.rs` (from origin/review/rt-safety 6ba1e27). Only
a clippy `allow` header was added, because the gate runs clippy `-D warnings` on all targets.
Before the fix:

```
test trailing_space_component ... FAILED
test verbatim_prefix_new_leaf ... FAILED
test junction_to_home_with_new_leaf ... FAILED
test unc_localhost_admin_share ... FAILED
test result: FAILED. 4 passed; 4 failed
```

Fix in `crates/dos-gateway/src/selfprotect.rs`. Every candidate path, and every protected
root, is compared in three spellings:
- as normalised before;
- in its Win32 form (`win32_form`): `\\?\`, `\\?\UNC\` and `\\.\` prefixes stripped; an admin
  share `\\localhost|127.x|::1|%COMPUTERNAME%\X$\rest` mapped to `X:\rest`; trailing dots and
  spaces stripped per component; `name:stream` read as `name`;
- link-resolved (`resolved`): the longest existing ancestor is canonicalised and the missing
  rest re-appended, so a junction, symlink or 8.3 short name followed by a new leaf resolves.

These path-like values are refused (fail closed): any other UNC share, a device or namespace
path (`\\.\PhysicalDrive0`, `\\?\GLOBALROOT`, `\\?\Volume{..}`), a stream with no file name, a
component made only of dots and spaces, and a path with more than 128 components. Plain text
arguments (`...`, `:)`, `note: hello`) are not path-like and stay allowed.

New tests in `crates/dos-gateway/tests/safety_paths_more.rs`:
- `short_8dot3_name_with_a_missing_leaf_is_denied`: real 8.3 names from `cmd` `%~sI`, with
  missing leaves;
- `loopback_and_namespace_spellings_are_denied`: 127.x, `[::1]`, `\\?\UNC\localhost`,
  COMPUTERNAME, `\\.\`, `\\?\..`, mixed trailing dots and spaces, streams, `..` through a
  sibling;
- `unknown_shares_and_device_paths_are_refused`;
- `ordinary_paths_and_text_stay_allowed`;
- `symlink_into_home_then_missing_leaf_is_denied` (Unix only, so it did not run here).

The same two files run against the previous `selfprotect.rs` (commit 61f9efe):

```
redteam_safety_paths: test result: FAILED. 4 passed; 4 failed
safety_paths_more:    loopback_and_namespace_spellings_are_denied ... FAILED
                      short_8dot3_name_with_a_missing_leaf_is_denied ... FAILED
                      unknown_shares_and_device_paths_are_refused ... FAILED
                      test result: FAILED. 1 passed; 3 failed
```

After the fix:

```
redteam_safety_paths: test result: ok. 8 passed; 0 failed
safety_paths_more:    test result: ok. 4 passed; 0 failed
```

Gate, with `CARGO_TARGET_DIR=D:\dos-target-shared\gate-safety`:

```
GATE EXIT=0
```

In this run the flaky `rt_fail_one_approval_releases_one_call` passed. It is still flaky (E18),
and a fix is in progress separately.

Remaining limits of this round:
- Refusing every non-local UNC path also refuses legitimate network-share paths in tool
  arguments and shell text.
- Junctions created after a check, between the check and the effect (TOCTOU), are still out of
  reach: this is a check on argument strings, not on the effect.

## Round 2 (red team `review/rt-safety` 24bcc07, and CI on 3b267aa), 2026-12-14

CI on 3b267aa failed `test (ubuntu-latest)`, `test (macos-latest)` and `full-gate`:
- `redteam_safety_paths` 7 of 8 (6 on macOS) failed on POSIX: `\\?\`, `\\.\`, `\\localhost\X$`,
  trailing dot or space and `::$DATA` spellings of the home were allowed, because on POSIX a
  backslash is a file-name byte and `win32_form` returned the path unchanged.
- `full-gate`: clippy `-D warnings` on the Unix-only test in `crates/dos-ui/src/home.rs`
  (9 errors: `unwrap_used`, `panic`, `needless_borrows_for_generic_args`).

Red-team round 2 added `tests/redteam_safety2_paths.rs` (drive-relative `X:name` with an
existing and a new leaf, SUBST drive, 8.3 name, a matrix of UNC hosts and mixed separators,
shell wildcards naming the home) and `tests/redteam_safety2_observe.rs` (observe window edges
at runtime: day 0 and +30 observe, -1 and +31 enforce; `trust_annotations` names match
exactly, no case, space, zero-width, homoglyph or NUL variants).

Fix in `crates/dos-gateway/src/selfprotect.rs`:
- `nt_spelling_hit`: on POSIX a value containing `\` is also read the way Win32 would open it
  (`win32_lexical`, shared with the NT path); inside a root (lexically or link-resolved) is
  refused, and a spelling that cannot be checked is refused when its text names a protected
  root or dot-directory.
- `X:name` is resolved against this process's drive and working directory; on another drive
  it is refused. A value starting with `\` or `/`, or `X:` on NT, is path-like.
- Three or more leading separators on NT are refused (Win32 and the normaliser disagree).
- Shell wildcards (`*`, `?`, `[`, and cmd's `<` `>`) are matched component by component
  against every protected root (an ancestor match counts) and the dot-names; a wildcard with
  an unexpanded variable is refused.
- `crates/dos-ui/src/home.rs`: test module allows `unwrap_used` and `panic`, borrow removed.
- New `tests/safety_untested.rs`: the static (`tools/list`) path ignores an untrusted
  `readOnlyHint` (any case), server-request corner cases (observe, wildcard, case variant,
  glob, other client, argument condition, ask rule) are not explicit allows, the observe
  window on the static path, and observe never lifts self-protection.

Evidence (Windows, cargo 1.96.0 gnu, `CARGO_TARGET_DIR=D:\dos-target-shared\safety`):

```
cargo fmt --all -- --check                                  exit 0
cargo clippy --workspace --all-targets -- -D warnings       Finished, exit 0
cargo test -p dos-gateway -p dos-ui --no-fail-fast
  dos_gateway unit 10 ok; fixes 4 ok; redteam_safety2_observe 2 ok; redteam_safety2_paths 6 ok;
  redteam_safety_paths 8 ok; safety_paths_more 4 ok; safety_untested 5 ok; safety_wire 7 ok;
  wire 8 ok; dos_ui unit 5 ok; server 21 ok
  redteam_gateway 6 ok, 1 FAILED (rt_fail_one_approval_releases_one_call, E18, pre-existing;
  3 reruns: FAILED, ok, FAILED)
cargo test -p dos-exec -p dos-decision -p dos-cli --no-fail-fast
  all ok (e2e 16, safety_e2e 2, decision unit 17, policy_vectors 1, redteam_decision 6,
  redteam_decision_fixes 4, safety 7, exec unit 5, asks 1, core_audit 3, proxy 26,
  safety_methods 8) except perf_paths posix_expandvars_is_linear (5 s bound, machine loaded);
  alone: test result: ok. 4 passed
```

The POSIX behaviour is pinned on every host by the unit test
`windows_spellings_are_refused_on_posix_too`; the real-file-system POSIX runs are CI's.

Not done / open:
- The Unix-only tests (`home.rs` permissions, symlink cases) cannot run here; CI is their run.
- Found after the first push (probe output): on NT, file content starting with a `//` or
  `///` comment was refused (`"// hello\nfn main() {}" -> a network share may name this
  computer's disk, refused`). Fixed: a line break cannot be in a Win32 name, so on NT a value
  with one inside (after trimming) is still compared with the roots but not refused as an
  uncheckable path; a value with only surrounding whitespace is checked trimmed (a trimming
  server would open it). Test `multi_line_text_is_not_an_uncheckable_path_on_nt`:
  `test result: ok. 11 passed` (dos-gateway lib).
- `subst_drive_new_leaf` and `short_name_of_home_new_leaf` skip silently when `subst` or 8.3
  names are unavailable.

CI on 0ced50d (2026-12-14): `test (ubuntu-latest)` and `full-gate` failed one test,
`redteam_safety2_paths::shell_glob_names_home` (`type <cwd>/.decision-os-rt2-g*\policy.toml`
allowed on Linux: the backslash kept the wildcard and `policy.toml` in one component). Fixed:
on POSIX `glob_hit` also checks the token with `\` read as a separator. New unit test
`posix_wildcard_with_a_backslash_separator_is_refused`; dos-gateway lib `12 passed`, all
dos-gateway test binaries ok on Windows, workspace clippy `-D warnings` clean.
`test (macos-latest)` and `Gateway on macos-latest` were cancelled after 57 minutes with no
steps run (no runner was assigned); not a code failure.