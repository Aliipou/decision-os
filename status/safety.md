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
## Round 3: independent review of PR #16 (fb06d64), 2026-12-15

The reviewer's three test files were copied byte-identical from `D:\dos-wt\rv-16` (hashes
match): `tests/rv16_selfprotect_bypass.rs`, `tests/rv16_selfprotect_realfs.rs`,
`tests/rv16_observe_deny.rs`. With this round's `src/` changes stashed (base fb06d64):

```
rv16_observe_deny:        FAILED. 0 passed; 1 failed
rv16_selfprotect_bypass:  FAILED. 0 passed; 7 failed   (all seven)
rv16_selfprotect_realfs:  FAILED. 2 passed; 1 failed   (rv16_real_long_spelling...; the junction
                                                        and 8.3 cases already passed)
```

| Finding | Fix (`crates/dos-gateway/src/`) | Test that proves it |
|---|---|---|
| F1 S1 values over 8192 bytes skipped | `path_hit` checks every length (the normaliser is linear and collapses `.`/`..` at any length); a NUL-truncated prefix is checked too; joining pairs has a budget and refuses beyond it | `rv16_path_longer_than_8192_is_not_skipped`, `rv16_real_long_spelling_opens_the_policy_and_is_allowed`; `safety_fix16::long_values_are_checked_not_skipped_and_not_refused_for_length`, `a_nul_truncated_protected_path_is_denied` |
| F2 S1 object keys unchecked | `check`/`walk` run `leaf` on every key, top level included | `rv16_object_keys_are_paths_too`; `safety_fix16::top_level_keys_are_checked` |
| F3 S1 `file://localhost/` | `file_uri_path`: empty host or `localhost` (any case, or another local name) before a drive is local; on NT any other host is UNC and refused unless a local admin share; on POSIX the path is checked as local | `rv16_file_uri_with_localhost_host`; `safety_fix16::file_uri_hosts` |
| F4 S1 scheme case | `is_file_uri` is case-insensitive | `rv16_file_uri_scheme_is_case_insensitive`; `safety_fix16::file_uri_scheme_case_and_encoding` |
| F5 S1 `?query` / `#fragment` | cut before percent-decoding (`%3F` stays a literal `?`) | `rv16_file_uri_fragment_or_query_on_a_protected_file`; `safety_fix16::file_uri_scheme_case_and_encoding` |
| F6 S2 path split across arguments | `split_path_hit`: every relative single-line string joined to every absolute one (lexical, Win32 form, links resolved), every tool; over 4096 pairs or 64 MiB refused | `rv16_directory_and_relative_name_in_separate_arguments`; `safety_fix16::split_paths_edges` |
| F7 S2 wildcards only for shell tools | `leaf` runs `glob_hit` on any single-line value with a wildcard; relative patterns are resolved against cwd and the call's absolute arguments (not compared bare, so `**/*.rs` under a project root is allowed); unexpanded-variable refusal only for path-like values (regexes pass) | `rv16_wildcard_in_a_non_shell_tool`; `safety_fix16::non_shell_wildcards_edges` |
| F8 S2 observe lifts an explicit deny | `decide` lifts only `Ask` while observing (owner rule, ESCALATION.md E19) | `rv16_observe_does_not_lift_an_explicit_deny_rule`; `safety_fix16::observe_lifts_ask_but_not_deny` |
| gateway binary | `build_proxy` adds `std::env::current_exe()` to the protected set | `safety_wire::the_gateway_binary_itself_is_protected` |
| clock rollback | observe expiry judged on a high-water mark persisted in `<audit>.clock` (protected; corrupt means enforce) | `safety_fix16::observe_expiry_uses_the_persisted_clock_high_water_mark` |

Existing tests changed (owner rule F8, E19): `safety_wire.rs`
`observe_mode_runs_with_a_window_and_every_audit_entry_says_enforcement_is_off` now asserts the
explicitly denied call is blocked and the Ask call runs; `redteam_safety2_observe.rs`
`window_edges_at_runtime` probes the window with an `ask` rule instead of a `deny` rule.

Documented limits (docs/SELF-PROTECTION.md): a link created after the check (TOCTOU), hard
links made beforehand, servers that build paths in ways the joins do not model, and a clock
that was wrong before the gateway first ran or a same-user process rewriting `<audit>.clock`.

Evidence (Windows, `cargo +1.97.0-x86_64-pc-windows-gnu test -p dos-gateway --no-fail-fast`):

```
dos_gateway unit 12 ok; fixes 4 ok; redteam_safety2_observe 2 ok; redteam_safety2_paths 6 ok;
redteam_safety_paths 8 ok; rv16_observe_deny 1 ok; rv16_selfprotect_bypass 7 ok;
rv16_selfprotect_realfs 3 ok; safety_fix16 9 ok; safety_paths_more 4 ok; safety_untested 5 ok;
safety_wire 8 ok; wire 8 ok
redteam_gateway 6 ok, 1 FAILED (rt_fail_one_approval_releases_one_call, E18, pre-existing,
  untouched code; alone: 11 of 11 ok; full binary in parallel on a loaded machine fails)
dos-cli safety_e2e: test result: ok. 2 passed
clippy -p dos-gateway --all-targets -D warnings (1.96.0 gnu; 1.97 has no clippy): exit 0
```

`cargo fmt --check` passes for every file this round wrote; it reports layout diffs in the
three reviewer files, which were copied unchanged as instructed. A fmt-only commit to them
needs a decision.

## Round 4: second independent review of the PR #16 fixes (49acc0c), 2026-12-16

The reviewer's `tests/rv16b_probe.rs` was committed byte-identical (00677b4), then formatted in
a separate layout-only commit (b812854). Against the src of b812854 (before this fix):

```
test result: FAILED. 1 passed; 10 failed   (all but b9_globs_denied)
```

| Item | Fix (`crates/dos-gateway/src/`) | Proving tests |
|---|---|---|
| R1 S1 `%00` in a `file:` URI | `file_uri_path` decodes, then cuts at the NUL | `rv16b_probe::b1_percent_encoded_nul_in_file_uri_truncates`; `safety_fix16b::r1_overlong_percent_forms` |
| R2 S1 POSIX `//x`, `file:////x` | `norm` collapses repeated leading slashes on POSIX (`//` alone is the root); `norm_raw` keeps them for the Win32 reading | `b10_posix_double_leading_slash`, `b8_file_uri_forms_all_denied`; `safety_fix16b::r2_posix_leading_slashes` |
| R3 S1 brace expansion | `spell::brace_expand` (bash lists, sequences, nested; at most 256 names, else every group read as `*`) on shell words and on path-like or wildcard values | `b2_brace_expansion_in_shell_command`, `b2b_brace_expansion_in_glob_tool`; `safety_fix16b::r3_braces_edges` |
| R4 S1 `file:///C|/` | `C|` read as `C:` (with or without a leading slash); `\` read as `/` in a `file:` URI, as WHATWG does | `b8_file_uri_forms_all_denied` |
| R5 S2 pair limit denies a benign batch | only path-like relatives are joined (no line break, segments at most 255, whitespace only with `..`, a root component or a protected name); full checks up to 16 384 pairs, lexical up to 2^20, refused only above | `b5_benign_batch_is_not_denied_by_pair_limit`; `safety_fix16::split_paths_edges` (updated: 10 000 pairs allowed, over 2^20 refused); `safety_fix16b::r5_spaced_user_name_is_still_joined` |
| R6 S2 NT `// TODO` refused | `plain_double_slash`: a single line starting with exactly `//` is UNC only as `//host/share/...` or a `//.`/`//?` device path | `b6_single_line_double_slash_text_on_nt`; `safety_fix16b::r6_real_unc_is_still_refused` |
| R7 S3 `.*` with `path: src` | relative patterns resolved against the call's directory arguments (`path`, `dir`, `cwd`, `root`, ...), cwd only when there are none; the dot-name wildcard rule applies to shell text only | `b7_regex_dot_star_false_deny`; `safety_fix16b::r7_no_path_argument_uses_cwd` |
| R8 S3 3+ argument split | `split_path_hit` follows chains (absolute value, then up to 4 relative segments in any order; JSON object order is not reliable), pruned by `alive` (the path can still lead into a root, allowing for `..` segments), 200 000-step bound | `b4_three_way_split`; `safety_fix16b::r8_longer_chains` |
| R9 S3 quote splicing | `spell::shell_words`: POSIX reading (quotes, backslash, `$'...'`) and cmd reading (`^`, `"`), each word brace-expanded and checked, including `decision-os <control word>` | `b3_shell_quote_splicing`; `safety_fix16b::r9_more_quoting` |
| `<audit>.clock.tmp` | protected in `build_proxy`; a failed save turns observe off and is appended to every verdict reason (so every audit entry) until a save succeeds | `safety_wire::the_observe_clock_and_its_temporary_file_are_protected`; `safety_fix16b::an_unsaved_clock_is_audited_and_turns_observe_off` |
| lookalikes | `spell::best_fit`: every value is also checked in its Windows best-fit reading (fullwidth ASCII forms, `∕` `∖` `⁄`, yen, won) | `safety_fix16b::lookalike_separators_are_read_as_best_fit_would` |
| overlong UTF-8 | `spell::percent_decode` reads overlong 2-, 3- and 4-byte forms of ASCII as that character | `safety_fix16b::r1_overlong_percent_forms`; `spell::tests::decoding` |

One test of mine from round 3 changed: `safety_fix16::split_paths_edges` asserted that 100 x 100
pairs is refused (the old 4096 bound); R5 asks for that bound to be raised, so it now asserts
that 10 000 pairs is allowed and that over 2^20 is refused.

Evidence (Windows, `cargo +1.97.0-x86_64-pc-windows-gnu test -p dos-gateway --no-fail-fast`):

```
lib 15 ok; fixes 4 ok; redteam_safety2_observe 2 ok; redteam_safety2_paths 6 ok;
redteam_safety_paths 8 ok; rv16_observe_deny 1 ok; rv16_selfprotect_bypass 7 ok;
rv16_selfprotect_realfs 3 ok; rv16b_probe 11 ok; safety_fix16 9 ok; safety_fix16b 10 ok;
safety_paths_more 4 ok; safety_untested 5 ok; safety_wire 9 ok; wire 8 ok
redteam_gateway 6 ok, 1 FAILED (rt_fail_one_approval_releases_one_call, E18, untouched code;
  alone afterwards: 3 of 3 ok; earlier alone runs this round: 2 of 3 ok)
dos-cli safety_e2e: test result: ok. 2 passed
cargo fmt -p dos-gateway -- --check: exit 0
cargo clippy -p dos-gateway --all-targets -- -D warnings (1.96.0 gnu): exit 0
```

New limits (docs/SELF-PROTECTION.md): chains of 3+ arguments are lexical from the absolute
value and its resolved form; above 16 384 pairs the joins are lexical; lookalikes follow the
best-fit mappings listed, not every code page.

## Round 5: third independent review of the PR #16 fixes (dbecf02), 2026-12-16

The reviewer's `tests/rv16c_probe.rs` was committed unchanged (583a31b), then formatted in a
separate layout-only commit (1a8d1b5). Against the src of 1a8d1b5 (fixes stashed, probe tests
kept):

```
cargo +1.96.0-x86_64-pc-windows-gnu test -p dos-gateway --test rv16c_probe   exit 101
c1 FAILED (316 s), c2 FAILED (panic spell.rs:366, i64 overflow), c3 FAILED, c4 FAILED,
c5 FAILED; c6, c7, c8 ok. test result: FAILED. 3 passed; 5 failed
```

| Item | Fix (`crates/dos-gateway/src/`) | Proving tests | Mutant (fix reverted alone) |
|---|---|---|---|
| N1 exponential brace expansion (`{a,a}` x26) and unbounded work in general | `spell::brace_expand` counts nodes before dedup (4096) and characters scanned (2^22); new `budget.rs`: a per-call budget of 4 000 000 steps and 2 s spent by normalising, brace nodes, globs, file-system lookups (memoised `canonical`) and chain steps; a call that spends it is denied ("work budget"), never allowed | `rv16c_probe::c1_brace_dedup_exponential_time`; `safety_fix16c::n1_adversarial_inputs_finish_in_bounded_time`, `n1_exhausted_budget_denies` | node limit off alone: c1 still passes (budget bounds it, 0.40 s); budget off alone: c1 passes (node limit, 0.02 s) but `safety_fix16c n1_` did not finish in 900 s (killed); both off (the baseline above): c1 fails after 316 s |
| N2 `i64` overflow in brace sequences | checked `abs` of the step, checked `cur + dir`, out-of-range numbers read as `*` | `c2_brace_sequence_near_i64_max_does_not_panic`; `safety_fix16c::n2_sequence_edges`; `spell::tests` | unchecked add and `abs`: c2 FAILED ("panicked on i64::MIN step") |
| N3 braces in a relative name joined to a directory argument | `split_path_hit` joins every brace reading of a relative value (`brace_readings`), wildcard names checked as patterns; non-path-like relatives with whitespace followed through links that exist (`link_hit`, a junction named `my alias`) | `c3_brace_in_joined_name`; `safety_fix16c::n3_*`, `junction_named_with_a_space_is_resolved` | no brace readings: c3 FAILED |
| N4 a `path` that is not the search root hid the cwd reading | a relative glob is resolved against every directory argument and the working directory; a search-pattern key (`pattern`, `regex`, `query`, `search`, `grep`, `text`) next to a directory argument is resolved against the directory arguments only, so `.*` beside `"path": "src"` is not a glob of cwd | `c4_path_key_that_is_not_the_search_root`, `c8_no_false_denies`; `safety_fix16b::r7_no_path_argument_uses_cwd` (unchanged); `safety_fix16c::n4_*` | cwd only without directory arguments (old rule): c4 FAILED |
| N5 NT `//host/share/...` with whitespace later read as text | `plain_double_slash` decides UNC-ness from host and share only | `c5_unc_alias_with_space_is_not_text`; `safety_fix16c::n5_*` | whitespace anywhere makes it text again: c5 FAILED |
| observe clock note | an unreadable clock mark is now also appended to every verdict reason; a poisoned lock still yields the note | existing `safety_fix16b` / `safety_wire` clock tests | not mutated |

Corrections to the interrupted agent's uncommitted draft (it died before building):
- It had changed an existing assertion in `tests/safety_fix16b.rs` (`r7`: `{"pattern":
  "*/policy.toml", "path": "."}` must be denied) to use `glob`, because its N4 fix treated a
  `pattern` next to a directory argument as content. That edit was reverted; N4 was redone so a
  search pattern is resolved against the directory arguments only, and the original `r7`
  assertion passes unchanged. No existing test file is modified by this round.
- It refused any whitespace-free path-like value over 32 767 bytes. That broke the existing
  `safety_fix16::long_values_are_checked_not_skipped_and_not_refused_for_length` (a 40 000-byte
  benign path must be allowed), so it was removed; the budget bounds long values instead. The
  matching case in the new `safety_fix16c` now expects the 1 MB benign path to be allowed.

Evidence (Windows, toolchain 1.96.0 gnu, `CARGO_TARGET_DIR=D:\dos-target-shared\safety`):

```
cargo test -p dos-gateway --no-fail-fast                                  exit 0
lib 15 ok; fixes 4 ok; redteam_gateway 7 ok; redteam_safety2_observe 2 ok;
redteam_safety2_paths 6 ok; redteam_safety_paths 8 ok; rv16_observe_deny 1 ok;
rv16_selfprotect_bypass 7 ok; rv16_selfprotect_realfs 3 ok; rv16b_probe 11 ok;
rv16c_probe 8 ok; safety_fix16 9 ok; safety_fix16b 10 ok; safety_fix16c 7 ok;
safety_paths_more 4 ok; safety_untested 5 ok; safety_wire 9 ok; wire 8 ok
cargo fmt -p dos-gateway -- --check                                       exit 0
cargo clippy -p dos-gateway --all-targets -- -D warnings                  exit 0
```

Not done this round: `dos-cli safety_e2e` was not re-run; `rv16c_probe` takes about 27 s in a
debug build, almost all in `c5` (26.7 s alone; likely the NT UNC host lookups, not
investigated). No verifier round yet.

## Round 6: fourth independent review of the PR #16 fixes (7ffc3db), 2026-12-16

The reviewer's `tests/rv16d_probe.rs` was committed unchanged (5f79c50), then formatted in a
separate layout-only commit (c43cf78). Against the src of 7ffc3db (fixes removed, new tests
kept):

```
cargo +1.96.0-x86_64-pc-windows-gnu test -p dos-gateway --no-fail-fast --test rv16d_probe --test safety_fix16d   exit 101
rv16d_probe:   rv16d_1, rv16d_2, rv16d_3, rv16d_4 FAILED; brace_control_unpadded ok. 1 passed; 4 failed
safety_fix16d: r1_overflow_reason_is_short, r1_overflowing_brace_words_are_refused_not_approximated,
               r4_cwd_kept_unless_every_directory_argument_is_a_directory,
               zero_padded_sequence_reaches_a_padded_root FAILED; r1_small_brace_words_still_allowed ok
```

| Item | Fix (`crates/dos-gateway/src/`) | Proving tests | Mutant (fix reverted alone) |
|---|---|---|---|
| R1-R3 (S1) a brace word too large to expand was read with each top-level group as one `*`, which matches one component, so `/home/{ali/.decision-os,zz}/x{1..300}` passed | lead decision: fail closed. `braces_as_wildcard` removed (no path needs it). A word or value whose expansion cannot be completed (256 names, 4096 nodes, 2^22 characters, depth 32, out-of-range sequence, work budget) is denied with "brace expansion too large to check" in `shell_words_hit`, `pattern_hit` and `brace_readings` (split-path joins) | `rv16d_probe::rv16d_1..3`; `safety_fix16d::r1_*` | A1 shell words allowed on overflow: `safety_fix16d r1_overflowing...` FAILED (`rv16d_2` still passes: the command text is also a path-like split-path value, caught by A3's site); A2 patterns: `rv16d_1` + two `r1_` FAILED; A3 joins: `rv16d_3` + `r1_overflowing...` FAILED |
| R4 (S2) cwd dropped whenever a directory argument existed | `bases` also reports whether every directory argument is an existing directory (`std::fs::metadata(..).is_dir()`, one budget step each); a search pattern skips cwd only then. A file, a missing path, a wildcard or an unresolvable relative keeps cwd as well as the directory arguments | `rv16d_probe::rv16d_4`; `safety_fix16d::r4_*` | old rule: `rv16d_4` and `r4_` FAILED |
| zero-padded sequences | `spell::sequence` pads like bash: width is the length of an end point written `0d...` or `-0d...` (`{01..03}`, `{1..010..4}` = 001 005 009, `{-01..1}` = -01 000 001) | `spell::tests::zero_padded_sequences`; `safety_fix16d::zero_padded_sequence_reaches_a_padded_root` | width 0: `zero_padded_sequence...` FAILED |

No existing test expected an allow for an overflowing word (checked: `safety_fix16c::n1_*`
cases with overflowing braces expect a deny or nothing, `safety_fix16b::r3_braces_edges`
expects the 300-alternative word denied), so nothing was escalated and no existing test file
was changed.

Evidence (Windows, toolchain 1.96.0 gnu, `CARGO_TARGET_DIR=D:\dos-target-shared\safety`):

```
cargo test -p dos-gateway --no-fail-fast                                  exit 0
lib 16 ok; fixes 4 ok; redteam_gateway 7 ok; redteam_safety2_observe 2 ok;
redteam_safety2_paths 6 ok; redteam_safety_paths 8 ok; rv16_observe_deny 1 ok;
rv16_selfprotect_bypass 7 ok; rv16_selfprotect_realfs 3 ok; rv16b_probe 11 ok;
rv16c_probe 8 ok; rv16d_probe 5 ok; safety_fix16 9 ok; safety_fix16b 10 ok;
safety_fix16c 7 ok; safety_fix16d 5 ok; safety_paths_more 4 ok; safety_untested 5 ok;
safety_wire 9 ok; wire 8 ok
cargo fmt -p dos-gateway -- --check                                       exit 0
cargo clippy -p dos-gateway --all-targets -- -D warnings                  exit 0
```

Known effects and limits: a benign shell command or path value with a large brace
expansion (`echo {1..1000}`, `x{1..300}`) is now denied. The existence test for directory
arguments reads the file system at check time; `safety_fix16c::n4_*` relies on `/tmp` being an
existing directory (on Windows it resolves to `C:\tmp`, which exists on this machine; on a
Windows host without it the `"dir": "/tmp"` allow cases would fall back to also checking cwd).
Not done this round: `dos-cli safety_e2e` not re-run; no verifier round yet.

## Round 7: fifth independent review of the PR #16 fixes (232263b), 2026-12-17

The reviewer's `tests/rv16e_probe.rs` was committed unchanged (b8102d3, sha256 identical to the
reviewer's copy; rustfmt made no change, so there is no layout commit). Against the src of
232263b: `rv16e_probe` exit 101, 1 passed (`rv16e_2`, already caught by another reading),
7 failed (`rv16e_1,3,4,5,6,7,8`).

| Item | Fix (`crates/dos-gateway/src/`) | Proving tests | Mutant (fix reverted alone; file restored, sha256 matched) |
|---|---|---|---|
| F1 (S1) zero step `{o..o..0}` left literal | `spell::sequence`: a zero step (`0`, `-0`, `+00`) is 1, as in bash 5.3 | `spell::tests::zero_step_is_one`; `safety_fix16e::f1_*` (`{n..p..0}` gives `o`) | `f1_zero_step_in_a_path_value` FAILED (`rv16e_1` alone still passes: see "loose end points") |
| `rv16e_1` case `/srv/dos/{state..state..0}` | bash 5.3.15 leaves this literal (checked: `echo /srv/dos/{state..state..0}` prints it unchanged), so it is not a bash bypass. To pass the probe unchanged: a body shaped like a sequence that `sequence` rejects, with non-empty, whitespace-free end points, is kept as written and also read as each end point (`spell::loose_endpoints`). This only adds candidates | `rv16e_1`; `spell::tests::zero_step_is_one` | `rv16e_1` FAILED |
| F2 (S1) quote removal before brace expansion in shell text | `spell::posix_raw_words` + `brace_expand_shell` (a quoted or escaped `{` `}` `,` is literal, via `literal_mask`) then `dequote` each result; the old dequoted-word expansion is kept as an extra reading | `rv16e_2`, `rv16e_3`; `spell::tests::quoted_braces_are_literal`; `safety_fix16e::f2_*` | `rv16e_3` FAILED |
| F3 (S1) `\{ \} \,` in non-shell values | `brace_expand` also expands a value with a backslash in the escaped reading (union with the plain reading, since `\` is a separator on Windows) | `rv16e_4`; `spell::tests::quoted_braces_are_literal` | `rv16e_4` FAILED |
| F4 (S1) relative brace value never expanded | `pattern_hit` expands braces under any path or pattern argument name (`pattern_key`: PATH_KEYS, CONTENT_KEYS, or a name containing `path`, `file`, `dir`, `glob`, `pattern`, `include`, ...), and joins each relative expansion to the directory arguments and, under R4, cwd | `rv16e_5`; `safety_fix16e::f4_*` (two) | expansion off: `rv16e_5` FAILED; join off: `f4_relative_brace_value_against_a_relative_directory_argument` FAILED (an absolute directory argument is already covered by the split-path join) |
| F5 (S2) `\n`/`\r` disabled `pattern_hit` | each line is checked as its own value (`pattern_hit` per line) | `rv16e_6`; `safety_fix16e::f5_lines` | both FAILED |
| F6 (S2) a search root that is a link compared lexically | `bases` adds the physical path (`budget::canonical`) of each existing directory argument; an existing path that cannot be canonicalised keeps cwd | `rv16e_7` | `rv16e_7` FAILED |
| F7 (S3) plain text with 9+ groups refused | overflow is still refused under a path or pattern name and whenever the text has `/`, `\`, `~`, `$`, `%`, `..`, a drive (`X:`, `}:`), or a root's last component or protected dot-name as a subsequence of its characters (`inert_text`); otherwise the text is checked as written | `rv16e_8`; `safety_fix16e::f7_*` | narrowing off: `rv16e_8`, `f7_plain_text_allowed` FAILED; narrowing everything: `f7_overflow_still_refused_when_doubtful` FAILED |
| E20 | owner approved (2026-12-17): `safety_fix16c::n4_*` uses `std::env::temp_dir()` instead of `/tmp`, nothing else changed (0a9832e); ESCALATION E20 marked DECIDED with the reviewer's conclusion | `safety_fix16c` 7 ok | n/a |
| Docs | `docs/SELF-PROTECTION.md`: rules 3 and 4 updated; new section "What this is not" (string matching is defence in depth, cannot be a complete boundary; five rounds each found new bypasses; the control is a separate non-admin agent account plus ACLs, linked to E1/E7) | n/a | n/a |

Not covered: a `C:` value on a POSIX host is classed as absolute by `split_path_hit` and its
braces are not expanded there (unchanged from earlier rounds, found while writing
`safety_fix16e`); `split_path_hit` still skips multi-line values (F5 covers `pattern_hit`
only, to avoid joining every line of file content).

Evidence (Windows, toolchain 1.96.0 gnu, `CARGO_TARGET_DIR=D:\dos-target-shared\safety`):

```
cargo fmt -p dos-gateway -- --check                                       exit 0
cargo clippy -p dos-gateway --all-targets -- -D warnings                  exit 0
cargo test -p dos-gateway --no-fail-fast                                  exit 0
lib 18 ok; fixes 4; redteam_gateway 7; redteam_safety2_observe 2; redteam_safety2_paths 6;
redteam_safety_paths 8; rv16_observe_deny 1; rv16_selfprotect_bypass 7;
rv16_selfprotect_realfs 3; rv16b_probe 11; rv16c_probe 8; rv16d_probe 5; rv16e_probe 8;
safety_fix16 9; safety_fix16b 10; safety_fix16c 7; safety_fix16d 5; safety_fix16e 7;
safety_paths_more 4; safety_untested 5; safety_wire 9; wire 8 (all ok)
```

Not done this round: `dos-cli safety_e2e` not re-run; no verifier round yet (owner: one more
review round, then merge as defence in depth).

## Round 8: final review of e5bcfb3 (no further review round, owner decision), 2026-12-22

The reviewer's `tests/rv16f_probe.rs` was committed unchanged (cd9244b, sha256 identical),
then formatted in a layout-only commit (062834f). Against the src of e5bcfb3:
`rv16f_probe` exit 101, `rv16f_0` and `rv16f_2` ok, `rv16f_1`, `rv16f_3`, `rv16f_4` FAILED.

| Item | Fix (`crates/dos-gateway/src/selfprotect.rs`) | Proving tests | Mutant (fix reverted alone; file restored, sha256 matched) |
|---|---|---|---|
| F6-1 (S1) `inert_text` compared only the last root component, so an overflowing intermediate chain segment (`d{o,o}s{,}x20` between `/srv` and `state`) was joined as text | every component of every root (and every protected dot-name) is tested as a subsequence; any match keeps the overflow refusal | `rv16f_1` | last component only: `rv16f_1` FAILED |
| F6-2 (S1) only wildcard or brace lines of a multi-line value were checked | every line (split at `LINE_BREAKS`: `\n`, `\r`, NEL, U+2028, U+2029) goes through `path_hit` (lenient: a line is never refused as an uncheckable path) and `pattern_hit`; braces are also expanded in any value with a separator (`{/srv/dos/,}{state,x}` under `note`). The first 256 lines are resolved through links; later lines lexically, and a later relative line only when cwd, popped once per `..`, is inside or above a root (it cannot land in a root otherwise) | `rv16f_3`, `rv16f_4`; `safety_fix16f::f6_2_*` | lines not path-checked: `rv16f_3`, `rv16f_4`, both `f6_2_` FAILED; `\n`/`\r` only: `rv16f_3`, `f6_2_` FAILED; no separator rule: `rv16f_3` FAILED |

Evidence (Windows, toolchain 1.96.0 gnu, `CARGO_TARGET_DIR=D:\dos-target-shared\safety`,
`CARGO_BUILD_JOBS=1`; compile with `TMP`/`TEMP` on `D:\dos-tmp\safety` because C: had 0.17 GB
free and rustc failed there with "can't find crate"; tests run with the default TEMP, since
`safety_paths_more::short_8dot3_name...` needs 8.3 names, which D: does not create):

```
cargo fmt -p dos-gateway -- --check                                       exit 0
cargo clippy -p dos-gateway --all-targets -- -D warnings                  exit 0
cargo test -p dos-gateway --no-fail-fast                                  exit 0
lib 18; fixes 4; redteam_gateway 7; redteam_safety2_observe 2; redteam_safety2_paths 6;
redteam_safety_paths 8; rv16_observe_deny 1; rv16_selfprotect_bypass 7;
rv16_selfprotect_realfs 3; rv16b_probe 11; rv16c_probe 8; rv16d_probe 5; rv16e_probe 8;
rv16f_probe 5; safety_fix16 9; safety_fix16b 10; safety_fix16c 7; safety_fix16d 5;
safety_fix16e 7; safety_fix16f 2; safety_paths_more 4; safety_untested 5; safety_wire 9;
wire 8 (all ok)
```

Known limit: checking every line costs time. A 20 000-line (about 0.9 MB) benign file content
took 1.6-1.8 s of the 2 s budget in a debug build on this loaded machine, and was refused
("work budget") once under load. `safety_fix16f` uses 10 000 lines (0.68 s). Very large
multi-line content can therefore be refused on a slow machine (fail closed). Not done:
`dos-cli safety_e2e` not re-run.
