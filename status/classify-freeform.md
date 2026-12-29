# Status: fix/classify-freeform (DEC-FF-01)

## Revision 3 (2026-12-29, `fix/classify-allowlist`, owner decisions on E44/E45/E46)

- E45: `authority_verdict` never turns an Ask or a Deny into an Allow in observe mode (any
  Ask or Deny, not only DEC-FF-01). New vectors `pdp-observe-deny-kept`,
  `pdp-observe-ask-kept` supersede `pdp-14`, `pdp-15` (kept unchanged);
  `tests/policy_vectors.rs` honours `supersedes` and requires both to stay superseded;
  `lib.rs` `pdp_verdicts` expects DENY (old expectation recorded in a comment). Generator:
  `359 cases: 2 written, 357 unchanged`.
- E46: `fixes.rs` and `trusted_wire.rs` placeholder key `n` -> `limit`; `uri` not
  allow-listed, so the `trusted_wire.rs` resource read is now expected to be refused, unserved
  and without intent/outcome. No other test changes.
- Verification: no local build (disk freeze). `cargo fmt --check` on dos-decision and
  dos-gateway is clean (fmt needs no build). Tests, clippy, conformance and protected paths run
  in GitHub Actions on the PR; results are in the lead's report.
- Follow-up (not done): the hand-mutant script for the allow-list
  (`scratchpad/t1classify-mutants2.ps1`) as a CI job. It needs ~60 sequential test builds of
  dos-decision (about 20 minutes on a runner) and a new workflow file; left as a documented
  follow-up rather than added unreviewed.

## Revision 2 (2026-12-29, branch `fix/classify-allowlist`, owner decision on E44)

What changed since revision 1 (698f2bc, still on PR #52):
- `eval.rs`: the key deny-list is replaced by an allow-list (`SAFE_IDENT_KEYS`,
  `SAFE_NUMBER_KEYS`, `max_*`, `SAFE_BOOL_KEYS`, value kinds; `unsafe_read_args`,
  `unsafe_balanced_read`). `authority_verdict` in observe mode no longer lifts this Ask.
- Tests: `tests/freeform_input.rs` (revision 1, never merged) removed; new
  `tests/readonly_allowlist.rs` (9), `tests/rt_dec_ff_01.rs` (3, permanent red-team, S0),
  `crates/dos-gateway/tests/rt_dec_ff_01_gateway.rs` (1).
- Generator twin rewritten for the allow-list and the PDP observe step; revision 1's 19 vectors
  removed (never merged), 26 new: `redteam-dec-ff-01-*` (5), `evaluate-roargs-*`,
  `pdp-roargs-*` (12 divergences, 9 controls). `357 cases: 26 written, 331 unchanged`.
- Docs: finding rewritten (S0, allow-list and reasons), E44 owner decision, E45 (PDP observe
  for other Asks/Denies), E46 (two existing gateway tests), KNOWN_GAPS, PROJECT.md, corrections
  in `design/trusted-path.md` and `status/decision.md`.

Evidence (local, before the disk freeze; cargo 1.96.0 gnu):
- New tests on base ad3bda0 `eval.rs`: `readonly_allowlist` `FAILED. 1 passed; 8 failed`;
  `rt_dec_ff_01` `FAILED. 1 passed; 2 failed` (`Match { decision: Allow, ... reason:
  "balanced profile allows read-only tools" }`).
- With revision 2: `cargo test --locked -p dos-decision` exit 0 (unit 17, perf_paths 4,
  policy_vectors 1, readonly_allowlist 9, redteam_decision 6, redteam_decision_fixes 4,
  rt_dec_ff_01 3). fmt clean; `clippy -p dos-decision --all-targets --no-deps -- -D warnings`
  exit 0.
- `cargo test -p dos-gateway --no-fail-fast`: `rt_dec_ff_01_gateway` passes; two EXISTING
  tests fail (E46): `fixes.rs:121` and `trusted_wire.rs:177`. `redteam_gateway`
  `rt_fail_ask_flood_must_not_starve_allowed_calls` failed once under load and passed on
  rerun (timing test). `tp_key_acl_r2/r3/r4` did not run locally (run interrupted).

Not done: the hand mutants for revision 2 (the run was stopped by the disk freeze before any
result; the script is `scratchpad/t1classify-mutants2.ps1`, not committed); the conformance
runner on revision 2; macOS/Linux. CI is dispatched on the pushed branch instead (see the
lead's report).

Branch `fix/classify-freeform` from `origin/rust/integrate` ad3bda0, local only (not pushed, no
PR). Toolchain: `cargo 1.96.0 (30a34c682 2026-05-25)`, `+1.96.0-x86_64-pc-windows-gnu`, TDM-GCC;
Python 3.13.17 for the generator. Design: `design/classify-freeform.md`. Finding:
`findings/decision-freeform.md`. Escalation: `ESCALATION.md` E44 (PENDING OWNER).

## What changed

- `crates/dos-decision/src/eval.rs`: `FREEFORM_TOKENS`, `FREEFORM_INFIX`, `freeform_input`,
  `freeform_key`, and a narrowing step in `evaluate` before the profile fallback (balanced +
  read + free-form key: Ask, purpose unchanged). `classify_tool` is unchanged. No public API
  change.
- `crates/dos-decision/tests/freeform_input.rs` (new, 9 tests).
- `conformance/gen/policy_from_oracle.py`: a Python statement of the rule (`rust_evaluate`),
  a `DIVERGE` set, and a cross-check of every case (a difference outside `DIVERGE`, or a
  `DIVERGE` case without a difference, fails the generator). 19 new vectors
  (`evaluate-freeform-*`, `pdp-freeform-*`); 10 carry `oracle_expected` + `divergence`.
  No existing vector changed (generator: `350 cases: 0 written, 350 unchanged`).
- Docs: `findings/decision-freeform.md` (new), `ESCALATION.md` E44 (appended),
  `spec/KNOWN_GAPS.md` (DEC-FF-01 row), `docs/PROJECT.md` (vector counts, open work),
  `design/classify-freeform.md` (new), this file.

## Evidence (tested)

Test first, on the base code (ad3bda0 `eval.rs` with the new test file):
`cargo +1.96.0-x86_64-pc-windows-gnu test --locked -p dos-decision --test freeform_input`
exit 101:
```
test result: FAILED. 3 passed; 6 failed; 0 ignored; 0 measured; 0 filtered out
---- balanced_does_not_allow_drop_table_through_a_read_named_tool stdout ----
assertion `left == right` failed: Match { decision: Allow, purpose: "profile:balanced:read", reason:
"balanced profile allows read-only tools", redact: [], source: Profile }
---- pdp_defers_drop_table_and_honours_an_approval stdout ----
assertion `left == right` failed: AuthorityResult { verdict: Allow, reason: "balanced profile allows read-only tools" }
```
(the 3 that pass on the base pin what must NOT change: plain reads, scope, classify_tool).

After the fix, `cargo +1.96.0-x86_64-pc-windows-gnu test --locked -p dos-decision` exit 0:
```
unit 17 passed; freeform_input 9 passed; perf_paths 4 passed; policy_vectors 1 passed (350 vectors);
redteam_decision 6 passed; redteam_decision_fixes 4 passed
```
`cargo +1.96.0-x86_64-pc-windows-gnu fmt -p dos-decision -- --check` exit 0.
`cargo +1.96.0-x86_64-pc-windows-gnu clippy --locked -p dos-decision --all-targets --no-deps -- -D warnings`
exit 0 (no `-A` needed).
`python -B -I conformance/gen/policy_from_oracle.py` exit 0: `350 cases: 0 written, 350 unchanged`.
Generator self-checks: removing `evaluate-freeform-drop-table` from `DIVERGE` returns 1
("the Rust spec differs from the oracle but the case is not a divergence"); adding a control to
`DIVERGE` returns 1 ("marked as divergence but Rust expects the oracle answer").

Conformance runner, Rust adapter (`cargo build --locked -p dos-conformance -p dos-core-adapter
--bins`, then `dos-conformance --adapter .../dos-core-adapter.exe --vectors conformance/vectors
--area policy --require policy`) exit 0:
```
summary: 350 cases (ok 350, FAIL 0, unsupported 0, MISSING 0, MALFORMED 0, TIMEOUT 0, superseded 0), extra lines 0
result: PASS
```
The oracle adapter lists `policy` as `unsupported_ok`, so `oracle_expected` of the new vectors
is checked only by the generator (which runs the frozen oracle), not by the runner.

## Mutation (by hand; cargo-mutants is not installed)

Script: each mutant edits `eval.rs`, runs `cargo test -q -p dos-decision --test freeform_input
--test policy_vectors`, then restores the file. 16 logic mutants (drop the balanced guard, drop
the read guard, never look at args, Ask->Allow, Ask->Deny, purpose changed, source changed, no
descent into values, no arrays, first member only, no digit strip, no infix, infix for every
token, raw key instead of tokens, reason without token, top level only) and one mutant per list
token (21). First run: all logic mutants killed; `sql` in the token list survived as an
EQUIVALENT mutant (the `sql` infix covers it), so `sql` was removed from the list (behaviour
and vectors unchanged). Final run on 698f2bc's code: 37 of 37 killed (exit 101 each). Six of
them (M12, `command`, `commands`, `script`, `exec`, `code`) were first labelled "compile
error" by the script (a transient build failure on this machine, not inspected); re-run alone
they were killed by named tests, e.g. `T-code token removed : KILLED by
every_freeform_token_asks,key_spellings_are_normalised`. Script:
`C:\Users\admin\AppData\Local\Temp\claude\s\549396821701\scratchpad\mutants.ps1` (scratch, not
committed).

## Checklist items

- Five inputs most likely to break it (all in tests): `SQLQuery` (one token), a key nested in
  an array of objects, a duplicate key with a `null` second value, `hint:readOnly` with an
  unknown name, a 100k-deep value (no recursion in the walk).
- Three ways it could cause an incident in six months: (1) a database tool with an unlisted
  key (`q`, `filter`) is still allowed: residual gap, recorded in the finding and KNOWN_GAPS;
  (2) users flooded with asks for `search {query}` turn on `open` profile: owner question in
  E44, an allow rule per tool is the remedy; (3) a future refactor moves the step after the
  profile match or into `classify_tool` and changes the purpose: pinned by tests (purpose,
  source, reason) and 37 hand mutants.
- Platforms: pure function on in-memory values, no paths, processes or locks.

## Not done / assumed / unknown

- Not proved: no Lean model of the profile fallback; the 10-point bar is not met for this layer
  (tests, vectors and hand mutants only).
- Not run: a `dos-gateway` test of `PolicyEngine::decide` returning `Ask` with an approval id
  for this call (it calls the same `evaluate`; not built here because of disk space).
- Not run: the full workspace and CI. macOS/Linux not run (the change is pure, no paths/IO).
- Residual gap: free-form input under unlisted keys (`q`, `input`, `filter`, positional arrays),
  see the finding.
- No `status.json` / `evidence/` directory: this repo records evidence in `status/<task>.md`.
