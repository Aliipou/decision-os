# Status: fix/classify-freeform (DEC-FF-01)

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
