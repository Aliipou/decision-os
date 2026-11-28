# dos-decision red-team fixes (RT-DEC-01, 03, 04)

Approved in ESCALATION.md E11. Deliberate divergences from the oracle.

## Changes
- RT-DEC-01: `src/toml10.rs`, a pre-validation scan called from `parse_policy`. It rejects the `\x` and `\e` escapes, newlines and trailing commas in inline tables, times without seconds, and non-ASCII outside strings and comments. It only rejects.
- RT-DEC-03: `arg_matches` in `src/eval.rs`. For a DENY rule only, an array or object argument also matches when any string leaf inside it matches. Allow and ask rules keep the oracle behaviour, so a wrapped value never newly satisfies an allow.
- RT-DEC-04: `learned_key` percent-escapes `%` and `|` in each field. Fields without those characters give the old `client|server|tool` key, so old `learned.json` entries still match. An old entry whose field contained `%` or `|` no longer matches (the call asks again).
- dos-cli `learned.rs` calls `learned_key("*", server, tool)` for write and read; it needs no change (dos-cli tests: 13 passed). There is no dos-ui crate in this tree.

## Evidence
`cargo +stable-x86_64-pc-windows-gnu test --offline -p dos-decision`:
```
test result: ok. 17 passed (unit)
test result: ok. 1 passed (policy_vectors, 331 vectors)
test result: ok. 6 passed (redteam_decision: rt_dec_01, 01b, 02, 02b, 03, 04)
test result: ok. 4 passed (redteam_decision_fixes, new)
```
`cargo ... test --offline -p dos-cli`: `test result: ok. 13 passed`.
fmt `--check`: clean. clippy `--all-targets --no-deps -- -D warnings -A clippy::chunks_exact_to_as_chunks -A clippy::collapsible_if`: clean.
Without `-A clippy::collapsible_if`, local (newer) clippy flags existing code at `src/glob.rs:139`, which this change did not touch.

## Not done
- No existing vector conflicts, so no new vector file was added. No vector covers these divergences yet.
- Time and non-ASCII checks are conservative scans, not a full TOML lexer.
