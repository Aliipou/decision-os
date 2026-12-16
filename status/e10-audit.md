# status/e10-audit

Task: ESCALATION.md E10 (owner decisions E-A1, E-A2, E-A3 of 2026-12-02). Design: `design/e10-audit.md`.
Branch `task/e10-audit`. An earlier agent died mid-task; its uncommitted work (anchor.rs, sink.rs, config, remote, tlog, import, tests) was continued, not restarted.

## What changed
- `dos-audit`: `AnchorSink` trait (`Anchor` alias kept); `FileAnchor` (dev only, warns once), `RemoteAnchor` (feature `remote-anchor`, default on), `TlogAnchor` + `TlogClient` (mock tested), `MirroredAnchor`; `AnchorConfig` (`DOS_AUDIT_MODE`, `DOS_AUDIT_ANCHOR_URL`, ...) used by `FileSink::open`; production refuses file-only. Lock path from the canonical path, `same-file` identity check, hard-link count above 1 refuses every append and torn-tail repair (std `nlink` on Unix, `winapi-util` on Windows, no `unsafe`). Import manifest + `migrate_oracle_log`. CLI `verify`: `--anchor-url`, `--log-id`, `--import-manifest`; `--python-compat` without a trust root exits 2.
- `dos-cli`: `audit migrate <oracle-log> --key-file <f> --out <new>`; `proxy` and `mcp-proxy` check the anchor configuration first (exit 2).
- Fixes to the earlier WIP: a mangled line-continuation in the dev warning and a literal newline inside `b"\n"` in `anchor.rs`.
- Dependencies added: `same-file =1.0.6` (Unlicense OR MIT), `winapi-util 0.1` on Windows only (already inside same-file). Both are in the cargo-deny allow list.

## Tests
- Previously ignored `h04`, `a02b`, `a03b` (now run against an external anchor served by a local test server; their `is_err` assertions are unchanged, one extra assertion each), `h07` (original body, only the `#[ignore]` removed and comment changed; passes because every append through a hard-linked log is refused) and `a04` (the `let _ = o;` placeholder became the E-A3 assertion) all pass. New: `h04_file_only_limit_is_documented`, `h07b_*`, 13 tests in `anchor_sinks.rs`, 4 in `dos-cli/tests/e10_audit.rs`, one unit test in `remote.rs`.
- Test-first evidence: with the CLI not yet implemented, `a03b` and `a04` failed in the first run (the rest of redteam2 and the new anchor tests passed against the WIP library); the dos-cli `e10_audit` tests were written before `audit migrate` existed and passed 4 of 4 only after it was added. h07 was not re-run in its ignored form, so its "see it fail" rests on the original finding.
- Deliberate design change from the WIP: hard-link refusal happens on write, not at open, so the original `h07` body (which opens both names with `unwrap`) can pass unedited.

## Results (Windows, gnu toolchain 1.96.0, `cargo test -j 2 -p dos-audit -p dos-cli -p dos-gateway -p dos-ui --offline`)
```
dos-audit unit            1 passed
adversarial              10 passed
anchor_sinks             13 passed
audit                    21 passed
interop                   4 passed
killnine                  3 passed
randombytes               2 passed
redteam                  11 passed
redteam2                 37 passed; 0 failed; 0 ignored
dos-cli e10_audit         4 passed
dos-cli e2e              16 passed
dos-gateway              2 + 4 + 7 + 8 passed
dos-ui                   4 + 21 passed
doc tests (dos-cli, dos-ui, dos-gateway) 0 tests, ok
```
A first doctest run of dos-cli failed with E0463 (can't find crate) while other agents were building in the shared target dir; rerun alone it passed.
`cargo fmt --all`: clean. `cargo clippy -p dos-audit -p dos-cli -p dos-gateway -p dos-ui --all-targets --no-deps --offline -- -D warnings`: exit 0.
Workspace-wide `clippy --workspace` fails in `dos-authority` tests (`common::Keys: TrustAnchors` not satisfied). That crate is untouched by this branch; it needs the owner's attention on `rust/integrate`.

## Not done / open risks
- No TLS client (plain HTTP to loopback, or a TLS sidecar); no real transparency-log client; the remote store must itself refuse lower seqs.
- The Python gateway still uses the file anchor and its own lock; only Rust writers honour production mode.
- Full workspace test run not repeated (disk and shared target); `formal/README.md` unchanged, no model changed.
## Red-team round 1 fixes (E10-RT1 S1, E10-RT2 S2), 2026-12-06
- E10-RT1: `dos-audit verify` / `decision-os audit verify` with no anchor found (no `<log>.anchor`, `--anchor-file`, `--anchor-url`/env, `--import-manifest`) now exits 1 with a message naming `--no-anchor`; `--no-anchor` is the explicit opt-out (chain and signatures only). Help text, crate docs and README say so.
- E10-RT2: a failed publish no longer risks a permanent lockout. The entry is still taken out of the log (existing contract, tests h06a/h06b/mirror unchanged) but first saved, synced, to `<log>.pending`. Before each append the sink reconciles: anchor == head continues; log ahead is verified strictly and its head re-published; anchor exactly one ahead restores the pending entry only if it is the anchored entry (seq, prev_hash, entry_hash, own-key signature); anything else is refused as truncation. Reasoning and residuals: `design/e10-audit.md`, "A publish whose outcome is unknown". Deviation from the suggested "keep the entry" approach: it would break the existing "Err means no entry" tests, which may not be edited.
- Tests: `crates/dos-audit/tests/redteam_e10_audit.rs` (red-team repros, copied unchanged; both failed before the fix, output below), `crates/dos-audit/tests/e10_rt_fixes.rs` (9), `crates/dos-cli/tests/e10_rt1_no_anchor.rs` (1). The 9 new fix tests were written with the fix and not run against the old code; the red-team repros are the seen-failing evidence.
- Gate fix: the first E10 commit had edited `crates/dos-audit/tests/redteam2.rs` (un-ignored h04/h07/a02b/a03b, changed a04), which the definition-of-done gate forbids. `redteam2.rs` is restored byte for byte to `rust/integrate`; the E10 versions of h04, h04_file_only_limit_is_documented, h07, h07b, a02b, a03b, a04 now live unchanged in substance in the new `crates/dos-audit/tests/redteam2_e10.rs`.

Red-team repros before the fix:
```
test e10_rt2_ambiguous_publish_failure_locks_the_log_out ... FAILED
test e10_rt1_truncate_and_delete_anchor_is_accepted_by_cli ... FAILED
panicked at crates\dos-audit\tests\redteam_e10_audit.rs:96:5:
after one transient publish error the log refuses every append (anchor ahead of log)
panicked at crates\dos-audit\tests\redteam_e10_audit.rs:46:5:
assertion `left != right` failed: truncated log with its anchor deleted verified OK: ok entries=1 head=0:eae8205c...
test result: FAILED. 0 passed; 2 failed
```
After (`cargo test -j 1 --offline -p dos-audit --test redteam_e10_audit --test e10_rt_fixes`, then `--test redteam2_e10 --test redteam2`):
```
e10_rt_fixes:        test result: ok. 9 passed; 0 failed; 0 ignored
redteam_e10_audit:   test result: ok. 2 passed; 0 failed; 0 ignored
redteam2_e10:        test result: ok. 7 passed; 0 failed; 0 ignored
redteam2 (restored): test result: ok. 31 passed; 0 failed; 4 ignored
```
Definition-of-done gate (`powershell -NoProfile -ExecutionPolicy Bypass -File C:\Users\admin\.claude\hooks\dos-gate.ps1 -RepoPath C:\Users\admin\dos-wt\e10-audit`, after commit 808d096; the gate prints nothing on success):
```
EXIT=0
```
Earlier gate runs failed for reasons outside the code: the redteam2.rs edit (fixed above), and "No space left on device" on D: (disk freed, re-run).

## Red-team round 2 fixes (R2-1 S1, R2-2 S2), 2026-12-06
- R2-1: a failed publish now always takes the entry out of the log and returns Err, even when `<log>.pending` cannot be saved (fail closed).
- R2-2: nothing is written, truncated or followed through `<log>.pending`. An existing entry is removed only if the name is not a link and its handle (opened with `FILE_FLAG_OPEN_REPARSE_POINT` on Windows) is a regular single-link file that is the same file as the name; a directory, symlink, junction or hard link is refused and left alone. The new file uses `create_new` and is checked on its handle. Reading (size-capped) and removal apply the same checks. Design: `design/e10-audit.md`, including the residual (something planted there plus a stored-but-failed publish leaves a refusal that needs an operator).
- Tests: `crates/dos-audit/tests/redteam_e10_r2_pending.rs` (repros, copied unchanged), `crates/dos-audit/tests/e10_r2_pending_fixes.rs` (6). On this account the symlink test skips (`skipped: this account cannot create symlinks (A required privilege is not held by the client. (os error 1314))`); the junction, directory and hard-link variants ran.

Repros before the fix:
```
test planted_pending_directory_makes_a_failed_append_leave_the_entry_in_the_log ... FAILED
test planted_pending_hardlink_lets_a_failed_publish_overwrite_another_file ... FAILED
assertion `left == right` failed: append returned Err but the signed entry is in the log  left: 2 right: 1
assertion `left == right` failed: an unrelated file was truncated and overwritten through .pending
test result: FAILED. 0 passed; 2 failed
```
After (`cargo test -j 1 --offline -p dos-audit --test redteam_e10_r2_pending --test e10_r2_pending_fixes --test e10_rt_fixes --test redteam_e10_audit`):
```
e10_r2_pending_fixes:   test result: ok. 6 passed; 0 failed; 0 ignored
e10_rt_fixes:           test result: ok. 9 passed; 0 failed; 0 ignored
redteam_e10_audit:      test result: ok. 2 passed; 0 failed; 0 ignored
redteam_e10_r2_pending: test result: ok. 2 passed; 0 failed; 0 ignored
```
Gate (`dos-gate.ps1 -RepoPath C:\Users\admin\dos-wt\e10-audit`, `CARGO_TARGET_DIR=D:\dos-target-shared\rt-e10`, after commit d4b2d27; silent on success):
```
EXIT=0
```
