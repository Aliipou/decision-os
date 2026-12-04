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