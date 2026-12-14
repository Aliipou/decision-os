# Status: trusted-path-1

Branch `task/trusted-path-1`, draft PR https://github.com/Aliipou/decision-os/pull/17 (base
`rust/integrate`). Design: `design/trusted-path-1.md` (updated), parent `design/trusted-path.md`.

## Where the previous implementer stopped

The branch had 3 commits (design, `dos-kernel` ActionBuilder + `Kernel::decide`, `dos-exec`
Mediator seam) and 9 uncommitted files. `trusted.rs` and `model.rs` were written but `model.rs`
was not in the module tree and `dos-llm` was not a dependency (it never compiled). `TrustedPath`
took the authority verdict as a parameter and the mediator hard-coded `Allow`
(`INTERIM_POLICY_AUTHORITY`), so nothing stopped a caller from passing "allowed". The diff also
edited the existing `crates/dos-gateway/tests/wire.rs` (forbidden): reverted with
`git checkout -- crates/dos-gateway/tests/wire.rs`.

## What changed

- `dos-kernel`: `Minter` (`src/minter.rs`) owns the `Kernel` and a `PolicySource`. `mint`
  builds the action, asks the policy about the exact payload it signs (plus hints and the
  approval id), composes with the evaluators and signs only ALLOW. No parameter carries an
  authority verdict. Policy `Err` -> `MintError::NoPolicyDecision` (`no_policy_decision`).
- `dos-exec`: `Mediator::mediate_approved` (default calls `mediate`); `Proxy::release` passes
  the approval id of an approved Ask.
- `dos-gateway`:
  - `engine.rs`: observe mode no longer turns DENY or ASK into ALLOW in `decide` or
    `static_decision`, and no longer disables `hide_denied_tools`.
  - `trusted.rs`: `TrustedPath` holds a `Minter<EnginePolicy>` (the `PolicyEngine`), the sqlite
    spent store `kernel/spent.sqlite` (or any `SpentStore` via `open_with_spent_store`), and
    `PepSink`. API: `propose(target, args, hints, approval)`, `execute(ticket, effect)`,
    `submit`. The ticket carries the authority and evaluators it was minted under.
  - `PepSink`: `dos-pep`'s intent entry has `kid`, which `dos_audit::FileSink` reserves and
    refuses, so every PEP intent was `audit_unavailable`. Written as `decision_kid`.
  - `model.rs`: `TrustedGate` only proposes (`TrustedPath::submit`); `ModelProxy` relay.
  - `lib.rs`: `GatePath` (default `Legacy`, see ESCALATION E33), `build_proxy_with`,
    `build_model_proxy`; the engine is built once and shared with the minter.
- `dos-cli`: `model-proxy --upstream http://.. [--home] [--client] [--port]`;
  `mcp-proxy --path legacy|trusted`.
- `ESCALATION.md` E33: flipping the MCP default to trusted needs edits to existing tests;
  renaming `kid` in dos-pep.

## Tests first (seen failing before the code)

New files: `crates/dos-kernel/tests/minter.rs`, `crates/dos-gateway/tests/trusted.rs`,
`trusted_wire.rs`, `model_proxy.rs`, `crates/dos-exec/tests/mediator_approval.rs`,
`crates/dos-cli/tests/model_proxy_cli.rs`.

Red before implementation:

```
> cargo test -p dos-kernel --test minter
error[E0432]: unresolved imports `dos_kernel::MintError`, `dos_kernel::Minter`, `dos_kernel::PolicySource`
> cargo test -p dos-exec --test mediator_approval -p dos-gateway --test trusted ...
error[E0407]: method `mediate_approved` is not a member of trait `Mediator`
```

Then, with the code in place, the PEP path failed for a real reason (found the `kid` bug):

```
DEBUG-PEP Refusal { code: AuditUnavailable, audit: Err(Unavailable) }
test an_unavailable_spent_store_refuses_and_nothing_runs ... FAILED
  left: "audit_unavailable"
 right: "spent_store_unavailable"
```

Required cases and where they are:

| Case | Test |
|---|---|
| Minter refuses without a valid policy decision | `minter.rs::minter_refuses_without_a_valid_policy_decision`, `a_bad_proposal_never_reaches_the_policy`; `trusted.rs::minter_refuses_without_a_policy_allow`, `minter_refuses_when_the_policy_cannot_answer` |
| Observe mode never executes a Deny/Ask | `trusted.rs::observe_mode_never_executes_a_deny_or_an_ask`; `trusted_wire.rs::observe_mode_never_forwards_a_denied_or_asked_call_on_either_path`; `model_proxy.rs::the_gate_delivers_allowed_calls_and_removes_denied_ones_even_in_observe_mode` |
| Double spend across restart refused | `trusted.rs::double_spend_across_restart_is_refused` (re-executes the test binary as 2 more processes) |
| Unavailable spent store refuses | `trusted.rs::an_unavailable_spent_store_refuses_and_nothing_runs`; `trusted_wire.rs::an_unusable_spent_store_starts_no_trusted_proxy` |

## Evidence

Definition-of-done gate at commit 89b638a (D: had 8.47 GB free, target dir
`D:\dos-target-shared\gate-trusted-path-impl`):

```
> powershell -NoProfile -ExecutionPolicy Bypass -File C:\Users\admin\.claude\hooks\dos-gate.ps1 -RepoPath C:\Users\admin\dos-wt\trusted-path-impl
GATE EXIT: 0
```

Final gate run at 98f1366 (the last code-bearing state; later commits touch only `status/`):

```
98f1366
GATE EXIT: 0
```

The gate run at f87d8cb before it failed only on the pre-existing flake (see Open risks):

```
test rt_fail_one_approval_releases_one_call ... FAILED
assertion failed: dos_ui::approvals::resolve(&dir, id, true).is_some()
GATE EXIT: 2
```

The three new gateway test files, 4 runs in a row:

```
test result: ok. 3 passed; 0 failed; ...   (model_proxy)
test result: ok. 10 passed; 0 failed; ...  (trusted)
test result: ok. 4 passed; 0 failed; ...   (trusted_wire)
(x4, all ok)
```

Full run of the changed crates before the last fixes (excerpt, all green except the flaky test
below): `dos-cli` e2e 16 passed, `model_proxy_cli` 3 passed, `dos-exec` proxy 26 passed,
`mediator` 1, `mediator_approval` 1, `dos-gateway` fixes 4, `model_proxy` 3.

Clippy (gate flags, `-D warnings`) on dos-kernel, dos-exec, dos-gateway, dos-cli: `CLIPPY EXIT: 0`.
`cargo fmt --all --check`: `FMT EXIT: 0`.

## Not done

- MCP default is still `legacy` (E33). `model-proxy` is trusted-only.
- Owner anchor / capability chains, revocation backend, consent records (later plan PRs).
  Authority is still the local policy's answer, now asked by the minter itself.
- `model-proxy`: plain HTTP upstream only, one request per connection, whole response
  buffered. No CLI end-to-end against a live upstream (the gateway test `model_proxy.rs` does
  one through TCP).
- `Kernel::decide` is still `pub` (its committed proptests call it); the gateway reaches the
  kernel only through the `Minter`.
- No red-team or verifier round yet.

## Open risks

- `redteam_gateway::rt_fail_one_approval_releases_one_call` (existing test, code unchanged on
  this branch: `git diff origin/rust/integrate -- crates/dos-gateway/src/approvals.rs crates/dos-ui`
  is empty) is a timing flake: `assertion failed: dos_ui::approvals::resolve(&dir, id,
  true).is_some()` at `redteam_gateway.rs:109`. The test sleeps 300 ms and expects both waiter
  threads to have written their pending record by then; the waiter also treats a momentarily
  unreadable record as gone. Same conditions, 8 sequential runs each:

  ```
  origin/rust/integrate (7c82417, clean worktree):  1 FAILED, 7 ok   (same assertion, line 109)
  task/trusted-path-1 (f87d8cb):                    1 FAILED, 7 ok
  ```

  Earlier branch runs overlapped other builds and failed more often (5 of 11). One gate run on
  f87d8cb failed only on this test; see the final gate run below.
- `PepSink` renames a field the PEP writes; a verifier of PEP entries must read
  `decision_kid`.
- Observe mode now enforces. A user who relied on observe to run everything will see refusals
  (the reason text says observe does not lift it).

## Red-team round 1 fixes (review/rt-tp1, 37d51c3)

The red-team's tests, run unchanged from `origin/review/rt-tp1` against the pre-fix code
(src stashed), Windows gnu 1.96.0:

```
test rt_tp1_01_an_approval_id_nobody_issued_does_not_release_an_ask ... FAILED
test rt_tp1_02_an_approval_id_is_single_use ... FAILED
test rt_tp1_03_an_approved_call_with_a_float_argument_is_not_refused ... FAILED
test result: FAILED. 0 passed; 3 failed
test rt_tp1_04_a_variant_of_the_completions_path_is_still_gated ... FAILED
test result: FAILED. 0 passed; 1 failed
```

Fixes:
- RT-TP1-01 (forged approval id): the id's form proves nothing. `EnginePolicy` asks the engine
  without the id first; only a DEFER with an id that has an `approved` record in the gateway's
  own approval store (`ApprovalLedger`: same server and tool, younger than the ask timeout plus
  60 s) is asked again with the id. Without an approval store no id lifts an Ask. The model
  proposes; only a human-resolved record can permit.
- RT-TP1-02 (reuse): the id is spent once, atomically, in the persistent spent store
  (`approval:<id>`, kept 25 h) after the mint and before the ticket leaves; a second use is
  `approval_spent`, a store error is `Indeterminate`. The record is then removed. On the
  trusted path `FileApprovals` keeps an approved record for the minter.
- RT-TP1-03 (float argument): the id binds `call_fingerprint`, SHA-256 of the JCS of
  `{client, server, tool, args}` with args round-tripped through strict I-JSON, the same
  function for issue and check. Arguments that are not exact I-JSON cannot be bound: Deny.
  The test was adapted by the implementer: it now records the human approval its comment
  describes (store + `resolve(.., true)`); the assertion is unchanged.
- RT-TP1-04 (model route): `normalise_route` (percent-decode, lowercase, drop `;params` and
  empty segments, refuse dot segments, controls, non-ASCII, backslash). A route that is not a
  known model API shape is refused (`404`, never forwarded); the upstream gets the normalised
  path. Every 2xx body is gated, not only `200`.
- Spent store: expired entries are purged (10 min margin) at open and every 1024 proposals.

New permanent tests: `redteam_tp1_approval.rs` (3), `redteam_tp1_model_route.rs` (1),
`tp1_fixes.rs` (8). After the fix, `cargo test -p dos-gateway -p dos-kernel -p dos-ui
--no-fail-fast`: every binary `ok` (redteam_tp1_approval 3, redteam_tp1_model_route 1,
tp1_fixes 8, trusted 10, trusted_wire 4, wire 8, redteam_gateway 7, kernel 9, minter 4,
dos-ui server 21). `cargo clippy -p dos-gateway -p dos-kernel -p dos-ui --all-targets -- -D
warnings` clean.

CI `test (windows-latest)` failed on 2026-12-06 in `dos-audit` `killnine` round 0, not in a
crate this branch touches: a kill after the first log entry but before the first anchor
publish leaves a non-empty log with no anchor, which `FileSink` refuses by design. Fixed by
`task/e10-audit` (write-ahead `<log>.pending`); the same test passes on later runs of the same
base.

Still open: no verifier round on these fixes yet; approval records are unsigned files, so
anyone who can write `<home>/approvals` can approve (same trust as the legacy path).

### The approval-timing flake (open risk above), fixed

`rt_fail_one_approval_releases_one_call` failed once more in this round (same assertion,
`redteam_gateway.rs:109`). Cause: on Windows a record file can be held for a moment by another
process (a virus scanner, a concurrent reader), so `write_atomic`'s rename failed with a
sharing error and `write_pending` returned an error (the wait became `Unavailable` and left no
record), or the waiter read nothing and treated the record as gone. Fixes: `dos-ui` retries a
rename that fails with a sharing error for up to 2 s and uses one temp name per write; the
waiter stops on a missing record only when the file is really gone (`NotFound`) and otherwise
keeps polling until the deadline (only `approved` ever releases a call). After the fix, 12
sequential runs of the test binary: 12 `ok`. Full suites and clippy as above: all `ok`, clean.
