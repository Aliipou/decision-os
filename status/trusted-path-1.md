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
