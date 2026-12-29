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
  - `PepSink`: forwards to `dos_audit::FileSink` unchanged. (It used to rename the PEP's `kid`;
    since DOS-TR-1 / PR #44 `dos-pep` writes `decision_kid` itself.)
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
- Red-team round 1 done (section below); verifier round 1 asked for changes (round 2 below).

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
- A verifier of PEP intent entries must read `decision_kid` (written by `dos-pep` since
  DOS-TR-1; `PepSink` no longer rewrites entries).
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

Still open after round 1: approval records are unsigned files, so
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

## Verifier round 1 CHANGES, round-2 fixes (2026-12-22)

Worktree `D:\dos-wt\tp17`, base head 086533d, Windows gnu 1.96.0.

- **S1-1 (security).** `origin/rust/integrate` (consent v2, #35) merged in (cfe3efe;
  conflicts in `crates/dos-gateway/src/lib.rs` and `ESCALATION.md`, both appended, integrate
  first). The merged `build` gave the minter the bare `PolicyEngine`. Fix (separate commit):
  on `GatePath::Trusted` and in the model proxy the minter asks `ConsentEngine(policy)`; the
  MCP proxy's pre-check on that path asks the policy alone, so the use is spent once, at the
  minter. New API: `build_proxy_with_consent_on`, `build_model_proxy_with_consent`.
  Red first (tests committed with the PR's wiring):
  ```
  test tp_consent_01_a_model_tool_call_needing_consent_is_not_signed_without_a_consent_record ... FAILED
  test tp_consent_02_the_same_call_is_signed_once_with_a_valid_consent ... FAILED
  test tp_consent_03_mcp_trusted_path_without_consent_never_forwards_or_signs ... ok
  test tp_consent_04_mcp_trusted_path_spends_a_one_use_consent_exactly_once ... ok
  test result: FAILED. 2 passed; 2 failed
  ```
  After the fix: `tp_consent` 4 passed (01 refused with no signed intent; 02 signed with a
  valid consent, and the one-use consent refuses the second call).
- **S3-2 (a) kernel.key ACL.** Windows: created with an owner-only DACL wherever the home
  is (temp file; new protected DACL with one full-control entry for the current user via
  PowerShell `SetAccessControl`; read back with `icacls /save`, must be exactly
  `D:P..(A;;FA;;;<SID>)`; then the seed, then hard link); no DACL, no key. At every load the
  DACL is re-checked and a key that is not owner-only is refused. Doc corrected
  (`design/trusted-path-1.md`). The first version (`icacls /inheritance:r /grant:r`) passed
  locally but failed on CI, which is why it was replaced:
  ```
  test (windows-latest), run 51049894983:
  tp_key_acl_01_the_kernel_key_is_owner_only_and_not_inherited ... FAILED
  ["NT AUTHORITY\SYSTEM:(F)", "BUILTIN\Administrators:(F)", "runnervm8z2it\runneradmin:(F)"]
  ```
  (where nothing is inheritable, a new file gets SYSTEM and Administrators from the creator's
  default DACL as explicit entries, which `/inheritance:r` does not remove). Tests:
  `tp_key_acl_01`, `tp_key_acl_r2_01` (SDDL check, all platforms), `tp_key_acl_r2_02` (the
  CI condition reproduced: parent with nothing inheritable), `tp_key_acl_r2_03` (a widened
  key is refused at load; the untouched key loads).
  A second CI run (51093121587, windows-latest) then refused every new key:
  ```
  ... kernel.key.2468.acl.tmp is not owner-only after restricting it (D:PAI(A;;FA;;;LA))
  test model_proxy_end_to_end_removes_a_denied_tool_call ... FAILED
  ```
  The runner's user is the local built-in Administrator, which SDDL writes as the alias `LA`.
  `owner_only_sddl` now accepts `LA` only for a `S-1-5-21-x-y-z-500` SID
  (`tp_key_acl_r3_01`, 2 accepted and 9 rejected cases). Residual: the alias hides the
  machine part, so a domain RID-500 account would accept an `LA` entry (the local
  Administrator). The key code never writes such an entry; only tampering could.
  A third CI run (51101816479) passed the key assertions but failed `tp_key_acl_01`'s own
  non-vacuity premise ("a plain file in the same dir has inherited `(I)` entries"): on the
  runner nothing is inheritable, so a plain file gets explicit SYSTEM and Administrators.
  That check, in a test added this round (1cc154e), now asserts what holds in both places: a
  plain file is not owner-only (caaf501). The key assertions are unchanged.
- **(b)** The stale "No red-team or verifier round yet" line is corrected.
- **(c)** No Kani harness for mint exists; `design/trusted-path.md` now names the proptest
  `never_signs_a_non_permitting_result` and says the harness is open work.
- **(d) Context binding.** Decisions sign `context_digest` over the hints
  (`dos_core::fingerprint::context_digest`, absent when there are none, so no existing
  decision bytes or vector change: `no_hints_signs_the_same_bytes_as_decide`). The PEP
  refuses other hints with `context_mismatch` (row 14a, before the spend). Tests:
  `tp_context_01`, `tp_context_02`, `dos-kernel/tests/context.rs` (3, one proptest over hint
  multisets). No conformance vector was edited.
- **S3-1 (rt_tp1_03).** Left unchanged. The owner accepted the test as changed (same assertion,
  approval step documented) on 2026-12-22.

Gates on the merged result (b6a348b, before this doc commit):
```
cargo test -p dos-kernel -p dos-pep -p dos-core -p dos-gateway --no-fail-fast   TEST EXIT: 0
cargo clippy (same crates) --all-targets -- -D warnings                          CLIPPY EXIT: 0
cargo fmt --all --check                                                          FMT EXIT: 0
pytest tests/docs   (27 passed)                                                  PYTEST EXIT: 0
scripts/check-protected.sh   (protected paths: unchanged)                        PROTECTED EXIT: 0
```

### NOT covered (round 2)

- The Windows DACL check needs `powershell.exe`, `icacls.exe` and `whoami.exe` in
  `%SystemRoot%\System32` (fails closed without them) and runs them at every key load. An
  owner-only DACL does not stop an administrator or a process of the same user (mode A).
  The Windows tests run only on Windows (`cfg(windows)`).
- The MCP proxy pre-check on the trusted path does not run the consent gate, so its own
  `ALLOW` entry can precede a minter refusal for missing consent (the call is refused and
  audited as `refused`). A consent-required call whose policy answer is Ask still prompts a
  human before the minter refuses it for missing consent.
- A consent use is spent at the minter's decide, before the PEP runs: if the PEP then refuses
  (store or audit failure), the consent is burned (the fail-closed order of `design/consent.md`).
- No Kani harness for mint (proptest only).
- `context_digest` binds hints only; purpose and labels are bound by the fingerprint, and the
  gateway still proposes with an empty purpose and no labels.

## Verifier round 2 (rt/tp17-r2, 6583ceb): CHANGES on S3 only, fixes (2026-12-23)

S1-1, the context digest and the scope checks were clean. The verifier's probes were added
unchanged (cherry-pick of 6583ceb; sha256 `C3BDA9C6E56F8D69F01B8553EE326E9AF9CC8D098FBAB11E4F1125A71FB6256A`)
and failed first:
```
test rv17_r2_01_well_known_service_account_aliases_are_the_owner ... FAILED
  D:PAI(A;;FA;;;SY) is owner-only for S-1-5-18 but was refused
test rv17_r2_02_concurrent_loads_of_an_owner_only_key_all_succeed ... FAILED
  concurrent loads failed: ["cannot read the saved ACL: ... (os error 2)", ... 7 of 8]
test result: FAILED. 0 passed; 2 failed
```
- R2-1 (aliases): the key check no longer reads SDDL. It reads the descriptor as full SIDs
  (owner, protected flag, every entry) and compares SIDs (`owner_only_report`). The SDDL
  helper kept for diagnostics resolves every fixed well-known alias to its SID and `LA`/`LG`
  to `<this machine's SID>-500/-501` (machine SID from the OS's own `LA` resolution);
  domain-relative or unknown aliases match nothing (`sddl_sid`, `owner_only_sddl_in`).
- R2-2 (concurrency, TOCTOU): no temporary file in the check (stdout only); the creation temp
  file has a random name and is created exclusively.
- Hardening: the key's owner must be the current user (set at creation when it differs);
  `LA` compares the machine prefix; `SystemRoot` must be absolute and is documented as
  trusted (no `GetSystemDirectoryW` without `unsafe`).
- My own round-2 test `tp_key_acl_r3_01` was rewritten: it asserted that `LA` matches any
  `-500` SID, the weakness the verifier named; it now checks the machine prefix. New:
  `tp_key_acl_r4_01..03` (report check with 15 refused cases, alias table, owner of a created
  key; a plain file fails the same check).
After: `rv17_r2_acl` 2 passed; `tp_key_acl*` 8 passed.

NOT covered: the check costs one PowerShell start (about 0.5 s) per key load; it trusts
`SystemRoot`; owner-only does not stop an administrator or another process of the same user
(mode A).
