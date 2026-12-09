# Status: exec-wire

Branch `task/exec-wire`. Design: `design/exec-wire.md`.

## What changed

- New crate `crates/dos-gateway`: `PolicyEngine` and `FileApprovals` moved (git mv) from `dos-cli`,
  plus `GatewaySettings`, `load_policy`, `build_proxy`. `dos-exec` gained no dependency; `dos-cli`
  now only parses arguments and calls `dos-gateway`.
- Fail closed: `PolicyEngine::fail_closed`, `from_loaded`, `from_policy_text`. A policy that cannot
  be loaded denies every call, `resources/read` and tool listing (reason `policy error (fail-closed)`).
- Tests first: before the fix `an_unparseable_policy_denies_everything` and
  `an_unreadable_policy_denies_everything` failed (calls were forwarded under the default policy).
- Tests: `crates/dos-gateway/tests/wire.rs` (8, end to end) and 2 unit tests in `engine.rs`.

## Evidence

Command: `cargo +stable-x86_64-pc-windows-gnu test --offline -j 2 -p dos-gateway -p dos-exec -p dos-cli`

```
dos-cli tests/e2e:       test result: ok. 16 passed; 0 failed
dos-exec unittests:      test result: ok. 5 passed; 0 failed
dos-exec tests/core_audit: test result: ok. 3 passed; 0 failed
dos-exec tests/proxy:    test result: ok. 22 passed; 0 failed
dos-gateway unittests:   test result: ok. 2 passed; 0 failed
dos-gateway tests/wire:  test result: ok. 8 passed; 0 failed
```

Clippy: `cargo +stable-x86_64-pc-windows-gnu clippy --offline --workspace --all-targets --no-deps -- -D warnings -A clippy::chunks_exact_to_as_chunks`
finished with no warnings; `cargo fmt --all` applied. (dos-ui 4+21 passed in an earlier run.)

## Not done / risks

- The disk is at 99% (1.4 GB free); one sqlite build failed with "No space left on device" and was rerun.
- With a broken policy, `tools/list` still shows tools (hide_denied_tools is false); calls are denied.
- `build_proxy` does not fail on a corrupt audit log (FileSink opens lazily); the call is refused
  instead (test `an_unusable_audit_log_runs_nothing`).
- `decision-os mcp-proxy` still exits 2 on a broken policy (pinned by existing behaviour); library
  users get the deny-all engine via `GatewaySettings::from_home`.
- The MCP gateway still uses `PolicyEngine` and is not the enforcement point. `PolicyEngine::decide` does not call `Pep::execute`. An open-profile allow is not a signed action binding and is not a one-time spend: the same call is allowed again. That current behavior is pinned by `gap_mcp_policy_engine_allows_the_same_call_twice` in `crates/dos-conformance/tests/effect_mediation_profile.rs`. Routing the gateway through the PEP is a product change and is not done in this pass.
