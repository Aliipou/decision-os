# Status: constitution layers and typed DEFER reasons

Branch `task/constitution`, design `design/constitution.md`.

## What changed

- `dos-core/src/defer.rs` (new): `DeferReason` with five exact wire codes (`ownership_unclear`,
  `consent_missing`, `no_permissible_option`, `rule_conflict`, `unknown_effect`).
- `dos-decision/src/constitution.rs` (new): layer 0 axioms (`AXIOMS`, `ControlPaths`,
  `touches_control`), `decide` (layer 0, then the owner policy, then learned choices),
  `select_permissible` (A0.4). Layer 0 is compiled in and runs before anything else. Learned
  choices can only narrow or answer a layer-1 Ask. Learned facts that disagree are DEFER
  `rule_conflict`. Unrecognized learned values grant nothing (closed world).
- `dos-exec`: `Verdict::Ask.reason` is now `AskReason { defer: DeferReason, detail }`. A bare
  string converts to `consent_missing`, so existing test engines compile unchanged.
  `AuditSink::record_deferred` (default: plain `record`) and `CoreAudit` add a `defer` field
  only on deferred refusals. The proxy refuses an unresolved Ask (non-interactive, timeout,
  cancel, too many pending, approval that did not unlock) with `_meta["decision-os/defer"]`,
  `(DEFER <code>)` in the text, and `error.data.defer` for resources. A human "deny" is a
  plain DENY.
- `dos-gateway`: `PolicyEngine` uses `decide`. A layer-0 deny returns before observe mode
  and approvals. `with_control_home`, plus `GatewaySettings.control_home`, set by `from_home`
  and by `decision-os mcp-proxy`. The explicit-path `proxy` command uses `None`.
- New tests only. No existing file under `tests/`, `spec/`, `conformance/vectors/`,
  `oracle/`, `.claude/` or `docs/agents/` is modified. The earlier WIP had edited 4 existing
  test files and 2 spec files; those edits were reverted. The WIP also had a policy verifier,
  widening detection, a `learning` key, a `constitution` signing domain and dashboard
  changes. Those were dropped as half-done; the WIP diff is saved outside the repo at
  `C:\Users\admin\dos-wt\constitution-wip-backup.diff`.

## Evidence

### Definition-of-done gate: does NOT exit 0, because of the gate script (not this change)

Re-run after the coordinator removed the unknown clippy lint from the gate:
`powershell -NoProfile -ExecutionPolicy Bypass -File C:\Users\admin\.claude\hooks\dos-gate.ps1 -RepoPath C:\Users\admin\dos-wt\constitution`
```
cargo.exe :     Checking cfg-if v1.0.5
At C:\Users\admin\.claude\hooks\dos-gate.ps1:66 char:14
+ ...      $out = & cargo $tc clippy --offline -j 2 @pkg --all-targets --no ...
+                 ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
    + CategoryInfo          : NotSpecified: (    Checking cfg-if v1.0.5:String) [], RemoteException
    + FullyQualifiedErrorId : NativeCommandError
EXIT=1
```
Remaining gate defect (fixing it is for the owner; gate scripts are protected): under Windows
PowerShell 5.1, `$ErrorActionPreference = "Stop"` (line 11) plus `& cargo ... 2>&1` (lines 66
and 68) turns cargo's first stderr progress line into a terminating NativeCommandError. Any
change that compiles anything makes the gate exit 1. Earlier runs died the same way on
`Compiling version_check v0.9.5` and on `Blocking waiting for file lock on package cache`.
Possible fix: a local `$ErrorActionPreference = "Continue"` around the native calls, or
`cmd /c "cargo ... 2>&1"`.
The first defect, `-A clippy::chunks_exact_to_as_chunks` (unknown to clippy 1.96.0, E0602
under `-D warnings`), is fixed in the gate now.
### The gate's checks run by hand (same commands, without the unknown lint flag)

Step 1, no existing protected file modified (`git diff --name-status HEAD` filtered for
tests/, spec/, conformance/vectors/, oracle/, .claude/, docs/agents/, CLAUDE.md):
`protected-modified-count=0`

Step 2: `cargo fmt --all --check` gives `FMT=0`.

Step 3: `cargo clippy --offline -j 2 -p dos-cli -p dos-core -p dos-decision -p dos-exec -p dos-gateway --all-targets --no-deps -- -D warnings`:
```
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 1m 05s
CLIPPY=0
```

Step 4: `cargo test --offline -j 2 -p dos-cli -p dos-core -p dos-decision -p dos-exec -p dos-gateway`.
Every suite passed except one `dos-cli` e2e timing flake,
`a_planted_approval_does_not_pre_approve_a_call` ("no approval requested", a 3 s poll window
while the machine was loaded). Run alone 3 times it passed 3/3, and the full `dos-cli` re-run
passed:
```
run 1: test result: ok. 1 passed; 0 failed; ... finished in 3.16s
run 2: test result: ok. 1 passed; 0 failed; ... finished in 2.24s
run 3: test result: ok. 1 passed; 0 failed; ... finished in 1.83s
Running tests\e2e.rs
test result: ok. 16 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 9.88s
TEST=0
```
New test files, from the same run:
```
Running tests\constitution_props.rs   test result: ok. 3 passed; 0 failed
Running tests\constitution_unit.rs    test result: ok. 5 passed; 0 failed
Running tests\core_audit_defer.rs     test result: ok. 1 passed; 0 failed
Running tests\defer_reply.rs          test result: ok. 2 passed; 0 failed
Running tests\constitution.rs (gateway) test result: ok. 3 passed; 0 failed
```
Existing suites in the touched crates also passed unchanged: dos-exec `proxy.rs` 26,
`asks.rs` 1, `core_audit.rs` 3; dos-gateway `fixes.rs` 4, `redteam_gateway.rs` 7,
`wire.rs` 8.

### Tests first

Before the dos-exec code existed, `cargo test -p dos-exec --test defer_reply` failed:
```
error[E0432]: unresolved imports `dos_exec::AskReason`, `dos_exec::DeferReason`
error[E0407]: method `record_deferred` is not a member of trait `AuditSink`
```
(The dos-decision `decide` code came from the earlier WIP, so its tests were not seen failing
first. The mutation check below stands in for that.)

### Property test kills mutants (4000 cases each)

| mutation in `decide` | `constitution_props` |
|---|---|
| layer-1 deny guard skipped when learned is non-empty | FAILED |
| learned-conflict rule disabled (`if false`) | FAILED |
| layer-0 check removed | FAILED (2 tests) |
| `has_allow && l1 == Ask` relaxed to `has_allow` | ok (equivalent mutant: layer-1 Deny has already returned, and Allow stays Allow) |

Before the generator was strengthened (adding learned facts for the call's own keys), the
first mutant survived. The test now always exercises the call's own keys.

## Not done

- Layer 1 is the owner's `policy.toml`, but it is **not yet signature-checked**: no
  `constitution` signing domain, no revision or rollback check, no activation audit. Adding a
  domain changes `Domain::ALL`, which the conformance vectors and the oracle cover, so it
  needs its own task. Today anything that can write `policy.toml` outside a governed MCP call
  can still change layer 1.
- No policy verifier or widening detection, and no `learning = on|deny-only|off` key (it would
  diverge from the oracle's accepted keys).
- The approvals file and dashboard do not show the typed reason yet.
- `ownership_unclear` is defined and carried, but no live path produces it (it needs the
  ownership registry).
- `Verdict::Ask` still accepts a bare string through `From<&str>` (typed `consent_missing`)
  because existing tests build it that way. Making the reason mandatory at every construction
  site means editing those test files, which needs owner approval.

## Open risks

- Observe mode still turns a layer-1 or layer-2 Ask or Deny (including `rule_conflict`) into
  Allow, as before. Only layer 0 is exempt (A0.2).
- Layer 0 matches every string argument, so it over-blocks: any path component equal to the
  home's directory name, and text that only mentions `~/.decision-os/...`. This fails
  closed.
- The Rust result differs from the oracle on purpose in two places: layer-0 denies, and
  learned conflicts. With a client-specific allow and a wildcard deny for one call, the oracle
  allows (first key wins) and Rust now asks with `rule_conflict`. Rust is stricter in both
  cases. `evaluate` (the oracle port) is unchanged, so the conformance vectors are unaffected.
- Same-user residual: an agent with its own shell can edit the home directly (trusted-path
  mode A).
