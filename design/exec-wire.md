# Design: wiring the executor to the decision engine (`dos-gateway`)

## Goal

A proxied `tools/call` is decided by the policy engine end to end, from a library, not only
from the `decision-os` binary: policy parse, classify, evaluate, learned "always" choices,
interactive approvals (the `Approvals` trait), and the signed audit log. Every error refuses.

Today the `DecisionEngine` implementation (`PolicyEngine`) and `FileApprovals` live inside
`dos-cli`, a binary crate, so nothing else can use them. `dos-exec` must not depend on
`dos-cli`. Out of scope: new policy features, the dashboard, changing `dos-exec` behaviour
(non-strict JSON client lines stay dropped, ESCALATION E8).

## Approaches

**A. A module in `dos-exec` (or `dos-decision`).** `dos-exec` would gain `dos-decision`,
`sha2` and, for the learned file and approval records, `dos-ui` (the home formats). That
pulls policy parsing and the dashboard crate into the proxy, which `design/executor.md`
keeps behind three traits on purpose. In `dos-decision` it would need I/O and `dos-exec`
types, but `dos-decision` is pure and `dos-exec` depends on neither.

**B. A thin crate `dos-gateway`** that depends on `dos-exec`, `dos-decision`, `dos-ui` and
`dos-audit`, and holds `PolicyEngine`, `FileApprovals`, `load_policy` and a `build_proxy`
that assembles policy + audit + approvals + learned file. `dos-cli` depends on it. The graph
stays acyclic: `dos-core <- dos-decision, dos-audit <- dos-ui <- dos-gateway <- dos-cli`
and `dos-exec <- dos-gateway`.

**Choice: B.** The code already exists and is tested through the binary; moving it (git mv,
no rewrite) is the smallest change that makes it reusable, adds no dependency to `dos-exec`
and keeps the pure crates pure. `dos-cli` keeps only argument parsing.

## New fail-closed surface

`PolicyEngine::from_policy_text` / `from_policy_file` never fail: when the policy cannot be
loaded the engine is a deny-all engine whose reason is `policy error (fail-closed): ...`,
matching `design/decision.md` ("No policy loaded: Deny"). `GatewaySettings::from_home`
builds everything from a gateway home and returns `Err` (the caller must not start) when the
key or audit log is unusable.

## Failure modes (each must refuse)

| Case | Result |
|---|---|
| policy file unparseable, unknown key, bad enum | every call and `resources/read` denied, never forwarded, each audited as DENY |
| policy file unreadable (when required) | same |
| learned file corrupt, oversize or not a regular file | no learned choices (never more permissive) |
| a deny rule vs a learned allow | deny wins |
| Ask with no approvals backend | refused |
| Ask, approval denied, expired or cancelled | refused |
| approval id of another call | not honoured (id is derived from server, tool, arguments) |
| audit log unusable | `build_proxy` errors; no proxy, so nothing runs |
| audit write fails mid-run | call refused (executor behaviour, unchanged) |

## Test plan

`crates/dos-gateway/tests/wire.rs`, the executor harness style, with the real
`PolicyEngine` and `CoreAudit` over a signed `FileSink`, against the fake MCP server:

1. denied call never reaches the upstream, allowed call does;
2. unparseable policy denies everything (reads, writes, resources);
3. a learned allow applies, a policy deny still beats it, a corrupt learned file grants nothing;
4. Ask approved through `FileApprovals` runs once; Ask without approvals is refused;
5. the audit log has one entry per decision, in order, and verifies with the public key.

Plus unit tests for the deny-all engine. Existing `dos-exec` and `dos-cli` tests must stay green.
