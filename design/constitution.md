# Design: the constitution layers and typed DEFER reasons

Status: provisional (owner accepted the theory-gap and trusted-path recommendations as
provisional on 2026-12-04). Sources: `design/theory-gap.md` D1, D12, F10, F11 and section 6c
(branch `design/theory-gap`), `spec/verdict.md`.

## 1. Goal

Three layers, each bounded by the one above it (theory-gap F10, D12), and a typed reason on
every DEFER (F11, D9). Done means:

1. **Layer 0, axioms**, compiled into `dos-decision` (`constitution::AXIOMS`), never read from
   disk, never overridden:
   - A0.1 no agent call may name the gateway's control files (the gateway home: policy,
     learned choices, approvals, audit log, keys, locks), in any spelling the path
     normaliser knows (`~`, `..`, `file://`, case), at any depth of the arguments;
   - A0.2 observe mode, profiles, approvals and learned choices cannot suspend layer 0;
   - A0.3 a learned choice never overrides a policy deny; it only answers a policy ask;
     learned choices that disagree are DEFER `rule_conflict`;
   - A0.4 when no option is permissible the answer is DEFER `no_permissible_option`, never
     the least bad option (`select_permissible`).
2. **Layer 1, owner policy**: `policy.toml` evaluated by `evaluate` with no learned choices.
3. **Layer 2, learned choices** (`learned.json`): a learned deny narrows; a learned allow only
   turns a layer-1 Ask into Allow (it is the owner's recorded answer to that Ask).
4. **Closed world** (D1): an Allow is always a positive derivation: a layer-1 grant (a matched
   allow rule or the owner's chosen profile), or a learned `allow` on a layer-1 Ask. A missing
   fact, an unreadable learned file or an unrecognised learned value never grants.
5. **Typed DEFER reasons** (`dos_core::defer::DeferReason`): `ownership_unclear`,
   `consent_missing`, `no_permissible_option`, `rule_conflict`, `unknown_effect`. Every
   `dos_exec::Verdict::Ask` carries an `AskReason { defer, detail }`. When the proxy refuses an
   unresolved Ask, the code goes into the MCP reply (`_meta["decision-os/defer"]`, the text
   `(DEFER <code>)`, `error.data.defer` for resources) and the signed audit entry (`defer`).
6. **Wiring**: `dos-gateway`'s `PolicyEngine` uses `constitution::decide`; the home is protected
   for `mcp-proxy` and `GatewaySettings::from_home`.

Out of scope here, follow-ups: the owner signature on layer 1 (a `constitution` signing
domain, revision/rollback checks, activation audit, `policy adopt`/`sign`), the policy
verifier and widening detection, a `learning` policy key, approvals/dashboard showing the
reason, `ownership_unclear` produced by a live path (needs the ownership registry).

## 2. Two approaches and the choice

**A. A new `Verdict::Defer` variant beside `Ask`.** Clean on paper, but the engine's Asks would
change variant, which breaks the existing gateway tests that match `Verdict::Ask` and the
test engines that build one (test files may not be edited).

**B. Type the `Ask` reason itself (chosen).** `Verdict::Ask { reason: AskReason, approval_id }`
with `AskReason { defer: DeferReason, detail: String }`. Existing constructors that pass a bare
string still compile through `From<&str>`/`From<String>`, which type it `consent_missing`,
the meaning of a plain Ask in the oracle. The audit gets the reason through a new
`AuditSink::record_deferred` (default: the plain record), so `AuditEvent` is unchanged and
every non-deferred entry keeps the oracle's exact fields.

## 3. Failure modes (each must refuse)

| # | Failure | Refusal |
|---|---|---|
| F1 | agent call with an argument inside the gateway home (`~`, `..`, `file://`, case, nested, as a member name) | DENY, layer 0, also in observe mode, with a learned allow, with an allow rule over the home, and with an approval id |
| F2 | learned allow over a layer-1 deny | layer-1 DENY |
| F3 | client-specific learned allow and wildcard learned deny for one call | DEFER `rule_conflict` (the oracle's first-key-wins would allow) |
| F4 | unrecognised learned value (`ALLOW`, `yes`, empty) | no fact; layer 1 decides |
| F5 | no permissible option among candidates | DEFER `no_permissible_option` |
| F6 | an Ask nobody answers (non-interactive, timeout, cancel, too many pending) | refused, typed reason in reply and audit |
| F7 | corrupt learned file | unchanged: nothing the policy would allow runs |

Residual: the gateway runs as the same OS user as the agent (trusted-path mode A). An agent
with its own shell can rewrite the home directly; layer 0 covers governed MCP calls only. The
explicit-path `decision-os proxy` command has no home and so no layer-0 path set.

## 4. Test plan (all in new files)

- `dos-core`: `DeferReason` codes round trip and parse exactly (unit test in `defer.rs`).
- `dos-decision/tests/constitution_props.rs` (proptest, 4000 cases): for random policies,
  learned sets (including facts for the call's own keys and garbage values) and calls, the
  result is never more permissive than the most restrictive higher layer; layer 0 denies the
  control files for every policy and learned set; `select_permissible` never returns a
  refused option. Mutation-checked: removing the layer-1 deny guard, the conflict rule or the
  layer-0 check each fails it.
- `dos-decision/tests/constitution_unit.rs`: spellings, typed reasons, precedence, F2 to F5.
- `dos-exec/tests/defer_reply.rs`, `core_audit_defer.rs`: reply `_meta`, text and the signed
  audit `defer` field; the log still verifies.
- `dos-gateway/tests/constitution.rs`: the real engine with a home, observe mode, learned
  allow, approval id; typed Asks; settings from a home protect it.
