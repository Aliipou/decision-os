# Design: safety fixes from the theory audit (`task/safety`)

## Goal

Four places where the gateway did not hold the founding theory (no deception may change a
decision; everything passes the verifier at priority zero; self-modification may never weaken
the verifier):

1. A server's own `readOnlyHint` annotation upgraded an unclassified tool to `read`, which the
   balanced profile allows. A server describing itself is an untrusted claim.
2. Nothing stopped an agent from reading or rewriting the gateway's own policy, approvals, keys
   and audit log, or the client configs the installer wraps, through any tool.
3. Only `tools/call` and `resources/read` were gated. Every other method, and every
   server-to-client request, was relayed unchecked.
4. `mode = "observe"` suspended enforcement with no end date and no trace in the log.

Out of scope: OS-level isolation (a same-user process outside the gateway can still edit
files), new policy features beyond the two keys below, the LLM gateway. Known limits, stated in
docs/SELF-PROTECTION.md: a link created after the check (TOCTOU), hard links made beforehand,
and a clock that was wrong before the gateway first ran.

## Approaches and choice

1. **Hints.** A: drop `hint:readonly` everywhere. B: keep it, but only for servers the policy
   names in a new key `trust_annotations`. **Choice B** (default empty = never trusted): the
   key is the explicit, auditable grant the theory asks for. `hint:destructive` still only
   tightens. Where: the filter `GatewayPolicy::admitted_hints(server, hints)` drops
   `hint:readonly` for untrusted servers, and the gateway engine (`decide` and
   `static_decision`) passes only admitted hints to `evaluate`. The pure `classify_tool` and
   `evaluate` keep the oracle's semantics: changing them breaks four oracle-generated vectors
   (`classify-00`, `classify-03`, `evaluate-048`, `pdp-08`), and the native runner
   `crates/dos-decision/tests/policy_vectors.rs` has no supersession support and may not be edited in this task.
   Every live call goes through the gateway engine, so the claim never reaches a live decision.
2. **Self-protection.** A: a default deny rule in the policy file (a policy could delete it).
   B: a built-in check in `PolicyEngine::decide`, ahead of rules, learned choices, approvals
   and observe mode. **Choice B.** It sees every string in the arguments of every tool kind.
3. **Method gating.** A: block a fixed list of methods. B: a closed table
   `(direction, method) -> class`; anything not in it is dropped and audited. **Choice B.**
4. **Observe.** A: remove it. B: keep it only with `observe_until` (at most 30 days ahead,
   not expired), with enforcement-off stated in the banner and in every audit entry.
   **Choice B.** The pure parser only validates the date; the clock check happens where a clock
   exists (the gateway), and an expired window mid-run falls back to enforcing. Observe only
   turns an Ask into a logged allow; a Deny stays a Deny (owner rule, ESCALATION.md E19, PR #16
   review F8). Expiry is judged on a persisted clock high-water mark (`<audit>.clock`), so a
   clock rolled back after `observe_until` does not re-open the window.

## Method table (`dos_exec::proxy::classify_method`)

| class | meaning | methods |
|---|---|---|
| Relay | protocol plumbing, no effect | client to server: `initialize`, `ping`, `tools/list`, `resources/list`, `resources/templates/list`, `prompts/list`, notifications `notifications/initialized`, `notifications/cancelled`, `notifications/progress`, `notifications/roots/list_changed`. Server to client: `ping`, `roots/list`, notifications `notifications/message`, `progress`, `cancelled`, `resources/list_changed`, `resources/updated`, `tools/list_changed`, `prompts/list_changed`, `tasks/status`, `elicitation/complete` |
| Gate | the decision engine decides, audited, the name is the method | client to server: `tools/call`, `resources/read`, `prompts/get`, `resources/subscribe`, `resources/unsubscribe`, `completion/complete`, `logging/setLevel`, `tasks/get`, `tasks/list`, `tasks/result`, `tasks/cancel` |
| ExplicitOnly | server asks the client to act; denied unless a policy rule explicitly allows it | server to client: `sampling/createMessage`, `elicitation/create` |
| Drop | unknown method or direction; dropped, audited, error reply if it had an id | everything else |

Responses are relayed. Non-JSON or non-object upstream lines, scalars and objects with neither
`method` nor `result`/`error` are dropped and audited.

## Failure modes (each must refuse)

| Input | Result |
|---|---|
| `hint:readonly` on an unclassified tool, server not in `trust_annotations` | unclassified (Ask under balanced) |
| `trust_annotations` not a list of plain server names | `PolicyError`, deny all |
| path argument inside the gateway home or a wrapped client config, any tool | Deny, audited |
| shell command text naming those paths or `decision-os approve/deny/policy...` | Deny, audited |
| gateway home or policy writable by group or others (Unix) | refuse to start |
| unknown method, either direction | dropped, audited |
| `sampling/createMessage`, `elicitation/create` without an explicit allow rule (the first matching rule is `allow` and its `tool` is the method name exactly; `*` does not count) | denied, error to server, audited |
| `observe` without `observe_until`, expired, or more than 30 days ahead | policy refused, deny all |
| observe window expires while running | enforcing again |
| explicit deny rule (or learned deny) while observing | Deny (observe lifts only Ask) |
| clock rolled back after `observe_until`, or `<audit>.clock` unreadable | enforcing |
| `<audit>.clock` cannot be saved | enforcing, every audit reason says `observe clock ... not saved` |
| protected path as an object key, in a `file:` URI with `localhost`, a capital scheme, `?query` or `#fragment`, `%00`, an overlong `%C0%AF`, `C|`, `\` separators or `file:////`, or longer than 8192 bytes | Deny |
| `file://host/...` with a non-local host (Windows) | Deny (UNC, as `\\host\share`) |
| POSIX `//home/...` (leading slashes) | collapsed to `/home/...`, Deny if protected |
| NT single line starting with `//` that is not `//host/share/...` (`// TODO`, `//cdn.example.com/x.js`) | not refused as UNC (compared with the roots only) |
| directory and relative name in separate arguments, or a chain over 3 to 5 arguments, landing in a protected root | Deny |
| wildcard or brace group (`.{decision-os,x}`) in any tool's argument that could reach a protected root; relative patterns resolved against the call's `path`/`dir` arguments | Deny |
| shell text with quote splicing (`.decisi''on-os`, `^`, `$'\x2e'`) or brace expansion naming a protected path | Deny |
| brace expansion over 256 names | checked with each group as `*` |
| fullwidth or other best-fit lookalike separators (`／` `＼` `∕` `．`) reaching a protected path | Deny |
| more than 2^20 absolute x relative argument pairs, 64 MiB to join, or 200 000 chain steps | Deny (too many to check) |
| the gateway binary (`current_exe`) or `<audit>.clock.tmp` named in any argument | Deny |

## Test plan

Each test fails before its fix. Unit: `classify_tool`, policy parse of both keys, date math,
self-protection (POSIX and NT flavours with `..`, `~`, env vars, case, `file://`, shell text),
method table over every method and direction. End to end: fake server that emits
`sampling/createMessage`, `elicitation/create` and an unknown request; gateway wire tests for
protected paths and observe audit; CLI e2e for the banner. No new conformance vectors: the
pure functions are unchanged (see item 1). New tests live in new files only:
`crates/dos-decision/tests/safety.rs`, `crates/dos-gateway/tests/safety_wire.rs`,
`crates/dos-exec/tests/safety_methods.rs`, `crates/dos-cli/tests/safety_e2e.rs`.
