# decide-tighten: closed-world defaults for the live decision path

Source: `design/theory-gap.md` (F1 closed-world authority, F8 provenance, F12 agent to agent,
E2 and E3 in section 6b, Q2 and Q3). Owner questions this leaves open: ESCALATION.md E17.

## Goal

The live gateway (`dos-gateway::PolicyEngine`) allows a call only from a positive grant that
does not depend on untrusted input or on the gateway's process. Four changes:

1. **Learned choices are per agent.** An "always allow/deny" given to a pending approval is
   recorded as `learned_key(<that approval's client>, server, tool)`. The gateway writes the
   client into every pending record; `dos-ui` (dashboard) and `decision-os approve --always`
   record for that client. A choice learned for agent A is never looked up for agent B
   (`evaluate` looks up only the caller's own key and the legacy `*` key). Recording for an
   empty or `*` client through the new API is refused.
2. **Unknown means DEFER.** A server's `hint:readonly` (MCP `readOnlyHint`, supplied by the
   server, untrusted) never moves a call toward allow: the live path drops it before
   classification. A tool whose own name is unclassified is never allowed by a profile, not
   even `open`: it asks. `hint:destructive` is kept (it can only move toward ask).
3. **Environment-independent paths.** The path environment comes from the policy's `[paths]`
   table (`home`, `user_profile`, `vars = { NAME = "value" }`). The gateway reads only `HOME`
   and `USERPROFILE` from its process, once at start, and only when `[paths]` does not set
   them (without them every `~` rule would silently stop matching, which fails open for deny
   rules). No other variable is read; `std::env::vars()` is gone from the decision path. A
   path pattern that still contains a `$NAME`, `${NAME}` or `%NAME%` after expansion is a
   policy error, so the engine denies everything (fail-closed) instead of silently never
   matching a deny rule.
4. **`..` is never auto-allowed.** If the decision is Allow (rule, learned choice or
   profile) and any string in the arguments has a `..` segment (split on `/` and `\`), raw or
   after `~`/variable expansion, the call asks. A deny stays a deny. Symlinks: a pure
   decision function cannot see the filesystem, and checking it in the gateway is a TOCTOU
   race and would make decisions depend on the machine again; the class is closed by a broker
   with beneath-only resolution (theory-gap B3), not here.

## Approaches

**Where the tightening lives.**
(a) Change `dos_decision::evaluate` in place. It is the oracle-parity function replayed by
`conformance/vectors/policy/*.json` (331 vectors generated from the Python oracle); the
balanced default, the `*` lookup, the hint upgrade and lexical `..` normalisation are all
encoded there, so (a) needs the E12-style supersession the owner has not decided yet.
(b) Keep `evaluate` as the parity reference and add `dos_decision::closed::evaluate_closed`, a
wrapper that only ever moves a verdict toward Ask (sanitises hints going in, downgrades Allow
coming out). The live gateway calls the wrapper.
**Chosen: (b).** It is monotone by construction (it never turns Ask or Deny into Allow), it
leaves the vectors and the oracle untouched, and theory-gap Q3 says decision semantics should
not come from oracle parity anyway.

**Learned choices.** (a) Rewrite legacy `*|server|tool` entries on load (copy to each known
client); (b) leave legacy entries alone and only stop creating them. (a) turns one approval
into every agent's grant again, which is the defect. Chosen: (b); whether legacy `*` allows
should stop granting is an owner decision (E17), because existing tests encode that they
grant.

**Environment.** (a) An allowlist of process variable names; (b) explicit values in the
policy. Chosen: (b). Values in the owner's policy file are the same on every machine; an
allowlist would still change decisions when the process changes.

## Failure modes (each refuses or asks, never allows)

| Input | Result |
|---|---|
| Unclassified tool name + `hint:readonly`, profile balanced | Ask |
| Unclassified tool name, profile open | Ask |
| Read-named tool + `hint:destructive` | as before (Write: Ask under balanced) |
| Allow rule matches, an argument has a `..` segment (raw, or produced by `$VAR`/`~`) | Ask |
| Learned allow or profile allow, an argument has a `..` segment | Ask |
| Deny rule matches a `..` argument | Deny (unchanged) |
| Path pattern with a variable not in `[paths]` | policy error: every call denied |
| `[paths]` not a table, non-string value, bad or reserved var name | policy error: every call denied |
| Any process variable other than HOME/USERPROFILE set or changed | no decision changes |
| `record_for` with empty or `*` client | refused, file unchanged |
| Pending record written by the gateway, "always" | recorded for that record's client only |
| Agent B's call, agent A has "always allow" | not a grant (falls to rules/profile) |
| Corrupt learned file, call the parity rules would allow but the closed layer asks | Deny (degraded mode stays deny-everything-allowed) |
| Approval record without `client` (older gateway), "always" | legacy `*` key as before (ESCALATION.md E17) |

## Test plan (new files only; existing tests and vectors untouched)

- `crates/dos-decision/tests/decide_tighten.rs`: hints never upgrade; open/balanced on
  unclassified names ask; `..` (raw, via variable, Windows separators) asks and deny stays
  deny; `[paths]` parsing and errors; undefined variable detection; per-agent learned
  isolation; a property test that `evaluate_closed` is never more permissive than `evaluate`
  and that A's choices never change B's decision.
- `crates/dos-gateway/tests/decide_tighten_gateway.rs`: the engine gives the same verdicts
  under different process environments (only HOME/USERPROFILE are looked up, and only when
  `[paths]` lacks them); hint and `..` cases through `decide`; an undefined variable in a
  pattern fails closed; `FileApprovals` writes the client.
- `crates/dos-ui/tests/decide_tighten_ui.rs`: dashboard "always" on a record with a client
  records `client|server|tool`; `record_for` refusals; another client's choice is untouched.
- `crates/dos-cli/tests/decide_tighten_cli.rs`: `decision-os approve --always` on a record
  with a client records for that client.
