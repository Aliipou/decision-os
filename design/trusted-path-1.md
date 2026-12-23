# Design: trusted path, first steps (kernel, real spent store, Mediator, model proxy)

Status: implemented on `task/trusted-path-1`. Parent design: `design/trusted-path.md`
(owner decisions E17 to E32 accepted as provisional with the recommended options).

## Goal

Put the proved core on the live path of the shipped binary, in mode A (in-process):

1. `dos-kernel`: `ActionBuilder` builds the spec Action (capability, actor, purpose,
   labels, 128-bit nonce, payload) and its fingerprint from a gateway call;
   `Kernel::decide` meets the authority verdict with the evaluator verdicts
   (`dos_core::verdict::compose_with`) and, only when the result is permitting, signs a
   decision v1 in `Domain::Decision` with a 30 s token and a 128-bit one-time token id.
   No I/O, no clock: `now` and the random bytes are parameters.
2. The PEP runs on `dos-store::SqliteSpentStore` (`<home>/kernel/spent.sqlite`), so a
   replayed decision is refused across process restarts.
3. `dos-exec` gets the `Mediator` seam. In `dos-gateway`, `TrustedPath` implements it: an
   allowed `tools/call` or `resources/read` goes through `Kernel::decide`, then
   `Pep::execute`, whose effect closure forwards `Permit::payload()` upstream. The PEP
   writes `refused` or `intent` plus `outcome` entries (with the decision digest) to the
   same signed log. Refusals become JSON-RPC errors.
4. `decision-os model-proxy`: an HTTP relay in front of a model API that gates every
   client-executed tool call in the response through the same Kernel and PEP.

The MCP proxy takes the trusted path with `--path trusted` (`dos_gateway::GatePath::Trusted`).
The default stays `legacy` until the flip (parent plan PR 13): existing tests pin the legacy
entries and may not be edited, see `ESCALATION.md` E33. `model-proxy` always uses the trusted
path.

Minter (closes "no decision minter existed"): `dos_kernel::Minter` owns the kernel and a
`PolicySource`. A caller proposes (target, actor, payload, hints, approval id); the minter asks
the policy about exactly the payload it signs and mints only when the policy answer, met with
the evaluators, is ALLOW. No API takes an authority verdict from the caller; an unanswerable
policy is `no_policy_decision`. The proxy passes the human approval id through
`Mediator::mediate_approved`, so an approved Ask is re-decided by the minter, not taken on the
proxy's word.

Observe mode (closes "observe turned Deny/Ask into Allow"): `PolicyEngine` no longer lifts a
DENY or ASK in observe mode, on either path, for `decide` and `static_decision`; the reason says
"observe mode does not lift a ...". Shadow evaluation (parent plan PR 11) is later work.

Out of scope here (later PRs of the parent plan): owner provisioning (E18, PR 5), capability
chains (PR 6), revocation store (PR 2), consent records (PR 9), stop (PR 10), mode B.

## Two approaches and the choice

A. Kernel and PEP inside `dos-exec::Proxy` (the proxy owns a kernel key, a spent store and
   the PEP types). Fewer types, but `dos-exec` would depend on `dos-pep`, `dos-store` and
   sqlite, and the model gateway would need a second copy of the wiring.

B. A `Mediator` trait in `dos-exec` (no new dependencies there) and one `TrustedPath` in
   `dos-gateway` that both the MCP proxy and the model proxy call. The proxy passes the
   forwarding step as a closure; the mediator calls it at most once, from inside
   `Pep::execute`, with the signed payload.

Choice: B, as in `design/trusted-path.md` 2.1. One pipeline, one log format, and mode B
later moves `TrustedPath` behind IPC without touching the proxies.

## Interim inputs (stated, not hidden)

- Authority. No owner anchor exists until PR 5, so there is no capability chain to verify.
  Until then the authority input to `Kernel::decide` and `Pep::execute` is the local
  policy's answer: ALLOW only for a call the policy engine allowed (after a human approval
  for an Ask). A policy DENY or ASK never reaches the kernel. E26 ("no owner: DEFER every
  call") takes effect when owner provisioning lands; before that it would refuse every call
  of every install.
- Revocation. There is no revocation backend until PR 2. `TrustedPath` uses
  `NoRevocationStore`, which reports nothing revoked and epoch 0. Nothing can be revoked
  yet; the PEP still checks rows 21 against it.
- LIMIT and CONTAIN have no producer yet; the kernel refuses to mint them (no
  `transformed_payload` or `containment` to sign), so they never run.
- Numbers. The signed payload is the JCS form. A JSON integer outside +-(2^53 - 1) cannot
  be carried exactly, so a call with one is refused rather than forwarded changed.

## Kernel key custody (mode A)

`<home>/kernel/kernel.key` holds the decision signing seed (32 bytes, hex), created on first
use with `create_new_file` (atomic, never overwritten). On Unix the directory is 0700 and the
file 0600, and a key file readable by group or others is refused at load. On Windows the key
is created with an owner-only security descriptor wherever the home is: an empty temporary
file (random name, created exclusively) gets a new, protected DACL with one full-control
entry for the current user, and that user as owner (PowerShell `FileSecurity` /
`SetAccessControl`, the path passed in an environment variable, never in the command text);
the seed is written only after the descriptor is read back and checked, then the file is
hard-linked into place. At every load the descriptor is read again and a key is refused
unless the owner is the current user, the DACL is protected and it holds exactly one entry:
allow full control, not inherited, for the current user. The read prints full SIDs
(`GetAccessRules(.., SecurityIdentifier)`), never SDDL aliases (`SY`, `LS`, `NS`, `LA` would
otherwise refuse a gateway running as a service or as the built-in Administrator), and uses
no temporary file (concurrent loads of one key do not interfere). Removing only inherited
entries is not enough: where nothing is inheritable a new file gets SYSTEM and
Administrators from the creator's default DACL (seen on the windows-latest CI runner).
Tools run from `%SystemRoot%\System32`, never a `PATH` lookup; without `unsafe` there is no
`GetSystemDirectoryW`, so `SystemRoot` (set by the OS for every process, required absolute)
is trusted as the process environment is. In mode A the
agent's OS user can read this key; mode A defends against the model, not against a hostile
local process. Custody moves to mode B (kernel service under its own account, parent design
2.6 and PRs 14 to 17), and the owner key of E18 is a separate key provisioned in PR 5.

## Consent gate and policy context on the trusted path (PR #17 round 2)

- Consent v2 (`ConsentEngine`, #35) wraps the policy engine. On the trusted path the minter's
  `EnginePolicy` asks the consent-wrapped engine, so a call whose requirements need consent
  is never signed without a valid consent record, whatever the policy says; the use is spent
  at that decide, once. The MCP proxy's own pre-check asks the policy alone on this path
  (if it spent the use too, a one-use consent would be gone before the minter asked); on the
  legacy path the proxy's engine is the consent-wrapped one, as on `rust/integrate`.
  Wiring: `build_proxy_with_consent_on(settings, GatePath::Trusted, ConsentWiring)` and
  `build_model_proxy_with_consent(settings, upstream, ConsentWiring)`.
- Hints change the policy's answer but are not part of the action, so the decision signs
  `context_digest` over them (`dos_core::fingerprint::context_digest`; absent with no
  hints). `TrustedPath::submit` executes with the call's hints, and the PEP refuses a
  decision minted under other hints (`context_mismatch`, `design/pep.md` row 14a). Purpose
  and labels are already in the fingerprint.

## Failure modes (each refuses; nothing reaches the upstream or the client)

| Case | Result |
|---|---|
| Composed verdict DENY or DEFER | no signature; refused, audited (`kind: refused`, `code: not_permitting`) |
| Composed verdict LIMIT or CONTAIN | no signature (no obligation producer); refused, audited |
| Kernel key missing and cannot be created, unreadable, wrong length, group/other readable (Unix), owner-only DACL cannot be set at creation or is not owner-only at load (Windows) | no proxy starts (exit 2) |
| Spent store cannot open | no proxy starts |
| Spent store fails at spend | PEP `spent_store_unavailable`, nothing runs |
| Replay of a decision (same process or after restart) | PEP `already_spent` |
| Arguments not representable exactly (big integer, not an object, not strict JSON) | refused before the kernel, audited |
| Forwarded arguments differ from the decided ones | impossible by construction: the effect receives only `Permit::payload()` |
| Audit append fails before the effect | PEP `audit_unavailable`, nothing runs |
| No randomness for nonce or token id | refused |
| Model proxy: upstream unreachable, non-identity encoding, unparseable body, malformed stream, oversized body, https upstream (no TLS client yet) | 502 to the client, nothing delivered |

## Test plan

- `dos-kernel` (proptest): DENY and DEFER never sign, for every authority and evaluator
  list; a minted decision passes `Pep::execute` and the effect sees the exact payload; a
  change to any action field (actor, capability, purpose, labels, nonce, every payload
  member) is refused with `binding_mismatch`; any changed decision byte is refused; the
  builder's binding equals `dos_core::fingerprint::view`.
- `dos-gateway` (`trusted.rs`, fake MCP server): allowed call forwarded with the signed
  arguments; denied call never forwarded; audit has `intent` and `outcome` with the
  decision digest and verifies; replay refused across a reopen of the store (two
  `TrustedPath` instances on one home); both `GatePath` values tested.
- `dos-cli` e2e: `mcp-proxy` default path writes PEP entries; `--path legacy` keeps the
  legacy entries; `model-proxy` against a fake model server: an allowed tool call is
  delivered byte-identical, a denied one is removed with the note, and the log has the PEP
  entries.
