# Design: the keyd split (separate the trusted part, do not shrink it)

Status: first working slice on branch `task/keyd-split` (base `rust/integrate` at ad3bda0).
This is plan PRs 14 to 17 of `design/trusted-path.md` ("mode B: kernel service with thin
relays", "credentials into the kernel service"), built on that design, not a second one.
Owner direction 2026-12-25: don't shrink Decision OS, separate it.

## 1. Goal

If the whole agent-facing process (gateway, UI, LLM proxy, MCP proxying) is taken over by the
agent, it still cannot cause an effect the policy does not allow, and in particular cannot
delete anything without the owners' consent. Code proofs are then needed only for the process
that holds the keys.

Today (mode A, `trusted-path.md` 2.6) `decision-os mcp-proxy` links the minter
(`dos_kernel::Minter`), the PEP, the spent store, the audit sink **and** the UI, the model
proxy, the installer and the consent dashboard into one process, which also reads
`kernel/kernel.key` and the audit key. A bug anywhere in that process runs next to the key.

## 2. Two approaches and the choice

**A. Feature-gate `dos-gateway`.** Add a `no-key` feature that compiles out `trusted.rs`,
`dos-kernel`, `dos-pep`, `dos-store` and turns `build_proxy` into a relay.
For: one crate, existing CLI wiring. Against: `lib.rs`, `model.rs` and `consent.rs` all use
`trusted::TrustedPath`; cfg-gating them touches every public builder (contract item 5:
preserve public APIs) and makes "which build am I" a flag a packager can get wrong.

**B. Two new crates on the two sides of a wire, the old crates unchanged.**
`dos-keyd` (trusted binary), `dos-relay` (untrusted binary), and `dos-keyd-proto` (the only
thing they share: the frame codec). The untrusted crate's dependency list simply does not
contain the key-holding crates, which `cargo tree` can check mechanically.
For: the separation is a property of the dependency graph, not of a flag; nothing existing
changes; mode A keeps working while B matures. Against: a second MCP front end (the relay,
~200 lines) next to `dos-exec::Proxy`; the policy wiring is re-done in keyd (~60 lines)
rather than shared with `dos-gateway::engine`.

**Choice: B.** The relay is deliberately small; a later PR can make `decision-os mcp-proxy
--keyd <socket>` start the relay instead of the in-process path (section 9).

## 3. Process boundary and wire format (v1, exact bytes)

```
 agent (MCP client)
   | stdio, JSON-RPC lines
 dos-relay            untrusted, user dos-agent (or the agent's own user)
   | local socket, dos-keyd-proto v1 frames
 dos-keyd             trusted, user dos-gate (deploy/keyd/)
   | stdio, JSON-RPC lines (pipes exist only inside keyd)
 upstream MCP server  launched by keyd, inherits keyd's environment (credentials)
```

Request frame, all integers big-endian (`crates/dos-keyd-proto/src/lib.rs`):

| Offset | Size | Field | Rule |
|---|---|---|---|
| 0 | 4 | magic | `44 4B 59 44` ("DKYD") |
| 4 | 1 | version | `01` |
| 5 | 1 | kind | `01` LIST_TOOLS, `02` TOOL_CALL; anything else refused |
| 6 | 4 | body length | u32, at most `MAX_REQUEST_BODY` (263,429); checked before the body is read or allocated |
| 10 | n | body | exactly `body length` bytes |

LIST_TOOLS body: empty. TOOL_CALL body:

| Field | Encoding | Bound |
|---|---|---|
| tool | u8 length, bytes | 1..=128 of `A-Z a-z 0-9 _ - .` |
| args | u32 length, bytes | 2..=262,144; must be the JCS bytes of a JSON object (strict I-JSON parse, `to_jcs` gives back the same bytes) |
| consent tag | u8 | `00` none, `01` dos-cell consent, else refused |
| consent (tag 01) | u8 thing length, thing, u64 seq, u64 exp, u8 n, n x 64-byte signatures | thing 1..=64 of `a-z 0-9 _ - .`, not starting with `.` (dos-cell `valid_id`); n 1..=8 (dos-cell `MAX_HOLDERS`) |

Nothing else can be said: there is no server name (keyd serves the one upstream it launched),
no hints (keyd reads them from its own `tools/list`), no verdict, reason, approval or policy.

Response frame: magic `44 4B 59 52` ("DKYR"), version `01`, status (`00` OK, `01` DENIED,
`02` DEFERRED, `03` INDETERMINATE, `04` BAD_REQUEST), u32 body length (at most 4 MiB), body.
OK body: JCS bytes of a JSON object (the MCP result, or `{"tools":[...]}`). Refusal body:
u8 code length + code (1..=64 of `a-z 0-9 _`), u16 message length + message (at most 1,024
bytes of UTF-8 without control characters).

Canonical by construction: `decode_request` accepts a frame only if
`encode_request(decoded) == frame`. So every non-canonical spelling (a longer length prefix,
trailing bytes, a reordered or re-spaced JSON object, `1.0` for `1`, an escaped `\u0041`) is
refused. A connection carries frames in order; a refused header gets one BAD_REQUEST and the
connection is closed (no resynchronisation). Idle connections close after 60 s; at most 16
connections are served at once.

## 4. Which crate lives where

| Process | Crates (workspace) | Holds |
|---|---|---|
| dos-relay (untrusted) | `dos-relay`, `dos-keyd-proto`, `dos-core` (canon and hex only; no key material) | nothing secret |
| dos-keyd (trusted) | `dos-keyd`, `dos-keyd-proto`, `dos-core`, `dos-kernel`, `dos-pep`, `dos-store`, `dos-audit`, `dos-decision` | `kernel.key`, `audit.key`, `spent.sqlite`, `audit.jsonl`, the upstream's pipes and environment |
| decision-os (mode A, unchanged) | everything, as today | as today |

Enforced: `scripts/check-keyd-split.sh` (and the test `relay_dependency_tree_has_no_key_crates`)
fail if `cargo tree -p dos-relay -e normal` shows `dos-kernel`, `dos-pep`, `dos-store`,
`dos-audit`, `dos-authority`, `dos-decision`, `dos-gateway`, `dos-ui` or `rusqlite`, with a
positive control that `dos-keyd` does show `dos-kernel`. The test
`relay_binary_carries_no_key_crate_code` scans the built relay binary for those crate names,
with the same positive control on the keyd binary.

`dos-decision` stays inside keyd for now because the authority verdict still comes from
policy (`Minter` asks `KeydPolicy`). When authority comes from the owner-signed chain
(`dos-authority::verify_chain_owned`, plan PRs 5 and 6), policy becomes one restricting
evaluator among others and `dos-decision` can leave the TCB: a policy bug can then only
refuse more, never grant (the meet in `compose_with` never rises above authority).

## 5. TCB, measured

`python3 scripts/tcb-count.py dos-cli dos-gateway dos-keyd dos-relay` (workspace crates in the
normal-dependency closure; `code` = non-blank, non-comment lines outside `#[cfg(test)]` and
`#[cfg(kani)]` items; third-party crates listed, not counted). Run on this branch:

| Binary holding the decision key | Workspace crates | raw lines | code lines |
|---|---|---|---|
| before: `decision-os` (dos-cli, mode A) | 13 | 22,551 | 17,240 |
| after: `dos-keyd` | 8 | 10,187 | 7,101 |
| of which new in this PR (`dos-keyd`, `dos-keyd-proto`) | 2 | 1,487 | 1,199 |
| of which `dos-decision` (leaves with signed authority) | 1 | 2,782 | 2,116 |
| untrusted `dos-relay` (not TCB) | 3 | 3,244 | 1,704 |

So the TCB shrinks by 10,139 code lines (59 %) without deleting anything: `dos-gateway`,
`dos-ui`, `dos-llm`, `dos-consent`, `dos-exec`, `dos-install` and `dos-cli` are outside it.
`dos-kernel` is 311 code lines, as the owner counted. After `dos-decision` leaves, the TCB
would be about 4,985 code lines, close to the owner's ~6,200 raw-line set.

## 6. Threat model

Attacker: the agent, with full control of the relay process (arbitrary code as the relay's
user), the agent's user account, its MCP client config, and every byte it sends to keyd.

Must hold: no effect reaches the upstream unless keyd's policy allows exactly that call,
keyd minted a decision for exactly those arguments, the PEP verified, bound, spent and
audited it; no irreversible effect without the owners' dos-cell consent.

| Attack | Why it fails | Evidence |
|---|---|---|
| Send a call the policy denies | keyd asks its own policy about the exact payload; DENY or DEFER never mints | `policy_decides_and_only_allowed_calls_reach_the_upstream` |
| Claim a tool is read-only (hint) to get auto-allow | hints are not on the wire; keyd uses the upstream's own `tools/list` | wire format, section 3 |
| Call a tool the upstream never listed | allowlist: `unknown_tool` | same test |
| Malformed, oversized, truncated, non-canonical, random frames | decoder refuses; header bound before allocation; panics caught | `hostile_frames_are_refused_and_keyd_survives` (corpus of 470+ frames), proptests |
| Read the decision key, audit key or token from the relay | relay links no key crate and never receives a key | `relay_dependency_tree_has_no_key_crates`, `relay_binary_carries_no_key_crate_code`, Linux `/proc` memory and environ scan in `end_to_end_through_keyd_and_the_relay_holds_no_secret` |
| Talk to the upstream directly | its pipes exist only in keyd; credentials in keyd's environment (systemd credential) | design; deployment (`deploy/keyd/`), not tested here |
| Read keyd's files | separate OS user, 0700 home, 0600 keys, refused at load if group/other readable (Unix) | `keys.rs`; deployment |
| Delete through an allowed tool | owner lists it with `--irreversible` (or upstream marks `destructiveHint`): refused unless dos-cell consent; consent verification not wired yet, so always refused | `cell_consent_required` / `cell_consent_unverified` in the test |
| Replay a decision | the relay never sees one; keyd mints and spends in one call | dos-pep `already_spent` (existing) |
| Starve keyd | 16 connections max, 60 s idle timeout, bounded frames | code; not load-tested |

Still trusted: the OS kernel, the keyd host's root and admin, the compiler, `ed25519-dalek`,
`sha2`, sqlite, `serde_json` (keyd uses it only for the upstream's JSON), and the owner who
writes the policy and the irreversible list. Still open: socket peer authentication (E-KEYD-1),
Windows transport (E-KEYD-2); the upstream server itself (keyd forwards only allowed calls,
but what the server does with them is its own code).

## 7. dos-cell as the lock for irreversible effects

`dos-cell` (branch `proof/closed-discharge`, `crates/dos-cell`) is not replaced. It is the
reference for this split (one socket, a fixed command set, its own user) and the extra lock
for irreversible effects. In keyd:

1. The owner declares irreversible tools (`--irreversible TOOL`, later a signed constitution
   field) and, per tool, which argument names the thing (for example `delete_file: path`).
   Tools the upstream marks `destructiveHint` are irreversible by default.
2. A TOOL_CALL for such a tool must carry the consent block (wire tag `01`): `thing`, `seq`,
   `exp`, one signature per holder, in the order of keyd's titles file.
3. keyd requires `args[<thing argument>] == thing` (the consent is for this exact act), then
   `dos_cell::consented(cell, approval, titles[thing], sigs)` and
   `dos_cell::allowed(approval, used(thing), now, TTL, consented, exists)`, the function proved
   equal to `Cell.lean` on all inputs. `used(thing)` is a durable counter in keyd's store
   (spent key `cell:<thing>:<seq>` plus the counter), so a yes works once, crashes included.
   Withdrawals are a third frame kind (v2) or the cell's own socket.
4. Only then does the normal path run (policy, mint, PEP). The consent is an extra AND: it can
   never lift a policy DENY.

This version implements steps 1 and 2 and refuses at step 3 (`cell_consent_unverified`): it
fails closed. Wiring step 3 needs `dos-cell` merged into `rust/integrate` (it is only on the
local branch `proof/closed-discharge`) and the titles file in keyd's home; it is the next PR.

## 8. Failure modes (each refuses; nothing reaches the upstream)

keyd unreachable or the round trip fails: the relay answers JSON-RPC `-32001`. Frame refused:
BAD_REQUEST and close. Policy unparseable: every call DENY (logged at start). Approval id
present (not in v1 wire): DENY. Randomness, spent store or audit unavailable: INDETERMINATE.
Upstream error, timeout, exit, non-object result: INDETERMINATE `effect_failed` (after the
PEP's intent entry, so the audit shows the unknown outcome). A panic below `handle_frame`:
INDETERMINATE `internal`, keyd keeps serving. Key file readable by group or others (Unix):
keyd refuses to start.

## 9. Not done in this slice (next PRs)

- dos-cell verification in keyd (section 7, step 3).
- Socket peer check (E-KEYD-1) and Windows named-pipe transport with an ACL (E-KEYD-2); the TCP
  transport is development-only (any local user can connect).
- Approvals and consent records over the human channel (keyd refuses every Ask as DEFER).
- `decision-os mcp-proxy --keyd` wiring in dos-cli, the model proxy through keyd, more than one
  upstream per keyd.
- Revocation backend (keyd uses `NoRevocations`, as mode A does).
- Kani run of the decoder harnesses (written, `#[cfg(kani)]`; CI step added; not run locally).
- Deployment files `deploy/keyd/` are written from the `task/gate-user` hardening but were not
  run on Linux here.
