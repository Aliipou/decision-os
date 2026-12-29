# Design: the keyd split (separate the trusted part, do not shrink it)

Status: working slice on branch `task/keyd-split` (PR #57, base `rust/integrate`). Revised
2026-12-29 for decision D-05 (`dos-plan/DECISIONS-2026-12-29.md`): keyd only decides, signs
and spends; a separate executor accepts one-shot permits and runs the effect; the gateway
holds no key. D-06 (empty environment plus allow-list for the upstream, no `std::env` in the
policy engine) is applied in both trusted processes.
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

**Choice: B**, refined by D-05 into three processes: keyd (decide, sign, spend), the executor
(verify, run), the relay (carry). The relay is deliberately small; a later PR can make `decision-os mcp-proxy
--keyd <socket>` start the relay instead of the in-process path (section 9).

## 3. Process boundary and wire format (v1, exact bytes)

```
 agent (MCP client)
   | stdio, JSON-RPC lines
 dos-relay            untrusted, user dos-agent (or the agent's own user); holds nothing
   | local socket A, dos-keyd-proto v1         | local socket B, dos-keyd-proto v1
 dos-keyd  (decides, signs, spends)  <-SPEND-  dos-executor (verifies, runs)
   trusted, user dos-gate                        trusted, user dos-exec
   kernel.key, audit.key, spent.sqlite           audit.key (its own log), the upstream's
   no upstream, no credential                    pipes and credential; no decision key
                                                   | stdio, JSON-RPC (pipes only here)
                                                 upstream MCP server: empty environment
                                                 plus --pass-env names (D-06)
```

One call: relay sends TOOL_CALL to keyd; keyd checks the tool against its pinned manifest,
asks policy, mints, and answers OK with a **permit** (below), or a refusal. The relay sends
the permit unchanged as EXECUTE to the executor. The executor runs `dos_pep::Pep`: signature
under keyd's pinned public key, action bound to the decision, unexpired (30 s), context
digest over the permit's hints, then SPEND to keyd (one-time, keyd's durable store and keyd's
clock), intent entry in its own signed log, then the upstream call with exactly the signed
payload, then the outcome entry. A permit the relay alters fails the PEP; one it replays is
`already_spent`; one it keeps past 30 s is expired. The relay can only withhold.

Request frame, all integers big-endian (`crates/dos-keyd-proto/src/lib.rs`):

| Offset | Size | Field | Rule |
|---|---|---|---|
| 0 | 4 | magic | `44 4B 59 44` ("DKYD") |
| 4 | 1 | version | `01` |
| 5 | 1 | kind | `01` LIST_TOOLS, `02` TOOL_CALL, `03` EXECUTE, `04` SPEND; anything else refused |
| 6 | 4 | body length | u32, at most `MAX_REQUEST_BODY` (4 + `MAX_PERMIT` = 278,532); checked before the body is read or allocated |
| 10 | n | body | exactly `body length` bytes |

LIST_TOOLS body: empty. TOOL_CALL body:

| Field | Encoding | Bound |
|---|---|---|
| tool | u8 length, bytes | 1..=128 of `A-Z a-z 0-9 _ - .` |
| args | u32 length, bytes | 2..=262,144; must be the JCS bytes of a JSON object (strict I-JSON parse, `to_jcs` gives back the same bytes) |
| consent tag | u8 | `00` none, `01` dos-cell consent, else refused |
| consent (tag 01) | u8 thing length, thing, u64 seq, u64 exp, u8 n, n x 64-byte signatures | thing 1..=64 of `a-z 0-9 _ - .`, not starting with `.` (dos-cell `valid_id`); n 1..=8 (dos-cell `MAX_HOLDERS`) |

EXECUTE body (executor only): u32 length, then the permit, 2..=`MAX_PERMIT` (278,528) bytes,
the JCS of an object. SPEND body (keyd only; sent by the executor): 16-byte token id, u64
expiry in Unix ms. keyd answers SPEND with OK `{"high_water":N,"spend":"first"|"already_spent"}`
and refuses EXECUTE (`wrong_endpoint`); the executor refuses every kind but EXECUTE.

Permit (`crates/dos-keyd-proto/src/permit.rs`), canonical JCS with exactly these members:
`{"action":<action>,"decision":<decision>,"hints":[...],"signature":<128 hex>,"token_id":<32 hex>}`,
at most 16 hints of 1..=64 printable ASCII. `action` and `decision` are the kernel's JCS
objects; JCS is idempotent, so the executor re-encodes them to the signed bytes.

Nothing else can be said: there is no server name (keyd serves the one server in its pinned
manifest), no hints from the relay (keyd reads them from the manifest), no verdict, reason,
approval or policy.

Response frame: magic `44 4B 59 52` ("DKYR"), version `01`, status (`00` OK, `01` DENIED,
`02` DEFERRED, `03` INDETERMINATE, `04` BAD_REQUEST), u32 body length (at most 4 MiB), body.
OK body: JCS bytes of a JSON object (a permit, the MCP result, a spend answer, or `{"tools":[...]}`). Refusal body:
u8 code length + code (1..=64 of `a-z 0-9 _`), u16 message length + message (at most 1,024
bytes of UTF-8 without control characters).

Canonical by construction: `decode_request` accepts a frame only if
`encode_request(decoded) == frame`. So every non-canonical spelling (a longer length prefix,
trailing bytes, a reordered or re-spaced JSON object, `1.0` for `1`, an escaped `\u0041`) is
refused. A connection carries frames in order; a refused header gets one BAD_REQUEST, the
server reads and discards up to 64 KiB of pending input (so the peer's TCP stack does not
reset the connection and drop the answer, seen on Windows CI), and closes (no
resynchronisation). Idle connections close after 60 s; at most 16
connections are served at once.

## 4. Which crate lives where

| Process | Crates (workspace) | Holds |
|---|---|---|
| dos-relay (untrusted) | `dos-relay`, `dos-keyd-proto`, `dos-core` (canon and hex only; no key material) | nothing secret |
| dos-keyd (trusted) | `dos-keyd`, `dos-keyd-proto`, `dos-core`, `dos-kernel`, `dos-store`, `dos-audit`, `dos-decision` | `kernel.key`, `audit.key`, `spent.sqlite`, `audit.jsonl`, `kernel.pub`, the tool manifest |
| dos-executor (trusted) | `dos-executor`, `dos-keyd-proto`, `dos-core`, `dos-pep`, `dos-audit` | its `audit.key` and `audit.jsonl`, keyd's public key, the upstream's pipes and credential |
| decision-os (mode A, unchanged) | everything, as today | as today |

Enforced by `scripts/check-keyd-split.sh` (CI step in `rust-strict`): `cargo tree -p dos-relay
-e normal` shows none of `dos-kernel`, `dos-pep`, `dos-store`, `dos-audit`, `dos-authority`,
`dos-decision`, `dos-gateway`, `dos-ui`, `dos-executor`, `dos-keyd`, `rusqlite`;
`cargo tree -p dos-executor -e normal` shows none of `dos-kernel`, `dos-keyd`, `dos-decision`,
`dos-authority`, `dos-gateway`, `dos-ui` (the executor cannot mint). Positive controls: keyd
does show `dos-kernel`, the executor does show `dos-pep`. The tests
`relay_dependency_tree_has_no_key_crates` and `relay_binary_carries_no_key_crate_code` repeat
the relay check and scan the built relay binary for the crate names (positive control on the
keyd binary).

Why two trusted processes (D-05): keyd never touches an upstream, so a malicious or buggy
MCP server, or a parser bug in the effect path, runs next to the upstream credential but not
next to the decision key; and the executor cannot sign, so taking it over gives one upstream's
credential, not the power to authorise calls elsewhere.

`dos-decision` stays inside keyd for now because the authority verdict still comes from
policy (`Minter` asks `KeydPolicy`). When authority comes from the owner-signed chain
(`dos-authority::verify_chain_owned`, plan PRs 5 and 6), policy becomes one restricting
evaluator among others and `dos-decision` can leave the TCB: a policy bug can then only
refuse more, never grant (the meet in `compose_with` never rises above authority).

## 5. TCB, measured

`python3 scripts/tcb-count.py dos-cli dos-keyd dos-executor dos-relay` (workspace crates in
the normal-dependency closure; `code` = non-blank, non-comment lines outside `#[cfg(test)]`
and `#[cfg(kani)]` items; third-party crates listed, not counted). Run on this branch at the
D-05 commit (also printed by the `rust-strict` CI step):

| Binary | Workspace crates | raw lines | code lines |
|---|---|---|---|
| before: `decision-os` (dos-cli, mode A), holds every key | 13 | 22,551 | 17,240 |
| after: `dos-keyd`, holds the decision key | 7 | 9,629 | 6,620 |
| after: `dos-executor`, holds the upstream credential | 5 | 5,864 | 3,830 |
| union of the two trusted processes | 9 | 10,911 | 7,686 |
| of which `dos-decision` (leaves with signed authority) | 1 | 2,782 | 2,116 |
| untrusted `dos-relay` (not TCB) | 3 | 3,656 | 2,028 |

The code next to the decision key shrinks by 10,620 lines (62 %) without deleting anything:
`dos-pep`, `dos-gateway`, `dos-ui`, `dos-llm`, `dos-consent`, `dos-exec`, `dos-install` and
`dos-cli` are outside it. `dos-kernel` is 311 code lines. After `dos-decision` leaves, keyd
would be about 4,504 code lines. Shared crates (`dos-core` 1,030, `dos-keyd-proto` 808,
`dos-audit` 926) are counted in both trusted processes; the union counts them once.

## 6. Threat model

Attacker: the agent, with full control of the relay process (arbitrary code as the relay's
user), the agent's user account, its MCP client config, and every byte it sends to keyd.

Must hold: no effect reaches the upstream unless keyd's policy allows exactly that call,
keyd signed a decision for exactly those arguments, and the executor's PEP verified it under
keyd's key, bound it, spent it once at keyd and audited it; no irreversible effect without the
owners' dos-cell consent.

| Attack | Why it fails | Evidence (test) |
|---|---|---|
| Send a call the policy denies | keyd asks its own policy about the exact payload; DENY or DEFER never mints | `policy_decides_permits_and_spends_once` |
| Claim a tool is read-only (hint) to get auto-allow | hints are not on the TOOL_CALL wire; keyd uses its pinned manifest; altering the permit's hints breaks the signed context digest | wire format; `a_permit_runs_once_and_only_as_signed` (rehinted case) |
| Call a tool the manifest does not list | allowlist: `unknown_tool` | `policy_decides_permits_and_spends_once` |
| Malformed, oversized, truncated, non-canonical, random frames | decoder refuses; header bound before allocation; panics caught | `hostile_frames_are_refused_and_keyd_survives` (470+ frames), `the_executor_accepts_only_execute_and_survives_garbage`, proptests |
| Alter a permit's arguments | action binding fails in the PEP; nothing runs, nothing spent | `a_permit_runs_once_and_only_as_signed` (`secret.txt` never in the upstream log) |
| Forge a permit with another key | the executor trusts only keyd's pinned key | same test (forged `write_file`) |
| Replay a permit | SPEND at keyd: `already_spent`; the upstream ran once | same test |
| Send EXECUTE to keyd, or TOOL_CALL/SPEND to the executor | `wrong_endpoint` | both test files |
| Read a key or the upstream token from the relay | relay links no key crate, never receives a key; the token lives only in the executor and the upstream | `relay_dependency_tree_has_no_key_crates`, `relay_binary_carries_no_key_crate_code`, Linux `/proc` memory and environ scan in `end_to_end_through_keyd_and_the_executor_the_relay_holds_no_secret` |
| Talk to the upstream directly | its pipes exist only in the executor; credentials only in the executor's environment, passed by name (D-06) | design; deployment (`deploy/keyd/`), not tested here |
| Spend tokens at keyd to burn permits | keyd reads each peer's uid (`SO_PEERCRED`) and answers SPEND only for the executor's uid | `a_peer_that_is_not_the_executor_cannot_spend` (Linux) |
| Another local account (or the executor) asks keyd for permits | TOOL_CALL and LIST_TOOLS only for the relay's uid | `a_peer_that_is_not_the_relay_gets_no_permit` (Linux) |
| Another local account sends EXECUTE to the executor | EXECUTE only for the relay's uid | code (`Executor::handle_frame`); not tested with a wrong uid |
| Run keyd so that uids cannot be checked | keyd and the executor refuse to start on a unix socket without the uids, and with uids on TCP | `keyd_refuses_to_start_without_a_checkable_peer_rule` |
| Read keyd's or the executor's files | separate OS users, 0700 home, 0600 keys, refused at load if group/other readable (Unix) | `keys.rs`; deployment |
| Delete through an allowed tool | every tool not pinned `--reversible`, and every `destructiveHint` tool, is irreversible: refused unless dos-cell consent; verification not wired yet, so always refused | `cell_consent_required` / `cell_consent_unverified`; `wipe` (destructiveHint, pinned reversible) still refused |
| Starve keyd or the executor | 16 connections max each, 60 s idle timeout, bounded frames | code; not load-tested |

Still trusted: the OS kernel, root and admin on the trusted host, the compiler,
`ed25519-dalek`, `sha2`, sqlite, `serde_json`, and the owner who writes the policy, the
manifest and the irreversible list. The manifest is now owner-pinned rather than read from the
upstream at start: a server that adds a tool later is refused (`unknown_tool`) until the owner
lists it. Peers are checked by uid (E-KEYD-1, decided D-44); Windows is not a keyd host and
TCP is development-only (E-KEYD-2, D-44). Still open: the
upstream server itself (the executor forwards only permitted calls, but what the server does
with them is its own code).

## 7. dos-cell as the lock for irreversible effects

`dos-cell` (branch `proof/closed-discharge`, `crates/dos-cell`) is not replaced. It is the
reference for this split (one socket, a fixed command set, its own user) and the extra lock
for irreversible effects. In keyd:

1. Every tool is irreversible unless the owner pins it reversible (`--reversible TOOL`, later
   a signed constitution field; D-34, D-44). A tool the manifest marks `destructiveHint` is
   irreversible even if pinned reversible. Per irreversible tool, the owner names the argument
   that identifies the thing (for example `delete_file: path`).
2. A TOOL_CALL for such a tool must carry the consent block (wire tag `01`): `thing`, `seq`,
   `exp`, one signature per holder, in the order of keyd's titles file.
3. keyd requires `args[<thing argument>] == thing` (the consent is for this exact act), then
   `dos_cell::consented(cell, approval, titles[thing], sigs)` and
   `dos_cell::allowed(approval, used(thing), now, TTL, consented, exists)`, the function proved
   equal to `Cell.lean` on all inputs. `used(thing)` is a durable counter in keyd's store
   (spent key `cell:<thing>:<seq>` plus the counter), so a yes works once, crashes included.
   Withdrawals are a third frame kind (v2) or the cell's own socket.
4. Only then does the normal path run (policy, mint, permit; then the executor's PEP). The consent is an extra AND: it can
   never lift a policy DENY.

This version implements steps 1 and 2 and refuses at step 3 (`cell_consent_unverified`): it
fails closed. Wiring step 3 needs `dos-cell` merged into `rust/integrate` (it is only on the
local branch `proof/closed-discharge`) and the titles file in keyd's home; it is the next PR.

## 8. Failure modes (each refuses; nothing reaches the upstream)

keyd or the executor unreachable, or a round trip fails: the relay answers JSON-RPC `-32001`.
Frame refused: BAD_REQUEST and close. Policy unparseable: every call DENY (logged at start).
Approval id present (not in v1 wire): DENY. Randomness unavailable: INDETERMINATE. keyd's spent
store unavailable, or keyd unreachable from the executor: the PEP refuses (INDETERMINATE) before
the effect. Audit unavailable in the executor: refused before the effect. Upstream error,
timeout, exit, non-object result: INDETERMINATE `effect_failed` (after the PEP's intent entry,
so the audit shows the unknown outcome). A panic below `handle_frame`: INDETERMINATE, the
server keeps serving. Key file readable by group or others (Unix): the process refuses to
start.

## 9. Not done in this slice (next PRs)

- dos-cell verification in keyd (section 7, step 3; ESCALATION E-KEYD-3).
- Windows named-pipe transport with an ACL (E-KEYD-2, later work per D-44); until then
  Windows is not a keyd host and the TCP transport is development-only (any local user can
  connect; no peer check). On Unix platforms other than Linux the peer uid is unknown, so a
  configured keyd refuses every frame there.
- Approvals and consent records over the human channel (keyd refuses every Ask as DEFER).
- `decision-os mcp-proxy --keyd` wiring in dos-cli, the model proxy through keyd, more than one
  upstream per executor.
- Revocation backend (the executor uses `NoRevocations`, as mode A does).
- Kani run of the decoder harnesses (written under `#[cfg(kani)]`; CI step in `formal.yml`;
  the result is reported in `status/keyd-split.md`).
- The PEP's audit lives in the executor, keyd's mint log in keyd: two signed logs to
  reconcile. A combined view is not built.
- Deployment files `deploy/keyd/` are written from the `task/gate-user` hardening but were not
  run on Linux here.
