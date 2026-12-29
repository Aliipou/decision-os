# Design: the trusted path (every machine action through authority, consent and the PEP)

Status: proposal for the owner. No code in this task. Branch `design/trusted-path`, base
`rust/integrate` at 7c82417.

## 0. The problem, verified

On `rust/integrate` no product crate depends on `dos-pep`, `dos-authority` or `dos-llm`:

- `crates/dos-cli/Cargo.toml` depends on `dos-core`, `dos-audit`, `dos-decision`, `dos-exec`,
  `dos-install`, `dos-ui`, `dos-gateway`. `crates/dos-gateway/Cargo.toml` on `dos-core`,
  `dos-audit`, `dos-decision`, `dos-exec`, `dos-ui`. The only user of `dos-llm` is
  `dos-core-adapter` (conformance). `dos-pep` and `dos-authority` have no dependents.
- No production code signs `Domain::Decision`. The only call sites of
  `sign(Domain::Decision, ..)` are tests in `crates/dos-core/src/sign.rs`. There is no
  kernel that mints a decision, so even a wired PEP would have nothing to verify.
- The shipped path is `decision-os mcp-proxy` -> `dos_gateway::build_proxy` ->
  `dos_exec::Proxy::govern` -> `PolicyEngine::decide` (`dos-decision::evaluate`) -> on
  `Verdict::Allow`, `Proxy::release` writes one `CoreAudit` entry (`ts, actor, tool, verdict,
  reason, executed, payload_digest: null`) and forwards the JSON-RPC line upstream.
- `crates/dos-llm/src/lib.rs` has `// pub mod engine_gate;` and `// pub mod server;`
  commented out. The binary has no model gateway command.
- `PolicyEngine::decide` turns any non-Allow into Allow in observe mode
  (`crates/dos-gateway/src/engine.rs`, `observing()`): an emergency suspension of every rule.
  *Correction 2026-12-26: no longer true. Since trusted-path-1 the engine never lifts a Deny or
  an Ask in observe mode (E41); see `design/trusted-path-1.md` and ESCALATION.md E44/E45.*
- Approvals (`<home>/approvals/<id>.json`) and learned choices (`<home>/learned.json`) are
  unsigned files in a directory the agent's OS user can write. The audit key
  (`<home>/keys/audit.key`, `dos_ui::home::ensure_key`) is readable by the same user.

So the proved properties (U-SIG, U-BIND, U-ONCE, U-REVOKE, U-EPOCH, OWNER-DOMAIN, the
refusal table in `design/pep.md`) hold for the library and its tests, not for any live call.

## 1. Current architecture vs the required pipeline

The founding theory requires, for every machine action, at priority zero, with no bypass:
Input, Intent parsing, Action proposal, Ownership resolution, Consent verification, Freedom
verifier, Justice constraint, Guidance, Runtime guard, Execution, Audit log.

| # | Stage | Today (crate, function) | Gap |
|---|---|---|---|
| 1 | Input | MCP: `dos_exec::Proxy::on_client` with `strict::parse` (duplicate keys, NaN refused, E8). Model API: nothing in the binary; `dos_llm::rewrite_body` and `StreamRewriter` exist as a library. | Model API traffic is not gated at all by the shipped binary. Client built-in tools (shell, file edit inside the client) never pass any input stage. |
| 2 | Intent parsing | `Proxy::govern` builds `CallRequest {server, tool, arguments, hints}`; `dos_llm::gate::judge` parses tool-call arguments. | Intent is only "server/tool/args". No purpose, no data labels, no principal. |
| 3 | Action proposal | Nothing. `CallRequest` is not the spec Action. | No `Action {actor, capability, action_purpose, data_labels, action_ref, payload}`, no nonce, no fingerprint (`dos_core::fingerprint::view` unused outside dos-pep). |
| 4 | Ownership resolution: `owns(H,R)`, `human_owner(H,M)`, `explicit_delegation(H,M,R)` | `dos_authority::verify_chain_owned`, `TrustAnchors`, `OwnerKind::Human`, `BuiltinPdp::decide_owned`, `mint::issue_root`, `mint::delegate`. Not called. | No owner anchor exists on any install. No capability chain is issued to any agent. Every call runs with no owner at all. |
| 5 | Consent verification | `Domain::Consent` is reserved in `dos_core::sign` and unused. `FileApprovals` (one-time human Ask) and `learned.json` ("always") act as consent. | Consent is an unsigned file the agent's OS user can write. Not informed (the record has no digest of what was shown), not specific for "always" (any args), not revocable except by editing a file. E6.1 open. |
| 6 | Freedom verifier | `dos-decision` deny rules and profiles only. Guardrails are not ported. | No check for coercion, deception, machine sovereignty, or actions that weaken the verifier (an agent can call a file tool to edit `policy.toml`, `learned.json` or its client's MCP config). |
| 7 | Justice constraint | `dos_core::verdict::{meet, compose_with}` (lattice, Kani-proved). Used only inside `dos_pep::check::run`. | Not on the live path. Observe mode is an emergency exception that suspends every rule. |
| 8 | Guidance | `Verdict::Ask` -> `FileApprovals::wait`; `ApprovalOutcome::Unavailable` refuses. PEP `Code::VerdictDefer`, `Class::Deferred`. | No typed guidance requests (ownership unclear, consent missing, rule conflict, undecidable). A contradiction is just first-match policy. |
| 9 | Runtime guard | `dos_pep::Pep::execute` (rows 1 to 25 of `design/pep.md`). Not called. | The live guard is `match self.engine.decide(..)` in `Proxy::govern`: no signature, binding, expiry, revocation, epoch or one-time spend. |
| 10 | Execution | `Proxy::release` forwards to the upstream child. | The effect is not reachable only through a `dos_pep::Permit`. |
| 11 | Audit log | `dos_exec::CoreAudit` -> `dos_audit::FileSink` (signed, hash-chained, `FileAnchor`). | One flat entry, `payload_digest: null`, no decision digest, no binding, no intent/outcome pair, no `unknown_outcomes` recovery. The anchor is a local file (E-A1). |
| - | Corrigibility (stop, restrict, audit) | `decision-os uninstall`; killing processes; editing `policy.toml`. | No global stop. No revocation store (`RevocationSource` has no backend in `dos-store`). Nothing stops the agent from undoing a restriction, because the agent's OS user owns every file. |

## 2. Target architecture

### 2.1 One pipeline for every governed call

Every MCP `tools/call` and `resources/read` (from `dos-exec`) and every client-executed tool
call found in a model API response (from `dos-llm`) goes through one function:

```
TrustedPath::submit(proposal, effect) -> Result<Executed, Refusal>

 1 Input           strict parse (exists)
 2 Intent          CallRequest (exists) + purpose and labels from policy classification
 3 Action          ActionBuilder: actor, capability, purpose, labels, action_ref (128-bit
                   random), payload; fingerprint = dos_core::fingerprint::view
 4 Ownership       BuiltinPdp::decide_owned(chain for actor, request, anchors, revocations, now)
 5 Consent         ConsentEvaluator: valid consent record for this action, or none
 6 Freedom         veto evaluators: PolicyEvaluator (dos-decision), SovereigntyEvaluator,
                   GuardrailEvaluator (later); each returns a Verdict, failure is DENY
 7 Justice         Kernel::decide: v = compose_with(authority, evaluators); mint only if
                   v.is_permitting(); sign decision v1 under Domain::Decision
 8 Guidance        v == DEFER: GuidanceRequest written, human asked, then re-submit
 9 Runtime guard   Pep::execute(Request{decision, signature, action, token_id, now,
                   authority, evaluators}, effect)
10 Execution       effect closure receives Permit; forwards Permit::payload() upstream
11 Audit           refused | intent ... outcome entries (dos-pep audit.rs) in the signed log
```

New crate `crates/dos-kernel` (outside the trusted core budget, like `dos-authority`):

- `ActionBuilder::from_call(&CallRequest, &Classification, actor, nonce) -> ActionBytes`.
  Capability naming: MCP tool `tool:<server>/<tool>`; resource read
  `resource:<server>/<uri>`; model-delivered tool call `tool:llm/<name>`. Rights:
  `execute` for tools, `read` for resources. The fingerprint is computed once, by
  `dos_core::fingerprint::view`, the same function `dos_pep::check::run` uses.
- `Kernel::decide(&ActionBytes, chain, &[EvaluatorAnswer], now) -> Minted | Refused`.
  `Minted {decision_jcs, signature_hex, token_id}` follows the decision wire format v1 in
  `design/pep.md` (`v, kid, verdict, action_ref, action_binding, issued_at_ms, capability,
  token_id, token_expires_at_ms`, optional `transformed_payload`, `containment`,
  `capability_ids` (the `ValidChain::ids()` of the granting chain), `epoch`, `reason`).
  `token_id` is 128 random bits, hex. `token_expires_at_ms = now + 30_000` (decision and
  execution are adjacent; an Ask re-decides after approval).
- `Kernel` is the only holder of the decision signing key. The property RUST_REWRITE
  Phase 2 asks for ("mint happens only when the composed verdict is permitting") is checked
  on `Kernel::decide` by the proptest `never_signs_a_non_permitting_result`
  (`crates/dos-kernel/tests/kernel.rs`). There is no Kani harness for mint yet (the CI
  `kani` job covers `dos-core` and `dos-authority` only); a harness is open work.

`crates/dos-gateway` gains `TrustedPath` (struct, not a trait object on the hot path) that
owns `Kernel`, `Pep<KeysFromAnchors, SqliteRevocations, SqliteSpentStore, FileSink>` and the
evaluators. `dos_exec::DecisionEngine` stays as the seam the proxy calls; a new
`TrustedEngine` implements it and, on Allow, hands `Proxy::release` to the PEP as the effect.
Concretely `dos_exec` gets one new seam:

- `trait Mediator: Send + Sync { fn mediate(&self, req: &CallRequest, run: &mut dyn FnMut(&Map<String, Value>) -> Result<Value, String>) -> Result<Value, MediationRefusal>; }`
  described here in prose: the proxy passes the forwarding step as a closure; the mediator
  calls it at most once, from inside `Pep::execute`, with `Permit::payload()` (the signed
  `transformed_payload` for LIMIT). `Proxy::release` stops writing its own audit entry when a
  mediator is set (the PEP writes refused/intent/outcome), so there is one log format.

`dos-llm`: un-comment and build `engine_gate` as `TrustedGate: dos_llm::Gate` whose `govern`
calls `TrustedPath::submit` with an effect that only returns `Outcome::Allow(permit payload)`.
For a model response the effect is "deliver this tool call to the client". The token is spent
at delivery. `server` becomes `decision-os llm-proxy` in `dos-cli`.

### 2.2 How a policy verdict maps to the PEP lattice

`dos_decision::Decision` and the other evaluators become `dos_core::verdict::Verdict` values,
then `compose_with(authority, evaluators)` (meet, DENY absorbing, U-VETO):

| Source | Answer | Verdict |
|---|---|---|
| `dos-decision::evaluate` | `Allow` | ALLOW |
| | `Ask` | DEFER (guidance kind `consent_missing`) |
| | `Deny` | DENY |
| | policy broken (`PolicyEngine::fail_closed`) | DENY |
| learned file unreadable (`load_checked` Err) | any Allow | DENY (today's degraded mode, kept) |
| guardrail redaction (future) | rewrite needed | LIMIT with `transformed_payload` signed in the decision |
| sandbox profile (future) | sandboxed | CONTAIN with `containment.allowed_tools` |
| `BuiltinPdp::decide_owned` | `granted` | ALLOW |
| | `root_outside_domain`, `resource_not_covered` with no anchor covering the resource | DEFER (guidance `ownership_unclear`), never ALLOW |
| | any other code | DENY |
| ConsentEvaluator | valid record covers the action | ALLOW |
| | policy needs consent and none is valid | DEFER (`consent_missing`) |
| | record revoked, expired, spent, or for another action | DENY for that record; then as "none" |
| SovereigntyEvaluator | action touches `dos:` resources or the trusted path files | DENY |
| any evaluator | panics, times out, errors, answers off-lattice | DENY (U-VETO) |
| any evaluator | "cannot decide" | DEFER (undecidable: stop and ask) |

Consent is an evaluator input, not a grant: a valid consent cannot lift a DENY from
authority or sovereignty (meet). A policy Ask that the human approved becomes ALLOW only
because the ConsentEvaluator's answer joins the evaluator set after the approval, and the
policy evaluator is re-run with the approval id (today's `decide(req, Some(id))` contract).

The PEP's `Request.authority` is the `decide_owned` verdict computed in the same submit at the
same `now`, and `Request.evaluators` is the same evaluator list. The PEP re-meets them with the
signed verdict, so a decision minted under one set of answers cannot run under a weaker set.

### 2.3 The local human owner: anchor key and domain at install

Files (new `Home` paths in `dos_ui::home`, owner part outside the gateway home):

| Path | Content | Who writes | Agent user |
|---|---|---|---|
| `<owner_dir>/owner.key.enc` | owner Ed25519 seed, encrypted (see decision 2) | `decision-os owner init/rotate` only | cannot decrypt; in mode B cannot read |
| `<owner_dir>/recovery.txt` (printed, then deleted) | recovery seed as words | `owner init` | never stored on disk after init |
| `<kernel_home>/constitution.jsonl` | signed constitution versions (anchors, policy digest, settings) | kernel, from owner-signed updates | read only |
| `<kernel_home>/kernel.key` | kernel decision signing key, rotated | kernel | mode A: readable (residual risk); mode B: no access |
| `<kernel_home>/caps/` | root and leaf capability chains (JCS) | kernel | read only |
| `<kernel_home>/revocations.sqlite` | revoked ids, `min_epoch` per root kid, stop flag | kernel, from signed notices and local stop | no write |
| `<kernel_home>/spent.sqlite` | one-time tokens | PEP | no write |
| `<kernel_home>/consent/` | signed consent records | kernel, from the human channel | read only |
| `<home>/audit.jsonl`, `.anchor` | log | PEP | read only |

`owner_dir` is `%APPDATA%\decision-os\owner` on Windows, `~/.config/decision-os/owner`
elsewhere, and is never inside a gateway home or an MCP server's working directory.

Install flow (`decision-os install`, interactive only):

1. `owner init`: 32 bytes from `getrandom` (already a `dos-cli` dependency). The human sets a
   passphrase. The seed is wrapped (decision 2) and written with `create_new_file` (0600,
   O_EXCL). A second recovery seed is generated, shown once as words, and its public key is
   registered as a second human anchor with the same domain and a `recovery: true` flag (it can
   only sign rotations and stops, see 6.1).
2. The first constitution `{v:1, seq:0, prev:null, anchors:[{kid, key, kind:"human", domain,
   label, recovery:false}, {recovery anchor}], kernel_keys:[...], policy_digest, settings}` is
   signed by the owner key and appended to `constitution.jsonl`. Default domain:
   `["resource:*", "tool:*"]`, written explicitly so it is visible in review. `dos:*` is never
   in a default domain (U-SOVEREIGN, 6.6).
3. `owner grant`: `issue_root(owner_key, Grant{subject: kernel kid, resources: domain, rights:
   {delegate, execute, read}, expires_at_ms: now + 30 days, epoch: current})`. The kernel then
   mints leaves with `delegate(root, kernel_key, Grant{subject: "agent:<client>", resources
   narrowed by the profile, rights {execute, read}, expires: now + 24 h})` and renews them
   itself inside the root's lifetime. When the root expires the agent loses all authority
   until the human renews (`owner renew`): authority decays without the human.
4. The owner key is zeroized after signing. It is needed only for widening actions: init,
   grant, renew, rotate, constitutional updates, resume after stop, standing consent.

Mapping to the theory: `owns(H,R)` is "R is covered by the domain of human anchor H";
`human_owner(H,M)` is "the chain whose leaf subject is M verifies owned to anchor H";
`explicit_delegation(H,M,R)` is "that chain's leaf covers R with the right". All three are
`verify_chain_owned` plus `BuiltinPdp::check`.

Which keys the PEP trusts for decisions: `KeysFromAnchors: KeyStore` returns the kernel key
for `kid` only if the current constitution lists it in `kernel_keys` with a validity window
covering `now`. The PEP never trusts a key the owner did not list.

Rotation:

- Kernel key: every 7 days or on demand. The new kernel kid is added by a constitutional
  update; the old one keeps verifying until its `not_after` (30 s of token lifetime is enough
  overlap). Because adding a kernel key widens trust, this needs the owner signature; the
  kernel prepares the update and the owner signs it at the next `owner renew`.
- Owner key: `owner rotate` signs an update with both old and new key (or with the recovery
  key alone when the old key is lost), bumps `min_epoch(old kid)` so every chain under it
  dies (U-EPOCH), and re-issues the root under the new key.
- Compromise: `decision-os stop` (6.2) first, then rotate with the recovery key.

What the agent process can and cannot reach:

- Can: read the policy, the constitution, the audit log, its own pending guidance requests;
  propose actions; see refusal reasons.
- Cannot: read the owner seed (encrypted; the passphrase never enters a gateway process);
  write anything under `<kernel_home>` or `<owner_dir>`; resolve its own approvals; record
  consent; lift a stop; extend a domain; change policy; read `kernel.key` (mode B only).
- Honest limit: in mode A (in-process, same OS user) the agent's OS user can read
  `kernel.key` and the approvals directory, and can edit its MCP client config to drop the
  wrapper. Mode A defends against the model (prompt-injected calls that go through the
  gateway), not against a hostile local process. Mode B (2.6, 3) closes key custody and
  approval forgery; bypass of the gateway is closed only for tools whose credentials live in
  the kernel service (U-MEDIATE is a deployment property, stated as such).

### 2.4 Where approvals and learned choices become consent records

Consent record v1 (signed, domain `consent`, JCS, strict parse, unknown members refused):

```
{"v":1, "kid":<kernel kid>, "consent_id":<64 hex, computed>, "principal":<owner anchor kid>,
 "actor":"agent:<client>", "resource":"tool:<server>/<tool>", "rights":["execute"],
 "scope":"once"|"standing", "action_binding":<fingerprint, required for once>,
 "shown_digest":<sha256 of the exact prompt text shown>, "channel":"cli"|"dashboard",
 "granted_at_ms":<int>, "expires_at_ms":<int>, "epoch":<int>}
```

- One-time approval (`decision-os approve <id>`, dashboard Approve): the kernel builds the
  prompt text itself from the action (server, tool, canonical args, reason, which owner domain
  item covers it). It never shows agent-supplied text as its own (tool descriptions from the
  upstream are marked "from the server"). The approval writes a `once` record bound to the
  action fingerprint; the ConsentEvaluator spends it in the spent store under
  `consent:<consent_id>` so one approval releases exactly one call (today's RT-GW-02 property,
  now cryptographic).
- "Always allow" (`approve --always`, `learned.json` allow): a `standing` record without
  `action_binding`, default expiry 90 days, owner signature required (it widens authority for
  an open set of future actions). "Always deny" stays a plain learned deny: narrowing needs no
  signature.
- Validity mapping: informed (`shown_digest` of a kernel-built prompt); voluntary and not
  coerced (only a human channel can write: CLI with a TTY in the owner's session, or the
  loopback dashboard with its token; never the agent socket); specific (actor, resource,
  rights, and the binding for `once`); revocable (`decision-os consent revoke <id>` writes the
  id to the revocation store, checked on every use); competent (principal is a human anchor
  whose domain covers the resource); not deceived (prompt built from the signed action).
- Migration: existing `learned.json` allow entries are not honoured once the trusted path is
  on, until `decision-os consent import` shows each one and the owner signs. Deny entries keep
  working unchanged (decision 5).

### 2.5 How revocation reaches the live path

- New backend `dos-store::SqliteRevocations: RevocationSource` (tables `revoked(id, at_ms)`,
  `min_epoch(root_kid, epoch)`, `stop(state, since_ms, by)`), opened under the same
  cross-process lock discipline as `SqliteSpentStore`. Ingests only
  `dos_authority::revocation::SignedRevocation` that `verify` against the constitution's
  anchors, plus local narrowing commands (6.2).
- Read on every call, twice: by `verify_chain_owned` (step 6, `any_revoked(all chain ids)`)
  inside `Kernel::decide`, and by `dos_pep::check::run` row 21 (`capability_ids` + token id,
  `min_epoch(kid)`). The second read closes the window between mint and execute. No cache:
  one indexed read per call (to benchmark, 3.3).
- An error from the store is `revocation_unavailable` (Indeterminate): refuse, never allow.
- Revoking the root id or bumping `min_epoch` kills every descendant chain at the next call,
  including decisions already minted (U-REVOKE).

### 2.6 Process layout (the choice, details in 3)

Target is mode B: one `decision-os kernel` service per machine, running under its own OS
account (Windows service account, launchd daemon user, systemd `DynamicUser`), owning
`<kernel_home>` with an ACL that denies the agent's user. Agent-facing processes
(`decision-os mcp-proxy`, `decision-os llm-proxy`) are thin relays that speak a framed JCS
protocol over a named pipe or Unix socket; the kernel checks the peer's OS credentials. The
kernel launches upstream MCP servers itself, so the effect runs inside `Pep::execute` in the
process that holds the tool handles.

Mode A (in-process, same as today's process layout) ships first, behind the same
`TrustedPath` API, so every call gets binding, one-time spend, owner chains, consent records,
revocation and the PEP log format now; the move to B changes where `TrustedPath` runs, not
what it does.

## 3. Two approaches and the choice

**A. In-process trusted path.** Every `mcp-proxy` and `llm-proxy` process links
`dos-kernel` and `dos-pep` and calls them directly. Shared state (spent store, revocations,
audit log) is cross-process (sqlite under lock, `FileSink` with one lock file).

- For: smallest change (fits today's `build_proxy`), no IPC, no service install, all
  platforms identical, testable with the existing fake MCP server.
- Against: the decision key and approval files are readable and writable by the agent's OS
  user, so a hostile local process can mint decisions or forge approvals. The PEP's
  signature check then proves only "some process of this user signed it".

**B. Kernel service with thin relays.** As 2.6.

- For: real key custody; approvals and consent only from human channels; the agent cannot
  lift a stop or edit policy; upstream servers launched by the kernel give U-MEDIATE for
  their effects; one spent store and one audit writer.
- Against: per-OS service install and ACL code in `dos-install`; an IPC protocol to specify,
  fuzz and red-team; one more hop per call; the kernel becomes a single point of failure
  (which is correct: unreachable kernel means refuse).

**Choice: B as the target, reached through A.** A first (PRs 1 to 13 in section 5) because
it puts every live call through the proved pipeline at once and keeps PRs small; B next
(PRs 14 to 17) because without it the theory's corrigibility requirement ("the override is
not transferable to a machine") is not met on a single-user machine. Both use the same
`TrustedPath::submit` contract and the same vectors, so B is a transport change.

### 3.1 Latency budget

Measured (`docs/PROJECT.md` 4.1, i5-7300U, release): Ed25519 sign 26 us, `verify_strict`
60 us, strict parse of a 190-byte action 5 us, fingerprint 5.8 us, PEP crypto path 55 us.
Not measured: policy evaluation, spend, audit append, sqlite reads.

Added per call by the trusted path, estimated from the code:

| Step | Work | Estimate |
|---|---|---|
| Action build + fingerprint | `fingerprint::view` | 6 us |
| Owner chain | `verify_chain_owned`: one `verify_strict` per link, 2 links (root, leaf) | 120 us (cacheable per chain id and revocation generation, never across a revocation write) |
| Revocation reads | 2 indexed sqlite reads (kernel, PEP) | 20 to 200 us |
| Mint | JCS + sign | 30 us |
| PEP checks | parse, verify, fingerprint (rows 1 to 23) | 55 us |
| Spend | `SqliteSpentStore::try_spend`, one durable insert | 1 to 10 ms (fsync bound; NTFS `FlushFileBuffers` slower) |
| Audit | refused, or intent + outcome. Today: 1 append per call. PEP: 2 on the executing path, each a `sync_all` plus `FileAnchor` atomic replace | +1 append, 2 to 15 ms |
| Mode B only | pipe or socket round trip with JCS framing | 50 to 300 us |

CPU: about 0.25 ms. Durable writes: one spend and one extra audit append, so the estimate is
about 3 to 25 ms added per call, dominated by fsync. Proposed budget (decision 13): added p50
at most 10 ms and p99 at most 50 ms on the reference laptop, excluding human waits. Model tool
calls take seconds; MCP tool calls are usually tens of ms or more.

If over budget, in order: cache verified chains (keyed by chain ids and the revocation
generation); write the `outcome` entry without blocking the response (it is after the effect;
`unknown_outcomes` already covers a crash); group-commit spend and intent under one lock. The
intent entry and the spend must stay durable before the effect.

What to benchmark (PR 12, committed this time, not a throwaway): a release-mode harness in
`crates/dos-gateway/examples/bench_trusted_path.rs` that reports median, p95, p99 over 10,000
calls for: `dos_decision::evaluate` (default profile and a 100-rule policy);
`verify_chain_owned` at 2 and 16 links; `Kernel::decide`; `Pep::execute` with memory, file
and sqlite spent stores; `FileSink::append` with `FileAnchor`; end to end `tools/call`
through `dos-exec-fake-mcp`, legacy path vs trusted path, with 1 and 8 proxies sharing one
home; a `dos-llm` stream with 10 tool calls; and in mode B the IPC round trip. Run on Windows
NTFS (this machine) and Linux ext4 (CI), and record the numbers in `docs/PROJECT.md`.

## 4. Failure modes (each must refuse; nothing reaches the upstream or the client)

Ownership and authority:
1. No owner initialised: every call DEFER with guidance `ownership_unclear` ("run
   `decision-os owner init`"); never the legacy allow path.
2. Constitution missing, unparseable, signature invalid, `seq` gap or `prev` mismatch: DENY all.
3. Anchor kind `machine`, empty or malformed domain, root outside domain (existing
   `AuthorityError` codes): DENY.
4. Leaf for another actor, resource not covered, rights not covered: DENY (or DEFER
   `ownership_unclear` when no anchor's domain covers the resource at all).
5. Root or leaf expired, epoch stale, any chain id revoked: DENY.
6. Chain store unreadable: DENY.

Consent:
7. Consent record with bad signature, unknown kid, wrong domain, unknown member: ignored as
   consent; the call is DEFER if consent is required.
8. `once` consent for another fingerprint, already spent, expired, revoked: not valid.
9. Approval resolved by a process that is not a human channel (mode B: wrong peer
   credentials; mode A: file written without the kernel's signature): not valid.
10. Standing consent without an owner signature: not valid.

Verifier and policy:
11. Policy unparseable: DENY all (`PolicyEngine::fail_closed`, kept).
12. Evaluator error, timeout, panic, off-lattice answer: DENY.
13. Evaluator cannot decide (undecidable): DEFER, never ALLOW.
14. Action on `dos:` resources (policy, constitution, kernel home, client MCP config,
    audit log, the `decision-os` binary): DENY, whatever the policy says.
15. Observe mode configured in a production build: refuse to start (decision 6).
16. Constitutional update not signed by a current human anchor, or weakening without an
    explicit owner acknowledgement, or failing the policy verifier: not activated; the
    previous version stays active; audited.

Kernel and PEP (the existing refusal table, now live):
17. Every row of `design/pep.md` (31 codes), in particular `binding_mismatch` when the
    forwarded arguments differ from the decided ones, `already_spent` on replay, `expired`,
    `revoked`, `stale_epoch`, `limit_without_payload`, `contain_not_allowed`.
18. Kernel signing key unreadable: no mint, DENY.
19. Spent store, revocation store, key store or audit sink unavailable: Indeterminate refuse.
20. Mode B: kernel unreachable, protocol frame malformed, oversized, or the peer is not an
    expected relay: the relay refuses every call.

Stop and corrigibility:
21. Stop flag set (or stop state unreadable): DENY all, including calls already decided and
    pending approvals; approvals in flight are cancelled.
22. Any attempt to resume without an owner signature: stop stays.

Model gateway:
23. Unsupported encoding, unparseable body, malformed stream, oversize (existing
    `dos_llm::Refusal`): not delivered.
24. A tool call in a model response refused by the PEP: removed with the note (existing
    `gate::judge` behaviour).

## 5. Migration plan (small PRs, each under about 400 lines, tests first)

Each PR runs the CLAUDE.md task loop (design note, failing tests, code, red team, verifier).
"Tests first" means the listed tests are committed failing before the code.

| PR | Scope | Tests first | Lines |
|---|---|---|---|
| 1 | This design + ESCALATION entries E17 to E32 | none (docs) | ~500 docs |
| 2 | `dos-store::SqliteRevocations` and `MemoryRevocations: RevocationSource`; ingest `SignedRevocation`; stop table | revoked id seen by a second process; `min_epoch` raise; store missing or locked is `Err`; forged notice refused | 300 |
| 3 | `dos-kernel` crate: `ActionBuilder` and capability naming | fingerprint from the builder equals `dos_core::fingerprint::view` and the PEP's `binding` on 1,000 proptest calls; `tool`/`capability` ambiguity refused | 250 |
| 4 | `Kernel::decide` mint (decision wire v1) | DENY and DEFER never mint (proptest; a Kani harness is not written yet); minted decision passes `Pep::execute`; one bit flipped in any field refuses with the table code | 350 |
| 5 | Owner provisioning: `decision-os owner init/show`, constitution v1 format, `KeysFromAnchors` | in a throwaway HOME: init twice refuses; seed file 0600; constitution verifies; machine anchor refused; agent-visible files contain no seed bytes | 380 |
| 6 | Root and leaf issuance, `owner grant/renew`, leaf auto-renew | expired root denies every call; leaf never wider than root; renew without owner key refuses | 300 |
| 7 | `TrustedPath` in `dos-gateway` and the `Mediator` seam in `dos-exec` (mode A), behind `[trusted_path] enabled` (default off) | wire.rs: denied call never forwarded; forwarded args equal signed payload; replayed decision refused; revocation between mint and execute refuses; audit has refused/intent/outcome and verifies | 390 |
| 8 | `PolicyEvaluator` and the verdict mapping of 2.2; typed guidance (`kind` in the approvals record: `ownership_unclear`, `consent_missing`, `rule_conflict`, `undecidable`) | each mapping row; Ask without approvals refused; undecidable never allows | 300 |
| 9 | Consent records (`Domain::Consent`), approve writes `once` records, ConsentEvaluator with spend | approval for call A does not release call B; spent consent refused; edited consent file refused; consent cannot lift a DENY | 380 |
| 10 | `decision-os stop/resume/revoke/consent revoke`; stop checked in `Kernel::decide` and as a PEP evaluator | stop denies pending and new calls; resume without owner signature refused; stop works with the kernel key unreadable | 300 |
| 11 | Observe mode: shadow evaluation of a candidate policy; enforce-only in release builds | observe in policy.toml in a release build refuses to start; shadow verdicts appear in audit as `shadow`, never change the outcome | 250 |
| 12 | Benchmark harness (3.1) and numbers in `docs/PROJECT.md` | harness runs in CI (no thresholds yet) | 250 |
| 13 | Flip: trusted path on by default; `PolicyEngine` direct path removed from `build_proxy`; `verify_chain` owned-only (E15); `dos-llm` `TrustedGate` + `llm-proxy` command | e2e.rs installed binary: every call has a decision digest in the log; legacy flag gone; llm vectors still byte-identical when nothing is refused | 380 |
| 14 | Kernel IPC protocol spec (`spec/kernel-ipc.md`) and codec with fuzz target | malformed, oversized, duplicate-key frames refused; fuzz builds | 350 |
| 15 | `decision-os kernel` service loop on the codec; relays in `mcp-proxy` | relay refuses when kernel absent; wrong peer refused | 380 |
| 16 | Per-OS service install and ACLs in `dos-install` (throwaway HOME rules apply) | agent user cannot read `kernel.key` or write `consent/` (Linux CI with two users; Windows in CI) | 400 |
| 17 | Kernel launches upstream MCP servers; credentials moved to the kernel home | effect runs only via `Permit`; relay never sees the server's env | 350 |
| 18 | Constitution updates and the policy verifier (6.1) | weakening update without acknowledgement refused; machine-signed update refused; activation audited | 390 |

Later (Phase 7, not in this plan's line budget): SovereigntyEvaluator heuristics beyond the
`dos:` namespace, guardrail port (LIMIT/CONTAIN producers), federation feeds (6.4),
transparency log anchoring, client hook integration for built-in client tools.

## 6. Governance

### 6.1 Constitutional updates (policy, anchors, settings)

- The constitution is the append-only `constitution.jsonl`. Each line:
  `{"v":1, "seq":n, "prev":<sha256 of line n-1 or null>, "body":{anchors, kernel_keys,
  policy_digest, evaluators, settings, federation}, "weakens":[...], "signers":[{kid,sig}]}`
  with the signatures over JCS under a new domain `constitution` (decision 3: a closed-set
  change to `dos_core::sign::Domain` and `spec/sign.md`).
- Who may sign: a current human anchor whose domain covers every resource the update touches.
  An update touching anchors or `kernel_keys` needs the owner key (or the recovery key for a
  rotation or stop). No machine key can sign an update; the kernel can only prepare one.
- Before activation the policy verifier runs (`dos-decision::verify_update(old, new) ->
  UpdateReport`): (a) the new policy parses and has no rule shadowed by an earlier rule of the
  opposite decision on the same pattern (report as `rule_conflict`); (b) non-weakening: for a
  probe set (every policy vector, every rule pattern, every learned key, every tool seen in
  the audit log in the last 30 days) the new verdict is at least as strict as the old (by
  `meet`); every probe that gets weaker must be listed in `weakens` by the signer, otherwise
  the update is refused; (c) the compiled-in floor cannot be configured away at all: PEP
  checks, the `dos:` sovereignty rule, fail-closed on errors, stop handling.
- Self-modification: an update that weakens the verifier (removes an evaluator, lowers a
  `min_epoch`, widens a domain, adds a kernel key, enables shadow mode) is always a listed
  weakening and needs the owner signature; a machine cannot produce one.
- Activation writes an audit entry `kind:"constitution"` with `seq`, body digest, signer kids
  and the `UpdateReport` digest, before the new version takes effect.

### 6.2 The non-transferable human override

Principle: narrowing is cheap, widening is signed.

- Stop: `decision-os stop` sets the stop state in the revocation store. It needs only the
  human's local session (mode A) or the owner's OS account (mode B: the CLI talks to the
  kernel over an owner-only pipe), not the passphrase, because it can only deny. Every proxy
  and the kernel check it on every call; pending approvals are cancelled.
- Physical fallback: a stop file in `<owner_dir>/STOP` is also honoured (deny-only; an agent
  that creates it can only cause refusals, and in mode B cannot delete it).
- Restrict and revoke: `decision-os revoke <cap-id|consent-id>`, `owner restrict` (narrow a
  domain): signed notices or local narrowing, applied at the next call.
- Resume, widen, grant, standing consent: owner signature only.
- Audit: the log is readable by the owner at all times; `decision-os audit verify` exists.
- Non-transferable: no right in `dos_authority::Right` lets a machine sign revocations,
  stops or constitution updates. `SignedRevocation::verify` already accepts only trust
  anchors; the stop path never consults a capability. A machine-kind anchor cannot root a
  chain (OWNER-DOMAIN).

### 6.3 Guidance and conflict request types

`GuidanceRequest` (extends the approvals record in `dos_ui::approvals`, new `kind` member):

| kind | raised when | human options |
|---|---|---|
| `ownership_unclear` | no anchor domain covers the resource, or two anchors' domains both cover it | grant once, extend domain (signed update), deny |
| `consent_missing` | policy Ask, or consent required and no valid record | approve once, approve standing (signed), deny, deny always |
| `rule_conflict` | evaluators disagree in a way the policy marks as conflict (an explicit allow rule and an explicit deny from another evaluator), or the verifier found shadowed rules | pick, or fix the policy (signed update) |
| `undecidable` | an evaluator answers "cannot decide" | approve once, deny |
| `authority_expired` | root capability expired | renew (signed) |

Every guidance request is DEFER on the lattice and `Class::Deferred` at the PEP. While it
waits nothing runs. No answer before the timeout is a refusal. A contradiction is never
resolved by default to ALLOW.

### 6.4 Federation and jurisdiction

- Multi-owner on one machine: several human anchors in one constitution. Overlapping domains
  are allowed only when the update says how (joint: both owners' consent records required;
  or one owner listed as primary). Otherwise the overlap is `ownership_unclear`.
- Cross-organisation delegation: organisation A's anchor issues a root over A's resources to
  organisation B's kernel kid; B's kernel narrows to its agents with `delegate`. B's PEP
  trusts A's anchor only through B's constitution (a signed `federation` entry naming A's
  anchor, domain and feed). Attenuation keeps B inside what A granted.
- Revocation propagation: each organisation publishes signed revocation notices and
  `min_epoch` statements in an append-only feed with signed heads. A verifier accepts a chain
  rooted at a foreign anchor only if its copy of that feed is newer than
  `max_revocation_age_ms` (default 5 minutes); older is `revocation_unavailable`
  (Indeterminate, refuse).
- Transparency anchoring: audit heads (`dos_audit::Anchor`), constitution heads and
  revocation feed heads are published to an external append-only log (closes E-A1 for
  deployments that enable it).
- Jurisdiction: an anchor may carry `jurisdiction` (ISO 3166 code). Policy can deny by it;
  a chain whose anchor and actor sit in different jurisdictions with conflicting policy is
  `rule_conflict`, never resolved by default.

### 6.5 Machine-coalition bound

- No root at a machine (OWNER-DOMAIN, proved). So the union of authority held by all machines
  is inside the union of the owners' explicit delegations (U-ATTEN).
- Depth: adopt E16 `remaining`; leaves issued to agents get `remaining = 0` (no further
  delegation) unless the owner signs otherwise.
- No machine holds `delegate` together with `policy_modify` or `spawn` on any resource.
- Actions whose target is another agent principal (send instructions, grant, spawn) are
  DEFER unless a standing consent names that pair.
- Cumulative ceilings per owner across all agents (CS-2, E6.3): a sliding-window count of
  executed calls per owner and per resource class, checked as an evaluator. A coalition of
  agents shares one owner budget, so splitting work across agents gains nothing.

### 6.6 New invariant U-SOVEREIGN (needs the owner, it is an invariant change)

No capability whose leaf subject is a machine covers a `dos:` resource, and the
SovereigntyEvaluator maps every action that writes the trusted path's files (policy,
constitution, kernel home, owner dir, audit log, MCP client configs, the binary) to `dos:`
resources. Checked in `verify_chain_owned` (new refusal code `sovereign_resource`) and by the
evaluator. Lean: `machine_never_covers_dos` next to `owned_chain_within_domain`.

### 6.7 Observe mode

*Correction 2026-12-26: the next paragraph describes the code before trusted-path-1. The gateway
engine no longer lifts a Deny or an Ask in observe mode; the oracle-shaped PDP
(`authority_verdict`) does not either since the owner decision on ESCALATION.md E45
(2026-12-29).*

Today observe turns every DENY and Ask into ALLOW (`engine.rs`). That is the emergency
suspension of the axioms the theory forbids. Two options:

1. Keep it, but only with an owner-signed constitution setting `observe: {expires_at_ms <=
   now + 24 h, servers: [...]}`, every audit entry during it carrying `"observe": true`, a
   stderr warning on every call, and the PEP still minting and spending (so binding and audit
   stay real).
2. Remove it from production builds and replace it with shadow mode: the candidate policy is
   evaluated next to the active one, its verdict is logged as `shadow`, and only the active
   policy decides.

Recommended: 2. It gives the same "try a policy before enforcing it" value without ever
allowing what the active policy refuses.

## 7. Open owner decisions (ready to append to ESCALATION.md as E17 onwards)

1. **E17: proceed before Phase 7.** RUST_REWRITE ground rule 6 says no new features until
   Phase 7. Wiring the PEP, authority and kernel is the MODEL.md contract, not a feature, but
   consent records, constitution updates, stop and shadow mode are new. Recommend: approve
   PRs 2 to 13 now as completing the model; hold federation for Phase 7.
2. **E18: owner key custody.** (a) passphrase-wrapped file (argon2id + XChaCha20-Poly1305,
   two new dependencies outside the core), (b) OS keystore (DPAPI, Keychain, Secret Service:
   readable by any process of the same user on Windows without a prompt), (c) hardware token
   only. Recommend: (a) now with a printed recovery seed; (c) as an option later.
3. **E19: new signing domain `constitution`.** Change to `spec/sign.md` and
   `dos_core::sign::Domain` (closed set). Recommend: approve.
4. **E20 (answers E6.1): consent.** Signed consent records, checked by the kernel as an
   evaluator input whose requirement comes from policy, not in `dos-pep`. Recommend: approve.
5. **E21: learned "always allow" migration.** Existing allow entries are not honoured on the
   trusted path until re-signed via `consent import`; deny entries keep working. Recommend:
   approve (users see more prompts once).
6. **E22: observe mode.** Recommend option 2 of 6.7 (remove from release builds, add shadow
   mode).
7. **E23 (closes E15): `verify_chain` owned-only** at PR 13. Recommend: yes; no external users.
8. **E24: invariant U-SOVEREIGN** (6.6), a new invariant and a new refusal code. Recommend:
   approve.
9. **E25 (answers E13.1): U-AUDIT reading.** The live path will write refused, or intent plus
   outcome. Recommend: accept intent/outcome; it is what makes crashes visible.
10. **E26: unclear ownership is DEFER, not DENY,** and an install without an owner defers
    every call with the instruction to run `owner init`. Recommend: approve (the theory says
    clarify; DEFER never runs anything).
11. **E27: default lifetimes.** Root capability 30 days (owner renews), leaf 24 hours (kernel
    renews), decision token 30 seconds, standing consent 90 days, kernel key 7 days.
    Recommend: approve.
12. **E28: scope of "every machine action".** Tools built into the client (shell, file edit
    in Claude Code, Codex) never pass through the gateway. Options: claim only "every MCP and
    model-API tool call"; or add client hook integrations later. Recommend: state the narrower
    claim in README now; hooks in Phase 7.
13. **E29: latency budget.** Added p50 at most 10 ms and p99 at most 50 ms per call on the
    reference laptop, measured by the PR 12 harness. Recommend: approve; revisit after numbers.
14. **E30: stop semantics.** Local stop needs no key (deny-only), resume needs the owner
    signature, `<owner_dir>/STOP` honoured as a fallback. Recommend: approve.
15. **E31 (with E16): coalition bound.** Adopt the `remaining` depth counter, agent leaves at
    `remaining = 0`, and per-owner cumulative ceilings (answers E6.3 yes). Recommend: approve.
16. **E32: target process model.** Mode B (kernel service, separate OS account, kernel
    launches upstream servers) as the target after mode A ships. Recommend: approve; until B,
    document that mode A defends against the model, not against a hostile local process.
