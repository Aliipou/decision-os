# CEE gap analysis: findings (gap matrix)

Constitutional Execution Enforcement (owner brief 2026-12-22) checked against the code and proofs
that exist today. Discovery only: no production code was written, nothing was built, no proof
was re-run by this agent. Every "PROVED" below names a theorem in a Lean model and is a MODEL
proof; none is a proof about the Rust code. Commands and SHAs: `reproduction.md`.
Machine-readable version: `status.json`. Design and the new obligations: `design.md`.

Refs inspected (full SHAs in `reproduction.md`): decision-os `rust/integrate` faf0415 (this
worktree's base), PR branches #17 `task/trusted-path-1` caaf501, #18 `task/broker` a6627d5,
#29 `infra/effect-mediation-ready` fd2e1e4, #37 `task/os-boundary` ecee7ab, #42
`fix/pep-durable-clock` a88da63, #43 `verif/methods-a` 3f65b37, branch `task/constitution`
37ae394 (no PR), local F1 model `formal/f1-stack` 41578fc (D:\dos-wt\f1, NOT pushed, no CI
run), sluicegate `main` 80b28ed. Gap inventory: the 104-row E2E list (E2E-01..E2E-104, owner's
Desktop `claude.md`), `docs/GAP_LEDGER.md` (local, worktree gap-ledger), `spec/KNOWN_GAPS.md`,
`spec/INVARIANT_MAP.md`, oracle `docs/BYPASS_INVARIANTS.md` and `docs/THREAT_MODELS.md`.

## Classes

- **EXISTS-REUSABLE**: code exists, is tested, and can be reused as-is for CEE.
- **TESTED-NOT-PROVED**: code exists with tests; no proof covers it (or only an assumption).
- **PROVED**: a Lean theorem covers it in a model (named), CI run given if known.
- **MUST-FIX**: exists but is wrong, unwired, unmerged, or weaker than CEE needs.
- **MUST-WRITE-NEW**: nothing exists.

## Headline: the mediation gap is real (verified)

On `rust/integrate` faf0415 no crate depends on `dos-pep`, `dos-store` or `dos-authority`:

- Cargo edges: `dos-gateway/Cargo.toml:14-19` = consent, core, audit, decision, exec, ui.
  `dos-exec/Cargo.toml:24` = core only (dos-audit is dev-only, :29). `dos-cli/Cargo.toml:21-27`
  = core, audit, decision, exec, install, ui, gateway. No other crate names pep/store/authority.
- `grep -rn "dos_pep|dos_store|dos_authority"` over `crates/**/*.rs` and `Cargo.toml` outside
  those three crates: **0 hits**.
- Live path: `dos-exec/src/proxy.rs:737` `self.engine.decide(&req, None)` (unsigned
  `dos_exec::Verdict`, `decision.rs:22-35`) then `proxy.rs:842-889` `release`: writes an
  `AuditEvent {tool, verdict, reason, executed}` (`decision.rs:130-137`, no fingerprint, no
  args digest, no decision) and forwards the call upstream. No signature, no token, no spent
  store, no fingerprint check, no capability chain.

Consequence: the F1 theorem `Stack.no_unauthorized_effect` (Stack.lean:989 @41578fc) does not
apply to the shipped binary. Its `Reach` (Stack.lean:233-296) admits effects only after
`spend` -> `prepare` -> `effect`, or via `agent` steps excluded by `Mediation`. The legacy
forward is a third kind of step the model does not contain. PR #17 adds the trusted path
(`Mediator`, `TrustedPath`: minter -> kernel decision -> `Pep::execute`, forwarding
`Permit::payload`), but `GatePath::Legacy` stays `#[default]` (caaf501
`crates/dos-gateway/src/lib.rs:78-83`; flip is owner decision E33). PR #18's broker calls
`Pep::execute` (a6627d5 `crates/dos-broker/src/lib.rs:222-238`) but is not wired into the
gateway (no gateway file in its diff).

A second consequence: PR #37's `Boundary.confined_external_effects_via_pep` (ecee7ab
`formal/os-boundary/Boundary.lean:219`) proves confined tool processes reach the world only
through the "PEP channel", which in code is the gateway's stdio pipe (design/os-boundary.md,
fd table). On the default path that pipe leads to the unsigned proxy, not the PEP. #37's
guarantee composes into F1 only after #17 is on by default.

## Matrix: mechanisms A-F

| ID | Item | Class | Evidence (file:line @ref) | Closed by |
|---|---|---|---|---|
| A1 | Constitution layers in the decision model: layer 0 frozen, a change needs its layer's signer, a learned change never widens | PROVED | `formal/core-v2/CoreV2.lean:608` `layer0_frozen`, `:611` `change_needs_layer_signer`, `:620` `learned_change_never_widens` @faf0415; CI formal run 51035675911 (success, head faf0415) | done (model) |
| A2 | Layer-0 axioms in code (A0.1 control files, A0.2 no suspension, A0.3, A0.4) | MUST-FIX | Only on `task/constitution` 37ae394 (`crates/dos-decision/src/constitution.rs:26` `AXIOMS`, `:163` `decide`), no PR, not on integrate. A0.1 is a lexical check on argument strings (design/constitution.md 1.1), not on the resolved resource | open a PR from task/constitution (ledger TF10) |
| A3 | Amending the constitution separate from authorizing operations (owner-signed policy, `constitution` signing domain) | MUST-WRITE-NEW | `policy.toml` unsigned; ledger TP-E19 "not started (owner)"; `dos_core::sign::Domain` has no constitution domain (sign.rs:38) | owner decision TP-E19, then new task |
| A4 | Axioms re-checked at execution, independent of the signed decision ("valid signature does not permit violating axioms") | MUST-WRITE-NEW | `Pep::execute` (dos-pep/src/lib.rs:130-175) checks signature, binding, verdict meet, expiry, revocation, token; no axiom predicate. The seam exists: `Request.evaluators` deny-only verdicts (lib.rs:39-40), proved lower-only (`formal/pep/Pep.lean:111` `final_rank_evaluator`) | new (design.md N2) |
| B1 | Decision bound to exact action (actor, capability, purpose, labels, action_ref, payload) | EXISTS-REUSABLE | `dos-core/src/fingerprint.rs:60-112`; PEP `BindingMismatch`; `dos-pep/tests/attacks.rs:26,117` (KNOWN_GAPS SG-3, CI rust-strict 46209544177); #29 `axiom_breakers.rs` | done |
| B2 | Typed effect + resource per tool (owner-signed connector manifest, `Plan {effect, resource}`) | EXISTS-REUSABLE | a6627d5 `crates/dos-broker/src/manifest.rs`, `lib.rs:80-86` `Plan`, `:199-218` `plan`/`perform` share `prepare`; `Domain::Connector` (design/broker.md 3.1). fs + http only | PR #18 |
| B3 | Quantity per call (bytes read/written, request/response size, timeout) | TESTED-NOT-PROVED | a6627d5 `fs.rs` `max_bytes` checks (read :454-463, write :495), http `max_request_bytes`/`max_response_bytes`; tests `fs_adversarial.rs`, `http.rs` | PR #18 |
| B4 | Cumulative ceilings (per session / owner) | MUST-WRITE-NEW | INVARIANT_MAP CS-2 "needs Ali"; ledger E6-vs-TP-E31 contradiction (E6.3 out of scope vs TP-E31 per-owner ceilings) | owner decision first |
| B5 | Time bound (token expiry against a clock that cannot go back, across restart) | MUST-FIX | Model PROVED: F1 `PepOblig.grant` `pNow st t < exp` (Stack.lean:326-336); `formal/pep/Pep.lean:298` `no_second_grant`. Code: RT-4 confirmed (in-memory `high_water`, dos-pep/src/lib.rs:100,114-119) | PR #42 |
| B6 | Preconditions (state the decision assumed, e.g. file unchanged) | MUST-WRITE-NEW | No precondition field in decision or connector manifest. CoreV2 `Attest.sourcesCurrent` is decision-time only | defer (P2, design.md) |
| B7 | Side-effect ceiling: an effect not declared is refused; unknown effect never runs | MUST-FIX | Decision-time model PROVED: `CoreV2.lean:1414` `v_td3_effects_self_declared` (unattested effects DEFER), `:1421` `v_td3_effects_understated`. Code: broker design keeps `Unknown` = "audit ALLOW with effect unknown_effect, forward as today" (a6627d5 design/broker.md:109). Violates "uncertain state -> no new privileged effect" | PR #18 follow-up + flip |
| B8 | Capability chains (owner-anchored, attenuating) on the live path | MUST-FIX | Model PROVED: `formal/authority/Authority.lean:264` `grants_within_root`, `:380` `owned_chain_within_domain`, `:404` `machine_anchor_refused` (CI 51035675911). Code: `dos-authority` has no dependent (headline). PR #17 kernel uses policy verdict as authority ("capability chains: later PR 6") | TP plan PR 6 (not opened) |
| C1 | Gateway and executor call the PEP (mediation gap) | MUST-FIX | Headline section | PR #17 + flip of default (E33) |
| C2 | Effect closure only callable with a PEP-built `Permit` (type-level mediation) | EXISTS-REUSABLE | `dos-pep/src/lib.rs:57-63` private fields; broker `perform(permit)` a6627d5 lib.rs:204 | done |
| C3 | OS boundary: confined tool processes have no world effect except the gateway channel (Linux) | PROVED | ecee7ab `formal/os-boundary/Boundary.lean:184` `confined_permitted_not_world`, `:219` `confined_external_effects_via_pep`; real-process tests `os_boundary_linux.rs`, `rt37*`. Model of the kernel (`Enforces` hypotheses), Linux only; Windows/macOS refuse (design/os-boundary.md:66,314). CI run not checked by me. Meaningful only with C1 | PR #37 |
| C4 | The agent host itself (LLM client, its shell/file tools) is confined | MUST-WRITE-NEW | #37 confines tool processes started by the gateway only. Oracle TM-A (Docker + `lock_and_run`) is Python-only and PARTIAL (THREAT_MODELS.md TM-A). Ledger TQ8 (kernel, keys, logs under a separate OS account) not started; current honest claim is "cooperative agent" | owner decision TQ8 / claim wording |
| C5 | Alternate executor: sluicegate WASM sandbox | MUST-FIX | sluicegate 80b28ed `authgate-kernel/src/sandbox.rs:101-105` `Engine::default()` (no fuel, no `StoreLimits`), `:180-183` unbounded `output.push`, `:187-208` host functions are stubs (`http_status` returns 200); its own `CallGate`, not the DOS PEP; wasmtime advisories KNOWN_GAPS SG-16. Pattern (rights -> linked imports) is reusable | new SG task, or declare out of CEE scope |
| C6 | Recovery paths: approvals re-decided, crash leaves no silent effect | TESTED-NOT-PROVED | #17 `Mediator::mediate_approved` re-decides an approved Ask through the minter (caaf501 proxy.rs:883-888); `dos-pep/src/audit.rs:105` `unknown_outcomes` lists intents without outcome; `dos-pep/tests/crash.rs:32` | PR #17 |
| D1 | Per-call DENY at execution from live verdicts (authority, evaluators only lower) | PROVED | `formal/pep/Pep.lean:107,111,115` `final_rank_*`, `:133` `final_allow_needs_authority` (CI 51035675911); code `dos-pep/src/check.rs` meet with `compose_with` | done |
| D2 | Runtime monitor that can HALT / ISOLATE (kill switch, stop all grants, kill the tool uid) | MUST-WRITE-NEW | No halt/stop/isolate function in `crates/` (grep). CoreV2 `halt_when_nothing_permissible` (:562) is decision-time. #37 kills processes of a tool uid on teardown (design/os-boundary.md:136): reusable actuator, no trigger. TP plan "stop (PR 10)" not started | new (design.md N4) |
| E1 | Fail closed on every fault (store down, audit down, crypto error, panic) | PROVED | `formal/pep/Pep.lean:315` `store_down_refuses`, `:311` `effect_failure_irrelevant` (CI 51035675911); F1 `FailClosed` hypothesis + `without_failclosed` counterexample (local); code `dos-pep/tests/crash.rs:32`, `lib.rs:155-172` `catch_unwind` | done |
| E2 | Crash windows between spend, audit and effect | TESTED-NOT-PROVED | Code: intent entry before effect, outcome after (`dos-pep/src/lib.rs:136-172`). Model: F1 `crash`/`prepare`/`effect` steps (Stack.lean:269-283), `PepDurable.lean` (local only, no CI) | PR #42 + push F1 |
| F1 | Tamper-evident hash-chained audit with anchor | PROVED | `formal/audit/Audit.lean:80` `fork_free`, `:146` `truncation_visible` (CI 51035675911); `dos-audit` tests (KNOWN_GAPS DM-3, DM-5) | done |
| F2 | Reconciliation approved vs authorized vs observed; observation independent of the machine's self-report | MUST-WRITE-NEW | PEP `outcome` entry records only `ok`/`error`/`panicked` from the effect closure's own return value (`dos-pep/src/audit.rs:83-97`): a self-report. Legacy `AuditEvent` has no fingerprint or args (`dos-exec/src/decision.rs:130-137`). No reconciler exists. F1 `effect` step emits exactly the prepared action (Stack.lean:278-283): correspondence is assumed by construction, not proved | new (design.md N3) |
| F3 | Audit independent of the executing machine (key and log outside the agent's reach) | MUST-WRITE-NEW | The audit signing key lives in the gateway process home; ledger TQ8 / SG-T11 (signer process) not started in Rust | owner decision TQ8 |

## Matrix: proof obligations CEE-P01..P08

| ID | Obligation | Coverage today | Class | Closed by |
|---|---|---|---|---|
| P01 | Manifest integrity: Approved(M,h) and Executed(e) => Compatible(e,M,h) | At FINGERPRINT granularity it is F1: `NoUnauthorizedEffect` requires `d.body.fp = S.fp a` for every effect (Stack.lean:408-420), from `KernelOblig`, `ExecOblig` (:352), `CanonOblig` (:361), `FpNoCollision`. Code: binding tested (B1). NOT covered: the fingerprint binds the call (tool + args), not the effects the call causes. With the manifest derived from the call (design.md 2) the residual is one lemma: performed effects are in the plan (N1) | MUST-WRITE-NEW (N1 only) | F1 (model, local) + N1 |
| P02 | Complete mediation: RealEffect(e) => Mediated(e) | F1 takes it as the hypothesis `Mediation` (Stack.lean:358) and shows it necessary (`without_mediation`, :1327). #37 discharges its shape for confined tool processes (C3). Code fails it today (C1). Agent host not covered (C4) | MUST-FIX | #17 + flip, #37; C4 owner |
| P03 | Runtime invariant preservation; the machine cannot change its own limits | Decision model: A1 theorems (constitution layers). Execution: nothing proves that no permitted effect writes the control plane (policy, keys, spent store, audit, approvals, anchors). The broker fs grant has no check that its root excludes the gateway home (a6627d5 manifest.rs / fs.rs: no such check, grep); A0.1 is lexical and unmerged | MUST-WRITE-NEW (N2) | new |
| P04 | Effect correspondence: approved effects <-> observed effects | F1 models the effect as exactly the prepared action (assumed). No observation in code (F2) | MUST-WRITE-NEW (N3) | new |
| P05 | Non-appropriation: delegated authority never becomes ownership; execution never expands authority | Model PROVED in parts: `machine_anchor_refused` (Authority.lean:404), `owned_chain_within_domain` (:380), `grants_within_root` (:264); F1 `AuthOblig` yields `AuthValid` (anchored root). Code: dos-authority unwired (B8). "Execution never expands authority" reduces to N2 (no effect reaches the capability, key or policy stores) + A3 | MUST-FIX (wire B8) + N2 | TP PR 6, N2 |
| P06 | Crash-safe enforcement | F1 crash windows + `PepDurable.lean` (local, no CI); `pending_until_audited`, `eventually_audited` (Stack.lean:1080,1125). Code RT-4 open until #42. #43 adds `formal/persistence/SpentStore.tla` (Apalache) for the spent store | MUST-FIX (#42 merge, push F1) | #42, F1 push, #43 |
| P07 | Concurrent effect safety | F1 treats a spend as one atomic step (ledger A-ATOM, assumption). Code: `dos-store/tests/multiprocess.rs:127` `spend_race`. #43 Apalache model of the spent store. No Loom. Concurrent effects on the same resource (two permits, overlapping writes) not modelled | TESTED-NOT-PROVED | #43 (spend); effect-level concurrency deferred |
| P08 | Audit completeness | F1 `Audited` conjunct + `eventually_audited` (model, local); `Audit.lean` (CI). Code: `dos-pep/tests/refusals.rs:446` every refusal audited; intent before effect. Residual: the outcome is self-reported (part of N3) | PROVED (model) | F1 push; N3 for observed effects |

## Counts (one primary class per row, 33 rows: 25 mechanism items + 8 obligations)

From `status.json`: EXISTS-REUSABLE 3, TESTED-NOT-PROVED 4, PROVED 6 (all model-level),
MUST-FIX 9, MUST-WRITE-NEW 11.

## Top 5 gaps by severity

1. **C1/P02 mediation gap (S0 for any CEE claim).** The default gateway path never calls the
   PEP; every proved property (F1, #37) is about a path the binary does not take by default.
   Close: merge #17, then flip `GatePath` default (owner, E33), then retire Legacy.
2. **N2/P03/P05 control-plane reachability.** Nothing (model or code) shows a permitted effect
   cannot write the policy, keys, spent store, audit or approvals. A broker fs grant whose root
   contains the gateway home would let a validly signed, validly spent decision rewrite the
   limits. Hypothesis from reading, not reproduced by a test (no code run).
3. **B7 unknown effects are still forwarded.** `unknown_effect` tools run on the forwarding path
   (broker design :109); CEE needs "uncertain -> no new privileged effect" (DEFER), as CoreV2
   already says at decision time.
4. **F2/N3/P04 no independent observation.** The audit outcome is the executor's own return
   value; nothing compares approved, authorized and observed effects.
5. **D2/N4 no HALT.** There is no runtime stop that refuses every new grant durably and kills
   confined tools; DENY is per call only.

(Next in line: B8 dos-authority unwired, B5/#42 RT-4, C4 agent host unconfined.)

## Already covered, do not redo

- Fingerprint binding, signature, single use, expiry, revocation at grant time, fail-closed,
  audit-or-pending: F1 `no_unauthorized_effect` with 11 hypotheses (local 41578fc; the F1
  status doc reports `lean` exit 0 on 4.36.0/4.37.0 and 12 mutants failing; I did not re-run).
- PEP verdict algebra, spent-store single grant: `formal/pep/Pep.lean` (CI 51035675911).
- Authority non-amplification and owner domain: `formal/authority/Authority.lean` (CI).
- Audit chain: `formal/audit/Audit.lean` (CI).
- OS confinement of tool processes: #37 `Boundary.lean` (PR branch).
- Durable clock: #42 (code) + `PepDurable.lean` (local).
