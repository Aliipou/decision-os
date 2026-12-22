# CEE: minimal design and the new proof obligations

Scope: design only. Gap matrix and evidence: `findings.md`. Rule followed: no parallel
structure. Every CEE stage below is an extension of something that already exists.

## 1. The CEE pipeline mapped onto what exists

| CEE stage | Exists as | Change |
|---|---|---|
| LEGITIMACY | FDK / CoreV2 `evaluate`, `dos-decision` policy, consent v2 | none |
| AUTHORITY | `dos-authority` chain (unwired), #17 minter (policy as authority) | wire (B8) |
| SIGNED DECISION | decision v1, `Domain::Decision`, kernel `Kernel::decide` (#17) | two optional signed fields (2.2) |
| EXECUTION MANIFEST | broker `Plan {effect, resource}` + owner-signed connector manifest (#18) | derive it, digest it (2.1) |
| MANIFEST VALIDATION | PEP binding check (row "BindingMismatch"), broker `prepare` | broker recomputes and compares (2.3) |
| RUNTIME EFFECT CONTROL | `Pep::execute` + `Permit`, broker typed connectors, #37 OS boundary | axiom evaluator (3), HALT (5) |
| EFFECT RECONCILIATION | PEP intent/outcome entries, `unknown_outcomes` | observed-effect entry + reconciler (4) |
| AUDIT | `dos-audit` hash chain + anchor | none |

## 2. The minimal Execution Manifest

### 2.1 Derived, not authored

The owner brief says the machine's manifest is untrusted. The smallest design that meets that
is to never take the manifest from the machine at all: it is a pure function of things that are
already bound or owner-signed.

```
M = plan*(C, tool, args)      -- C: the owner-signed connector manifest (Domain::Connector, #18)
                              -- plan*: dos-broker `prepare` (a6627d5 lib.rs:199-218), already
                              --        the one function both `plan` and `perform` call
effects = SHA256(JCS({"v":1, "connector": SHA256(JCS(C)), "plan": [ {effect, resource,
                     limits} ... ]}))
```

`tool` and `args` are already bound by the action fingerprint (`dos-core/src/fingerprint.rs`).
`C` is signed by the owner. So the only new trusted fact is the connector digest: without it,
the same (tool, args) could map to different effects if `C` is swapped between decision and
execution. The agent may still PROPOSE a manifest (for display / approval UI); the kernel
recomputes it and the proposal is ignored for enforcement (same rule as CoreV2
`v_td3_effects_self_declared` / `_understated`, CoreV2.lean:1414,1421).

A tool with no connector manifest has no `M`. Its decision is DEFER `unknown_effect`
(`dos_core::defer::DeferReason` on task/constitution), never ALLOW. This replaces the broker
design's "Unknown -> forward as today" (finding B7). Until every needed connector exists, the
legacy forward stays available ONLY behind an explicit, audited owner override (owner decision).

### 2.2 Binding to the signed decision (no new structure)

Two optional members in the existing signed decision v1 body (PEP reads named members and
ignores others, `dos-pep/src/check.rs:80-110`, so this is additive):

- `effects`: the digest above;
- `connector`: SHA256(JCS(C)).

`Permit` gains read-only accessors `effects()` / `connector()` (additive; public API preserved).
Owner binding: the owner signs `C` (the class of effects and its ceilings); for effects the
policy marks irreversible or above a threshold, the existing human approval (Ask, approval id =
fingerprint) is extended to show `M` and bind `effects` (approval id = H(fp, effects)). That is
"Approved(M, h)" without a per-call owner signature on every action.

Not chosen: (a) adding `effects` to the fingerprint's normalized object. That changes U-BIND,
`spec/`, and every fingerprint vector (stop condition in CLAUDE.md). (b) A separate signed
manifest object with its own domain: a second binding to keep consistent with the decision.

### 2.3 Validation at execution

Inside the PEP closure (where `Broker::execute` already runs, lib.rs:222-238):
`perform(permit)` recomputes `M' = plan*(C_now, permit.tool(), permit.payload())` and refuses
with `manifest_mismatch` unless `digest(M') = permit.effects()` and
`SHA256(JCS(C_now)) = permit.connector()`. Because `plan` and `perform` both go through
`prepare`, the effect performed is the effect planned by construction (refinement by shared
code, not by a second model).

## 3. Axiom firewall: where it lives

Two different things, kept apart:

| | Constitutional rules (layer 0) | Operational caps |
|---|---|---|
| What | A0.1 control plane untouchable, A0.2 no suspension, A0.3, A0.4 (task/constitution); plus N2 below | rights, resources, bytes, origins, expiry (capabilities, connector grants) |
| Who sets | compiled in; amendment = new release + owner-signed constitution domain (TP-E19, A3) | owner (connector manifest, capability root), attenuated by delegation |
| Checked | decision time (`constitution::decide`) AND execution time, as a deny-only live evaluator passed in `Request.evaluators` (dos-pep lib.rs:39) and at broker `prepare` on RESOLVED resources | decision time (minter), execution time (broker grant, PEP expiry/revocation) |
| Can a signed decision override? | no: evaluators can only lower (`Pep.lean:111` `final_rank_evaluator`) | no: chain is re-checked at grant time (F1 RT-2) |

The execution-time axiom evaluator is the only new code here. It reuses a proven seam, so its
soundness is one hypothesis in F1 (see N2), not a new proof of the meet.

Concrete control-plane rule (N2): `ControlPlane` = the gateway home (policy, learned choices,
approvals, audit log, anchors, keys, spent store, locks) as resolved paths, plus the gateway's
own sockets. Checked (i) when a connector manifest is verified (an fs grant root that equals,
contains or is contained in a control-plane path is refused), (ii) at `prepare` on the
cap-std-resolved path, (iii) by #37's Landlock ruleset for confined tools (assert the home is
not in the writable set; test).

## 4. Effect reconciliation

Reuse the PEP's two-entry protocol (`intent` before, `outcome` after, `dos-pep/src/audit.rs`).

- The `intent` entry already carries `action_binding`, `decision_digest`, `payload_digest`.
  Add `effects` (the signed digest) when present.
- New `observed` entry, written by the BROKER connector, not by the effect closure's return
  value: for fs, the resolved relative path, op, bytes written/read, and the post-state digest
  (file hash or "deleted"); for http, the resolved IP and port actually connected, method,
  request bytes, response status and bytes. The connector is the only code that touched the
  resource, so this is observation at the reference monitor, not a self-report of the agent
  or the tool.
- Reconciler (extension of the `dos-audit` verify CLI, offline, independent process): for every
  intent, exactly one outcome and, for brokered effects, one observed entry whose effects are a
  subset of the signed plan and within its limits; an intent with no outcome is
  `unknown_outcomes` (exists); any mismatch is an alarm and triggers HALT (5).

Limit, stated: for forwarded (non-brokered) MCP tools there is nothing to observe except the
reply; reconciliation is only meaningful for brokered effects. Independence of the log from the
machine (F3) needs the signer/log under a separate OS account (TQ8), an owner decision.

## 5. HALT (runtime monitor that can act)

A durable `halted` mark in the spent store (same store, same durability as #42's clock mark).
While set, `try_spend` refuses every token (`halted`), so no new grant exists; the gateway kills
the confined tool uids (#37's teardown). Set by: the owner, the reconciler on mismatch, a fault
on a store whose state is uncertain. Cleared only by the owner. "Uncertain state -> no new
privileged effect" becomes: halted or unknown state => no grant.

## 6. New proof obligations (the smallest set F1 does not cover)

F1 = `Stack.no_unauthorized_effect` @41578fc. Already covered there or by #37/#42 (no new proof):

- P01 at fingerprint granularity: F1 (`d.body.fp = S.fp a`).
- P02 shape: F1 hypothesis `Mediation`, discharged for tool processes by #37 Boundary.lean.
  Remaining P02 work is wiring (C1), not proof.
- P05 authority half: F1 `AuthOblig` + Authority.lean `grants_within_root`,
  `machine_anchor_refused`, `owned_chain_within_domain`.
- P06: F1 crash/prepare/effect steps, `PepDurable.lean`, #42 code, #43 Apalache.
- P07 spend atomicity: assumption A-ATOM in F1, model-checked for the store by #43.
- P08: F1 `Audited` + `eventually_audited`; Audit.lean.

New, each a small extension of F1, not a new model:

| N | Statement | Covers | Proof method | Code discharge |
|---|---|---|---|---|
| N1 ManifestCompat | Add `plan : Act -> List Eff` to `Spec` and `effects` to `Body`. Obligation `BrokerOblig`: an effect step of action `a` under decision `d` performs only `e ∈ plan a`, and `d.body.effects = H(plan a)`. Theorem: every performed effect is in the signed manifest | P01 residual | Lean, extend Stack.lean (one new field, one hypothesis, one conjunct in `NoUnauthorizedEffect`); keep the 12-mutant check | `plan`/`perform` share `prepare` (structural); unit + property tests in dos-broker; mismatch test (C swapped) |
| N2 ControlPlaneSafe | `CP : Res -> Prop`. Obligation `AxiomOblig`: a fault-free grant implies `¬ CP (res e)` for every `e ∈ plan a`. Theorem: no reachable trace has an effect on `CP`; corollary: policy, keys, capability and spent stores change only by owner steps (non-appropriation by execution) | P03, P05 execution half, A4 | Lean (same file; invariant over `Reach`). Tamarin not needed: no new protocol | evaluator test matrix (symlink/junction inside root to home, grant root over home refused at manifest verify), #37 Landlock assertion test |
| N3 ObservedCorrespondence | Refine `Ev.effect` to carry `observed`; obligation `ObserveOblig`: the connector's observed record equals the performed effect. Theorem: for every effect, `observed ⊆ plan a` or an alarm event precedes any later grant | P04, P08 residual | Lean (extend the existing `recon` store and `auditOk` step, not a new TLA+ model) | reconciler tests over real logs, including forged/missing observed entries |
| N4 HaltSafe | Add a `halt` event and durable flag; `PepOblig.halted`: a halted store never grants; `PersistOblig` keeps the flag across crash. Theorem: after `halt`, no effect without a token granted before it, and no new grant | D2, "uncertain -> no new effect" | Lean (F1 + `PepDurable.lean` pattern, same as the durable clock); Apalache optional by reusing #43's SpentStore.tla | durable-flag tests mirroring #42's clock tests (restart, purge, race) |

Deliberately NOT new obligations: a separate Tamarin model of the manifest (no new protocol:
the manifest digest rides inside the already-signed decision), a Loom model of the gateway
(effect-level concurrency is deferred until a second concurrent connector exists), an
independent "constitution validity" theorem beyond A1 (CoreV2 already has it at model level).

## 7. Prior art and novelty (UNVERIFIED: no web access used)

The mechanisms are not new. Complete mediation, tamper-proofness and verifiability are the
reference-monitor requirements (Anderson 1972). Unforgeable, attenuable authority to typed
resources is capability security (KeyKOS/EROS, Capsicum, cap-std; seL4 proves capability
enforcement for a real kernel). Proof-carrying authorization (Appel and Felten) binds a proof
of authority to each access. From the owner brief, not checked: AgentCap applies capabilities to
LLM agents, Tether checks Lean 4 policies against observed effects, NVIDIA OpenShell confines
agent execution, and the "Sovereign Execution Broker" paper (arXiv 2606.20520, cited in
design/broker.md) has the same broker split. What may be new, if it holds after a literature
check: one machine-checked theorem composing legitimacy (ownership and consent),
owner-anchored non-amplifying authority, a single signed decision bound to a derived effect
manifest, single use across restarts, OS-level mediation and audit, with every hypothesis named
and discharged per layer against the real Rust code, plus a non-appropriation result (a machine
anchor owns nothing; no permitted effect reaches the control plane). Today only the model half
exists, and the code half fails at C1. Any novelty claim must wait for C1 and N1-N4.

## 8. Proposed ordered task list (each a small agent task)

1. C1a: review/fix-round PR #17 to APPROVE; merge (closes mediation gap behind `--path trusted`).
2. C1b: owner decision E33, then flip `GatePath` default to Trusted with the legacy-test
   escalation; add a CI test that the default binary never forwards without a PEP permit.
3. F1-push: push `formal/f1-stack` 41578fc, open PR, get a CI formal run (today no CI evidence).
4. B5: finish PR #42 (durable clock); merge.
5. B7: broker follow-up: unknown effect = DEFER on the live path; wire `Broker::execute` into
   `TrustedPath` for tools with a connector manifest.
6. N2-code: control-plane check in connector manifest verification + at `prepare`; Landlock
   assertion in #37; tests first (symlink to home, root over home).
7. N1/N2/N4-model: extend Stack.lean (plan, effects, CP, halt) with the mutation check.
8. Manifest binding: `effects`/`connector` in the decision (minter) and `Permit` accessors;
   broker `manifest_mismatch` refusal; tests.
9. N3: broker `observed` entry + `dos-audit` reconciler; Lean extension of `recon`.
10. N4-code: durable `halted` flag in dos-store, PEP refusal, gateway kill of tool uids.
11. B8: wire `dos-authority` chains into the minter (TP plan PR 6).
12. A2: open PR from `task/constitution`; then A4 execution-time axiom evaluator.
13. Owner decisions batch: TQ8 (agent host / signer isolation, C4, F3), TP-E19 (A3),
    E6-vs-TP-E31 (B4), sluicegate WASM sandbox in or out of CEE scope (C5).

## Owner decisions (2026-12-22, owner: "go by all recommendations")
- E33: YES. The trusted path becomes the default (`GatePath::Trusted`) once #17 merges; Legacy is kept only for the legacy tests, then retired.
- TQ8: YES. The signer and the audit log run under a separate OS account/process from the agent host (C4, F3).
- TP-E19: a separate constitution signing key and `Domain::Constitution` tag. Operational keys can never sign a constitution amendment (A3).
- E6 vs TP-E31: TP-E31. Per-owner cumulative ceilings are in scope and enforced in the PEP (B4); E6.3's "out of scope" is superseded.
- Sluicegate WASM sandbox: IN CEE scope (C5). Fuel, StoreLimits memory caps, bounded output, real host functions or deny-by-default.
