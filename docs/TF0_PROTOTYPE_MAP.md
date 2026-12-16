# TF0: prototype map for the twelve missing rule families

Status: research, no code. Date: 2026-12-14.
Families TF1 to TF12 are F1 to F12 of `design/theory-gap.md` (PR #9, branch
`design/theory-gap`). This document records, for each family, which existing prototypes
already implement part of it, whether to port, rewrite or drop each one, and whether the
prototype depends on flags that the caller declares. A deceiving caller can leave such a
flag out, so a check that depends on one has no force against that caller.

## Sources read

| Short name | Location | Notes |
|---|---|---|
| SG | `Aliipou/sluicegate` `main` (local `D:\جافکری\sluicegate`) | `src/authgate/analysis/`, `src/authgate/extensions/`, `src/authgate/research/freedom_formal/`, `src/authgate/kernel/`, `authgate-kernel/src/` (Rust TCB) |
| SG-FS | branch `research/freedom-fullscope` | `compare main...research/freedom-fullscope` reports ahead_by 0. All of its content (`research/freedom-fullscope/CHARTER.md`, `DIFFERENCE_REPORT.md`, `freedom_formal/`) is already on `main` |
| FDK | `Aliipou/freedom-decision-kernel` (`D:\جافکری\freedom-decision-kernel`) | `src/fdk_kernel/` (frozen legitimacy gate), `src/fdk_research/` (advisory layers), `experiments/ownership_discriminant/` |
| FKW | `D:\جافکری\freedom-kernel-work` (remote `Aliipou/authgate-kernel`, last commit 2026-08-23) | An older copy of SG with the same modules. `extensions/consent_semantics.py` is missing |
| FT | `D:\جافکری\freedom-theory-work` (`Aliipou/freedom-theory`) | `azadi_ai_ethics.py` (a single-file demo), philosophy docs, book sources |
| FP | `D:\جافکری\freedom-policy` (`Aliipou/freedom-policy`) | `dos_freedom/` is a pre-kernel verifier on top of decision-os-min |

**FKW and FT `azadi_ai_ethics.py`: drop as sources.** FKW duplicates older SG. `azadi`
is an early single-file version of what FDK and SG later did better. Neither has a rule
that SG or FDK lacks. Below, a citation to SG also covers the FKW copy of the same file.

## The cross-cutting finding

Almost every prototype is closed-world on the **grant** side and open-world on the
**violation** side:

- On the grant side, permission comes only from positive facts. SG `kernel/verifier.py`
  needs a valid `RightsClaim` for the resource. The SG Rust `tcb/dag.rs` and
  `tcb/call_gate.rs` need a signed chain back to the root, with attenuation, expiry and
  epoch. The FDK kernel needs an explicit delegation (rule R-A7-01). FP `build_policy`
  denies by default.
- On the violation side, the checks are booleans the proposer sets, and they default to
  "no violation":
  - SG `Action` has 10 flags (`coerces`, `deceives`, `increases_machine_sovereignty`, ...).
  - FDK `CandidateAction` has 11 flags.
  - SG-FS `freedom_formal.Claim` has about 15 flags, and every default is the permissive
    one (`audit_bound=True`, `exit_blocked=False`, `constitution_digest` defaults to the
    sealed value).
  - SG `extensions/synthesis.py` admits a rule whose `invariant_impacts` is empty.
  - FDK `affects` and `resources_used` are declared by the proposer.

  This is defect D1 (negation as failure), so it cannot be ported. Two prototypes already
  say so in their own code:
  - SG `kernel/hardened.py` treats the 10 flags as "ADVISORY only (logged, never trusted)".
    It takes the actor, the epoch and `is_public` from trusted host state.
  - FDK `accepted_inputs.py` labels every flag `CALLER_FLAG` ("not verified world truth").

  Rule for every TF below: a fact that comes from the caller may add a DENY or DEFER
  reason. It must never be needed to reach a DENY. Violations have to come from typed
  facts that the kernel or a signed manifest owns, with unknown resolving to DEFER.

Legend for "Caller flag?": **yes** means a caller that omits or falsifies an input gets
past the check. **no** means the check reads signed or registry-held facts. **partial**
means some inputs are each kind.

## TF1. Closed-world authority

| Prototype | What it does | Rec. | Caller flag? |
|---|---|---|---|
| SG `authgate-kernel/src/tcb/dag.rs`, `call_gate.rs`, `engine.rs`, `types.rs` | Signed capability chain to the root; child rights ⊆ parent; expiry and epoch; `CallGate` is the only entry point, and `verify` is `pub(crate)` | **Port** (this is the shared kernel of Q8) | no |
| SG `kernel/context.py` | No ambient authority, attenuation, depth limit, expiry | Port the invariants only (the Rust kernel already has them) | no |
| SG `kernel/hardened.py` | Splits TRUSTED from UNTRUSTED inputs; agent-supplied flags are advisory | **Port as a design rule** | removes it |
| FDK `fdk_kernel/authority_lattice.py`, `authority_algebra.py`, `authority_fsm.py` | Exhaustive proofs that authority only narrows, that the legitimacy layer cannot grant, and that no amplification happens without GRANT | Port as properties and tests of the Datalog core (Formal Core v2) | no |
| FDK `verdict_artifact.py`, `accepted_inputs.py`, `rule_registry.py` | Verdict with an axiom and rule trace, inputs classed as CALLER_FLAG, TYPED_FACT or GRAPH_FACT, stable rule IDs | **Port** as the shape of the derivation tree attached to every ALLOW (B1) | records it, does not fix it |
| SG-FS `freedom_formal` (all) | DENY-only flag checks for A1 to A5 | **Drop** | yes, all of it, with permissive defaults |

Missing everywhere: a DEFER result for "unknown owner, consent or effect". Every prototype
returns ALLOW once no flag fires.

## TF2. Ownership lifecycle

| Prototype | What it does | Rec. | Caller flag? |
|---|---|---|---|
| FP `dos_freedom/ownership.py` | Ownership axioms checked at registration: a machine has a human owner, only a person owns, delegation needs owner and title | Drop the code; the same rules are in FDK | n/a (in-memory, unsigned) |
| FDK `fdk_kernel/model.py` `OwnershipGraph` (`validate`, `scope_within_owner`) | One human owner per resource; machine scope ⊆ owner scope | Port the invariants; rewrite the storage | partial: the graph is a given input, and nothing says who may write it |
| FDK `fdk_research/ownership_graph.py` | Title evidence: `OriginKind` (including FORCED), a `Reliance` level, a bootstrapping flag; contested titles go to a human | **Port the taxonomy** as the "ownership unclear → DEFER" input | yes (`cryptographically_verifiable: bool` is declared) |
| SG `kernel/registry.py`, `kernel/entities.py` | Indexed claims, `ConflictRecord` for two write claims | Rewrite into a signed, append-only title registry | no for the lookup; the registry itself is writable |
| FT `azadi_ai_ethics.py` `OwnershipRegistry` | Earlier version of the above | Drop | n/a |

Missing everywhere: acquisition (`produced(M,O)`), transfer by contract, consent or verdict,
look-through to living humans, succession, title records that cannot be destroyed, and
control as part of ownership. **Rewrite (new).**

## TF3. Joint ownership, commons and groups

| Prototype | What it does | Rec. | Caller flag? |
|---|---|---|---|
| FDK `fdk_research/aggregation.py` | Classifies a `CollectiveForm` and reduces it to single-owner where it honestly can; 3 of 6 forms are declared gaps. Advisory | **Port the taxonomy** as design input; the code gives no verdict | yes (the form is declared) |
| FDK `fdk_research/federation.py` | Multi-owner jurisdiction, merged graph; cross-owner disputes DEFER (A6) | Port the rule "disputes between owners DEFER"; rewrite the rest | partial |
| SG `distributed/distributed_kernel.py` `ThresholdRevocation` | T-of-N signatures that include the owner's key | Borrow the shape for k-of-n co-owner consent | no (signatures) |
| SG `distributed/federation.py` `ConstitutionalConsensus` | N-of-M agreement between kernels, not between co-owners | Drop for TF3 (see TF12) | no |
| SG `analysis/constitutional_economy.py` | HHI concentration and oligarchy thresholds | Drop from the gate; at most a metric | n/a (heuristic) |

Missing: `may_use(X,R) :- forall co_owner consent`, unanimity by default, trustees.
**Rewrite (new)**, possibly as Biscuit third-party blocks (B2).

## TF4. Delegation as a contract

| Prototype | What it does | Rec. | Caller flag? |
|---|---|---|---|
| SG Rust `tcb/dag.rs`, `types.rs` | Attenuation, expiry, epoch revocation, signed per link | **Port** (same as TF1) | no |
| SG Rust `multi_agent.rs` | Spawn as an action; child ⊆ parent; `can_delegate` false unless granted; depth cap 16; budget | **Port** | no |
| SG `kernel/inalienable.py` | Structural checks on claims: permanent delegation, total agency surrender, irreversible scope, monopoly delegation | **Port** as kernel rules (covers "total or irreversible delegation is void") | no (reads claim fields) |
| SG `kernel/consent.py` `ConsentCapability` | Expiry required, `is_delegable=False` by default, human override cannot be removed | Port the defaults into the capability format | no |
| SG `authority/human_delegation.py` (revoke), `analysis/recursive_governance.py` (`propagate_revocation`, depth) | Revoking a node revokes its subtree | Port subtree revocation; drop the heuristics | no |
| SG `kernel/policy_dsl.py` | `EXPIRES`, `MAX_DELEGATION_DEPTH`, `delegated_by` | Drop (TOML or Datalog replaces it) | no |

Missing: purpose, duties and limits as fields; ending a delegation when its purpose is
achieved; a rule that aggregating several owners' delegations needs each owner's consent.
**Port plus extend** (E16 already adds `not_before` and a depth budget).

## TF5. Consent as an evidenced record

| Prototype | What it does | Rec. | Caller flag? |
|---|---|---|---|
| SG Rust `tcb/consent.rs`, `consent_redteam.rs` | `ConsentRecord` signed by the grantor, revocable, folded into `binding_hash`, with its own red team | **Port** as the consent record | **yes**: `requires_consent` is set by the untrusted adapter (the file says so). Leaving it out at construction skips consent |
| SG `kernel/consent.py`, `kernel/consent_registry.py` | Only a human may grant; only the grantor may revoke; expiry and scope required | Port the rules; drop the unsigned in-memory store | no for the grantor check; the store is unsigned |
| SG `extensions/consent_semantics.py` | Optional model judge for informed, voluntary, competent and not deceived; can only veto; fails closed | **Port as a DEFER-only proxy** (fits section 6c: a model may propose, never permit) | n/a (it can only narrow) |
| FDK `fdk_kernel/model.py` `Consent`, FP `dos_freedom/consent.py` | `valid_consent` as seven booleans | **Drop** | **yes**: `informed`, `voluntary`, `coerced`, `deceived` are declared |
| FDK `fdk_research/consent_authenticity.py` | Structural risk factors (dependency, dark patterns, monopoly ...); advisory and deliberately non-paternalistic | Keep as observability only | yes (declared context) |

Missing: binding to the exact text the human was shown, disclosure of costs, burden of
proof on the initiator, settlement on revocation. Fix for the flag: `requires_consent` must
be derived by the kernel from ownership and effect facts (TF2 and TF6), never taken from
the adapter.

## TF6. Third parties and externalities

| Prototype | What it does | Rec. | Caller flag? |
|---|---|---|---|
| FDK `fdk_kernel/kernel.py` `_eval_a2_a6_consent`, `_eval_a3_a7_resources` (R-C1-02..04, R-A7-02) | Each affected human and each data subject other than the actor needs valid, covering consent; a machine acting on a resource its owner does not own needs the resource owner's consent | **Port the rule shape** | **yes**: `affects` and `resources_used` are proposer-declared, so omission evades |
| FDK `fdk_research/justice.py` | Ranks by non-consenting affected humans. Advisory | Drop (D8: no aggregation) | yes |
| SG-FS `freedom_formal` A4 (`socializes_loss`, `liability_shifted_to`) | Flag checks | Drop | yes |
| SG `extensions/ifc.py` | Bell-LaPadula label lattice over plans | Port the lattice for provenance and flow (see TF8) | partial (labels come from the resource catalog) |
| SG Rust `tcb/sequence.rs` | Rights accumulated per session against a limit | Port (also TF11) | no; the caller sets the limit |

Missing: an effect model from signed connector manifests, with unknown affected owners
resolving to DEFER. **Rewrite (new, B3).** This is the family the prototypes are furthest
from: all of them trust the proposer to list who is affected.

## TF7. Remedies and liability

| Prototype | What it does | Rec. | Caller flag? |
|---|---|---|---|
| FDK `fdk_research/conflict.py` (D2/D3), `ontology.py` `Claim.is_void` | A claim that arises from a forbidden act or invalid consent is void | **Port** | partial (`from_forbidden_action` is declared) |
| FDK `fdk_kernel/kernel.py` defense (`defends_against`, `proportionate`) | Aggressor and defender asymmetry, decided structurally | Rewrite under C3: machines block and refuse, never retaliate | **yes** (`proportionate=True` is the default) |
| FDK `fdk_research/reversibility.py`, `lockin.py` | Reversibility and lock-in index. Advisory; frozen pending real data | Drop from the gate; an irreversibility class must be a typed effect fact | yes |
| SG `kernel/audit.py` | Hash-chained, signed-export audit | Port (already in decision-os as dos-audit) | no |
| SG `extensions/resolver.py` `ConflictQueue.arbitrate` | Queue for human arbitration | Drop | n/a |
| SG-FS `freedom_formal` A4 | Liability flags | Drop | yes |

Missing: a remedy and incident ledger (standing, restitution, settlement, waiver),
liability allocation, a proof standard that grows with severity. **Rewrite (new).**

## TF8. Provenance and epistemics

| Prototype | What it does | Rec. | Caller flag? |
|---|---|---|---|
| SG `kernel/hardened.py` | Decisive inputs come from host state; the principal comes from out-of-band authentication | **Port** | removes it |
| FDK `accepted_inputs.py`, `verdict_artifact.py` | Every input is tagged with `asserted_by` and a class; the artifact says it does not establish truth | **Port** (becomes the provenance column of the derivation tree) | records it |
| SG `extensions/ifc.py` + `oracle/sluicegate-py/LABEL_PROPAGATION.md` | Labels and allowed flows | Port as the basis for provenance tags (owner, delegate, tool output, web) | partial |
| SG `extensions/detection.py` | Manipulation detection by keyword, shape and an optional model | Drop from the gate; observability only | n/a (text heuristic, bypassable) |
| SG `analysis/anti_capture.py`, `persuasion.py` | Heuristics: scope drift, owner mismatch, urgency words | Drop from the gate; metrics only | partial |

Missing: `instruction_valid(I) :- source(I,S), ...` with only owner-rooted instructions
able to widen anything. **Port plus extend.**

## TF9. Owner sovereignty and anti-paternalism

| Prototype | What it does | Rec. | Caller flag? |
|---|---|---|---|
| FDK `fdk_research/guidance_engine.py` `verify_guidance` | A human may restrict freely; any expansion is checked against ownership and consent; no response can flip a FORBIDDEN | **Port** | no |
| SG `analysis/exit_guarantees.py` | Exit, migration, revocation reachability, identity portability, computed from the registry | Port as invariants on the gate itself (the gate must not lock the owner in) | no (registry-derived) |
| SG `analysis/override_detector.py`, `sovereignty_metrics.py` | Owner lockout and override-horizon heuristics | Keep as metrics | no (registry-derived) but heuristic |
| FDK `consent_authenticity.py`, `standing.py` | Advisory by design, to avoid hidden paternalism | Keep the "advisory, never veto" discipline | yes |
| SG-FS `freedom_formal` A5, FDK `removes_exit_right` | Exit-blocked flags | Drop | yes |

Missing: `forbidden(gate_restrict(G,H,R)) :- owns(H,R), not affects_others(R)`, meaning the
owner's own resources default to the owner's policy. **Rewrite (new).** It depends on TF6
(`affects_others` must come from the effect model, not from a flag).

## TF10. Constitution and governance

| Prototype | What it does | Rec. | Caller flag? |
|---|---|---|---|
| FDK `rule_registry.py` (`CONSTITUTION_VERSION`, stable rule IDs), `spec/FREEZE.md` | Frozen axioms, a version in every artifact, IDs that must match the spec | **Port** the discipline and the IDs | no |
| FDK `guidance_engine.py` `verify_self_update` | `SelfUpdate` with fail-closed defaults (`preserves_axioms=False` ...) | Drop: it is still self-declared, which is the circularity of D12 | **yes** |
| FDK `federation.py` `constitutional_update_allowed(changes_axioms, consistent_with_axioms)` | Two booleans | Drop | **yes** |
| SG `extensions/synthesis.py` | Rule admission against `HARD_INVARIANTS` | **Drop**: an empty `invariant_impacts` is admissible | **yes** (open world) |
| SG-FS `freedom_formal` A3 (`constitution_digest`, `declares_new_formal_system`) | Compares a string the caller supplies; the default equals the sealed value | Drop; the digest must be bound by the kernel (signed policy hash) | **yes** |
| SG `analysis/recursive_governance.py` | Depth, fan-out, cycles and HHI over governance links | Port cycle and depth checks for layered policy; drop HHI | no |
| SG `distributed/federation.py` `ConstitutionalConsensus` | N-of-M between kernels | Possible basis for plural verifiers (D13); evaluate later | no |

Missing: layer 0, 1 and 2 with signed, versioned policy, each layer checked by the layer
below; an appeal channel; owner-held encrypted logs. **Rewrite (new).**

## TF11. Dilemmas, precaution and commitments

| Prototype | What it does | Rec. | Caller flag? |
|---|---|---|---|
| FDK `fdk_kernel/guidance.py` `needs_guidance`, `fdk_research/decision.py`, `runtime.py` | DEFER when the legitimate set is empty; a deferred decision never executes | **Port** | no (derived from verdicts) |
| FDK `fdk_research/guidance_resolution.py` | Maps each violation to a typed question, or marks it non-negotiable | **Port** as typed DEFER reasons | no |
| FDK `fdk_research/necessity.py` | No emergency exception; "least harmful" only among permissible options | Port the rule; drop the `harm()` scalar | partial (`Effects` are declared) |
| SG Rust `tcb/sequence.rs`; `goal_tree.rs` and `kernel/goals.py` | Session rights limit; subgoal ⊆ parent | Port | no |
| SG `analysis/multi_agent_coordinator.py` `DependencyAnalyzer` | Cycles and contention in a plan | Port the cycle check for the commitments ledger | partial (the plan is supplied) |

Missing: a commitments ledger (conflict with existing commitments, fixed amount and time,
never beyond delegated resources), precaution against catastrophic irreversible loss, a
break point declared in advance. **Port plus extend.**

## TF12. Agent to agent

| Prototype | What it does | Rec. | Caller flag? |
|---|---|---|---|
| SG Rust `multi_agent.rs` | Spawn attenuation, budget, depth | **Port** (same as TF4) | no |
| SG `distributed/federation.py` `FederatedDecision`, `FederationGateway` | Decisions relayed between kernels with a proof commitment | Borrow the message shape for a signed handshake | no |
| SG `analysis/multi_agent_coordinator.py` `CoalitionChecker` | Authority aggregation and scope escalation across a plan | Port authority aggregation as "coalition judged by participation" (D10) | partial (the plan is supplied) |
| SG `analysis/sovereign_identity.py` | Hash-commitment selective disclosure; research grade | Drop (homemade construction; use Biscuit or a reviewed scheme) | no |
| FDK and SG `machine_coalition_dominion` flag | One boolean, not linked to participation | Drop (D10) | **yes** |

Missing: an exchange of signed non-violation attestations, a first-violator rule, and
isolation of what each agent learns. **Rewrite (new).**

## Summary

| TF | Best existing base | Verdict | Prototypes depend on caller flags? |
|---|---|---|---|
| 1 | SG Rust `dag.rs`/`call_gate.rs`, FDK lattice proofs and verdict artifact | Port and add DEFER-on-unknown | grant side no, violation side yes |
| 2 | FDK `OwnershipGraph` invariants, `ownership_graph.py` taxonomy | Rewrite | graph writable by anyone |
| 3 | FDK `aggregation.py` taxonomy, SG threshold revocation | Rewrite | yes |
| 4 | SG `dag.rs`, `multi_agent.rs`, `inalienable.py` | Port and extend (purpose, duties) | no |
| 5 | SG Rust `tcb/consent.rs` + `consent_semantics.py` as a veto | Port; derive `requires_consent` | yes (`requires_consent`, consent booleans) |
| 6 | FDK `affects` consent rule shape | Rewrite on signed effect manifests | yes, worst case |
| 7 | FDK void-claim rule, SG audit | Rewrite (remedy ledger) | yes |
| 8 | SG `hardened.py`, FDK `accepted_inputs.py`, SG `ifc.py` | Port and extend | mostly no |
| 9 | FDK `verify_guidance`, SG `exit_guarantees.py` | Rewrite the core rule | flags in FS/FDK, not in SG analysis |
| 10 | FDK `rule_registry` + FREEZE | Rewrite (signed layers) | yes in all current checkers |
| 11 | FDK defer and guidance resolution, SG `sequence.rs` | Port and extend (commitments) | mostly no |
| 12 | SG `multi_agent.rs`, federation message shape | Rewrite (handshake) | yes (coalition flag) |

Drop outright: `research/freedom_formal/` (all flags, permissive defaults; its
DIFFERENCE_REPORT's 7/8 delta exists only when the caller sets the flags honestly),
`extensions/synthesis.py`, `extensions/detection.py` in the gate, FP `dos_freedom/`, FT
`azadi_ai_ethics.py`, FKW as a whole (a duplicate of SG).

Port first, because they are signed or structural and have their own tests or red teams:
SG Rust `tcb/` (`dag`, `call_gate`, `consent`, `sequence`), `multi_agent.rs`,
`kernel/inalienable.py`, `kernel/hardened.py`, FDK `accepted_inputs.py` and
`verdict_artifact.py`, and the FDK lattice, algebra and FSM properties.
