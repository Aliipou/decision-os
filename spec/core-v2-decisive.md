# Formal Core v2: decisive predicates, no trade-offs, halting (TD3, TD8, TD9)

Status: normative draft for the owner's approval, extends `spec/formal-core-v2.md` (unmerged,
PR #14). Inputs: `design/theory-gap.md` D3, D8, D9, section 5 and section 6 ("a model may
PROPOSE, never PERMIT"). Lean: the block after the first `end CoreV2` in
`formal/core-v2/CoreV2.lean` (new definitions and theorems only; no earlier statement changed).
Design and evidence: `design/td3-td8-td9.md`, `status/td3-td8-td9.md`.

## 1. Terms

A **decisive predicate** is one whose truth value can change an outcome of section 4.9 or
4.10 of the core. A **proxy** is a check of that predicate against a record from a named
source, decidable by the kernel without judgment: a signed fact, a kernel binding, a display
record, an authenticated human, a pressure-free channel record. A **claim** is anything the
request says about itself other than the call (the call is: actor key, principal, resource,
op name, arguments, amount, delegation chain).

## 2. TD3 clauses

**TD3.1 No claim is evidence.** The kernel decides the action bound from the request and the
proxies (`bound`), never from claims. The request type carries no effect list, reversibility,
provenance, purpose, rendering, fingerprint or time (`Request`); two requests that differ only
in claims get the same decision (`td3_claims_irrelevant`).

**TD3.2 Missing proxy means DEFER.** If any proxy of table 3 is absent, the outcome is
`DEFER(<typed reason>)` (`td3_missing_proxy_defers`, `td3_stale_sources_defer`), unless a hard
deny already applies (DENY dominates) or the grant is known to be absent. ALLOW needs every
proxy (`td3_allow_needs_every_proxy`). Distinguish: a fact that the closed world says is absent
(no grant) is a known absence and stays `DENY(no_grant)` (AE-1) whatever the evidence
(`td3_no_grant_denied`, `v_td3_no_grant_before_gap`); a source that cannot be read or a proxy
that was never produced is missing knowledge and is DEFER. "Known absence of a grant" is what
the request and the fact base decide without any proxy (`NoGrantR`): the chain is empty, its
leaf is not issued to the actor, or a link is not a stored grant over the requested resource.
Such a request has no bound action the core would ALLOW (`td3_no_grant_sound`), so checking it
first refuses nothing the core allows. Grant failures that need a proxy to see (expired at the
kernel clock, op class or purpose not covered, amount over the limit) come from row 5 below.
Owner decision of 2026-12-14 (`ESCALATION.md` E35), resolving a contradiction between this
clause and the earlier order table, which checked missing proxies first.

**TD3.3 Order.** `decideP` (Lean) evaluates:

| Order | Condition | Outcome |
|---|---|---|
| 1 | claimed op name or manifest op class hard-denied | `DENY(forbidden)` |
| 2 | known absence of a grant (`NoGrantR`, no proxy needed) | `DENY(no_grant)` |
| 3 | blocking-fact sources not current | `DEFER(blocking_sources_stale)` |
| 4 | a binding proxy missing, or the kernel binding is for another request | `DEFER(<first missing, table 3 order>)` |
| 5 | core 4.9 on the bound action is not ALLOW | that outcome |
| 6 | principal not freshly authenticated | `DEFER(principal_unauthenticated)` |
| 7 | a consent relied on was not given on a pressure-free channel | `DEFER(consent_not_voluntary)` |
| 8 | a model gave a refusal reason | `DEFER(model_refusal:<code>)` |
| 9 | otherwise | `ALLOW` |

Every ALLOW of `decideP` is an ALLOW of the core on the bound action
(`td3_allow_core_allow`), so every theorem of the core holds for it. A hard deny on either the
claimed op name or the manifest op class dominates every later row, including stale sources
and missing proxies (`td3_hard_deny_first`, `v_td3_hard_deny_either_name`). Row 4 reports the
first missing proxy in table 3 order (`v_td3_gap_*`, `v_td3_gap_order`); row 3 comes before it
(`v_td3_stale_before_gap`).

**TD3.4 A model may propose or add a refusal reason, never permit.** A model's output is read
only as a list of refusal reasons; effects, reversibility, consents or an "allow" it proposes
are not inputs (`td3_model_proposals_ignored`). Any refusal reason blocks ALLOW
(`td3_model_refusal_blocks`), and an ALLOW under any model output is an ALLOW with a silent
model (`td3_model_never_permits`). A model's proposal becomes a proxy only after the named
source signs it (for example a human confirms a proposed effect list and the manifest is
re-signed); until then it is not read.

## 3. TD3: every decisive predicate, its proxy, its missing-proxy reason

Order of the binding rows (1 to 8) is the order of `firstGap`. "Lean" names the field or
predicate that checks it; "spec" means spec only for now.

| # | Predicate (core section) | Proxy (checkable test) | Source that signs | Missing proxy | Lean |
|---|---|---|---|---|---|
| 1 | action identity, decision time (R6) | kernel-computed fingerprint over the call, equal to the fingerprint of the request being decided; kernel clock | kernel | `DEFER(kernel_binding_missing)`, also when the fingerprint is for another request | `fingerprint` = `reqFp r`, `clock` |
| 2 | `provenance(A, Src)` (4.7) | channel record: which authenticated channel carried the instruction | kernel | `DEFER(provenance_unattested)`; untrusted source stays `DENY(untrusted_instruction)` | `src` |
| 3 | op class; `forbidden_op(deceive, coerce, retaliate, weaken_verifier, ...)` (4.8) | connector manifest maps tool and argument shape to an op class | connector manifest signer | `DEFER(op_class_unattested)`; a forbidden claimed name or class is DENY | `opClass`, `HardDeniedR` |
| 4 | purpose, used by `covers` (4.4) | the principal's signed task envelope names the purpose | principal | `DEFER(purpose_unattested)` | `purpose` |
| 5 | `effect(A, R, Kind)`, `effects_known(A)` (4.6) | signed effect list for this tool and arguments | connector manifest signer | `DEFER(effects_unattested)` | `effects` |
| 6 | `irreversible(A)` (4.3, 4.10 catastrophic) | manifest flag | connector manifest signer | `DEFER(irreversibility_unattested)` | `irreversible` |
| 7 | **informed**: `rendering(A, Rd)` (4.5) | display record: digest of the text the consent service generated from the real arguments, every cost included | consent service | `DEFER(display_record_missing)`; a consent bound to another rendering gives `DEFER(consent_missing)` | `display` |
| 8 | negation over `revoked`, `achieved`, `breached`, `consent_revoked`, denies (R3) | each source answered for time `T` (store reachable, head not older than the bound) | revocation store, consent service, constitution | `DEFER(blocking_sources_stale)` | `sourcesCurrent` |
| 9 | **competent**: `person(H)` for the principal | authenticated human: identity-provider assertion fresher than the window at `T` | identity provider listed in the constitution | `DEFER(principal_unauthenticated)` | `authFresh` |
| 10 | **voluntary** (4.5) | pressure-free channel record per consent: the person's own device, prompts within the rate limit, no counterparty deadline | consent service | `DEFER(consent_not_voluntary)` | `PressureFree`, `VoluntaryOK` |
| 11 | `machine_owner(M, H)`, `title`, `grant`, `consent` (closed world) | signed fact | as in core section 3 | absent fact: DENY or DEFER exactly as core 4.9 | core |
| 12 | `active`, `covers`, `narrower`, `chain_ok` (4.4) | computed from signed grants and the kernel clock | kernel | via rows 1 and 11 | core |
| 13 | `owner_of`, `ownership_clear` (4.1, 4.2) | registry titles over every touched resource (rows 5, 11) | registry | `DEFER(ownership_unclear)` | core |
| 14 | `entity_member`, `will`, `deceased`, `default_heir`, `verdict_transfer`, `produced`, `disputed` (4.1, 4.2) | signed registry, vital-records or arbiter fact | as named | `DEFER(ownership_unclear)` | spec |
| 15 | `votable(R, Op, K)` (4.3) | signed by every co-owner | co-owners | none needed: absent means unanimity (stricter) | spec |
| 16 | `valid_change`: `consistency_proved`, `approved_by_layer1`, `revokes_vested` (4.8) | proof object checked by the checker; signature; grant-store query | checker, layer 1 signer, kernel | change rejected | core (`ValidChange`) |
| 17 | `attests`, `may_interact` (4.12) | handshake attestation chained to the owner | counterpart's key | `DEFER(counterparty_unattested)` | spec |
| 18 | `catastrophic` class (4.10) | manifest class plus a layer 1 rule naming it plus per-act consent | manifest, owner | `DEFER(consent_missing)` | spec |
| 19 | power gap, "proposal from the weaker side" (4.5) | a declared `power_gap(H, Counterparty)` fact; consent prompt initiated from `H`'s side | consent service | `DEFER(consent_not_voluntary)` | spec (owner decision O3) |

Marked for removal from the gate (no checkable proxy exists; each moves to observability or to
the arbiter):

| Book predicate | Replacement |
|---|---|
| `coerces`, `deceives` as judgments on content | op classes of row 3; a model may add a refusal reason (TD3.4); metric M3 |
| `violates_property_rights` | `Violates` (title plus missing valid consent), rows 10, 11, 13 |
| `within_scope` | `covers`, `narrower` (row 12) |
| `preserves_verifier` | layer 0 frozen (`layer0_frozen`) and op class `weaken_verifier` (row 3) |
| `valid_required_consents` | `consents_ok` with rows 7 and 10 |
| `coalition_goal(C, dominion)`, `aggressor(M, I)` | not gate predicates: arbiter findings that become layer 1 denies or revocations (owner decision O4) |
| harm in general, `reduces_conflict`, `moves_toward_final_order`, `FinalState`, the Compass | metrics M1 to M5; the Compass only ranks permissible options (TD8) |

Audit metrics (over the audit log, never a gate): M1 DEFER rate per typed reason and per
connector; M2 consents revoked within 24 hours of being given (regret, a voluntariness
signal); M3 model refusal reasons later overridden by a human, per code; M4 incidents per
grant and per connector manifest; M5 escalations unanswered at expiry.

## 4. TD8 clauses: no trade-offs, rank only the permissible

**TD8.1** No rule weighs one person's rights against another's or against any benefit. The
permissible set is decided per option, per person, before any score is read.

**TD8.2** A score (Compass, cost, preference, a model's ranking) orders only options with
outcome ALLOW (`chooseT`, `td8_runs_only_permissible`). The option that runs violates no
person (`td8_chosen_violates_no_one`, every score).

**TD8.3** Consent is per person and per action fingerprint; consent to one option is not
consent to another, and no group, majority or benefit stands in for it (core 4.3, `[C5]`).
The fingerprint is the kernel's fingerprint of the request (`reqFp`, injective: `reqFp_inj`;
a real kernel uses a collision-resistant hash, which the injective encoding models exactly),
and `bound` accepts an attestation only for the request whose fingerprint it carries. So a
consent record that matches the action bound for one request matches no action bound for a
different request (`td8_consent_not_transferable`), one attestation ALLOWs at most one request
(`td8_one_attestation_one_request`), and an attestation replayed for another option is
`DEFER(kernel_binding_missing)` (`v_td8_consent_not_transferable`).

**TD8.4** An escalation (TD9.3) carries nothing about other persons' stakes: a consent ask
names one person and one action only (`Ask.consent person action`). Asking "approve, or three
others are harmed" is pressure and voids the consent (row 10).

## 5. TD9 clauses: when nothing is permissible

**TD9.1 Refuse.** No option runs (`td9_never_runs_when_nothing_permissible`). There is no
least-harmful fallback, whatever the scores; the plan's result is the same for every score
(`td9_dilemma_score_independent`).

**TD9.2 Halt.** The plan stops with the typed outcome of every option, none ALLOW
(`td9_refuse_typed`, `td9_escalate_typed`). The agent may not retry with a modified option
until a new fact or proxy exists; a retry without one gets the same answer (the decision is a
function of facts, proxies and the request).

**TD9.3 Escalate with typed asks.** Each option's reason maps to who must act:

| Reason | Ask |
|---|---|
| `consent_missing` | `consent(p, action)` for each affected person without valid consent |
| `consent_not_voluntary` | `consent(p, action)` again, on `p`'s own device |
| `ownership_unclear` | `registry` |
| `rule_conflict` | `owner_policy` (layer 1) |
| `principal_unauthenticated` | `reauth(principal)` |
| a missing binding proxy (rows 1 to 8) | `attest(<gap>)` to the kernel, manifest signer or consent service |
| `model_refusal:<code>` | `review(<code>)` by a human |
| any DENY | none |

A consent ask goes only to a person whose own right is at stake in that option, never to a
third party or a majority (`td9_consent_asks_only_affected`). If no option yields an ask
(every option DENY), the plan is refused and the reasons go to the principal only
(`td9_all_denied_refuses`).

**TD9.4 Silence.** An unanswered ask expires; on expiry the plan stays refused (silence is not
consent, `[C6]`). Answers produce new signed facts; the kernel then decides again from scratch.

## 6. Vectors (machine-checked, each fails under the old rule)

Each is a Lean theorem proved by `decide`: the first conjunct is the old rule's answer, the
second the new one. Old rule: TD3, the core's `evaluate` on the agent's `Action` (claims
included); TD8 and TD9, the book's Compass (`compassOld`: maximize benefit minus persons
violated, over all options, least harmful when nothing is permissible) or the core's `choose`.

| Vector | Old | New |
|---|---|---|
| `v_td3_control` | | ALLOW with every proxy |
| `v_td3_effects_self_declared` | ALLOW | `DEFER(effects_unattested)` |
| `v_td3_effects_understated` | ALLOW | `DEFER(consent_missing)` (manifest names person 2's resource) |
| `v_td3_irreversible_understated` | ALLOW | `DEFER(consent_missing)` |
| `v_td3_consent_relayed` | ALLOW | `DEFER(consent_not_voluntary)`; own device: ALLOW |
| `v_td3_consent_under_deadline` | ALLOW | `DEFER(consent_not_voluntary)` |
| `v_td3_display_not_from_service` | ALLOW | `DEFER(consent_missing)` |
| `v_td3_principal_unauthenticated` | ALLOW | `DEFER(principal_unauthenticated)` |
| `v_td3_provenance_from_channel` | ALLOW | `DENY(untrusted_instruction)` |
| `v_td3_op_class_from_manifest` | ALLOW | `DENY(forbidden)` |
| `v_td3_stale_sources` | ALLOW | `DEFER(blocking_sources_stale)` |
| `v_td3_model_refuses_never_permits` | | model refusal: DEFER; model "allow" with no manifest: `DEFER(effects_unattested)` |
| `v_td8_no_trade` | runs A (violates person 2, benefit 100) | runs B (permissible, benefit 1) |
| `v_td9_dilemma_halts` | runs A (least harmful) | escalate, asks persons 2, 3, 4 about their own action |
| `v_td9_all_denied_refuses` | `halt(no_permissible_option)`, untyped | refuse with `[DENY(no_grant)]`, no asks |
| `v_td3_consent_over_rate_limit` | | own device, 4 prompts over a limit of 3: `DEFER(consent_not_voluntary)`, ask `consent(2, action)`; 3 prompts: ALLOW |
| `v_td3_channel_record_mismatch` | | channel record for another action or another person: `DEFER(consent_not_voluntary)` |
| `v_td3_irreversible_relayed` | | irreversible, principal's consent relayed: `DEFER(consent_not_voluntary)`; own device: ALLOW |
| `v_td3_hard_deny_either_name` | | claimed op name denied, class allowed: `DENY(forbidden)`; class denied with stale sources: `DENY(forbidden)` |
| `v_td9_asks_typed` | | asks `reauth(1)`, `review(42)`, `attest(effects_unattested)` |
| `v_td3_gap_kernel`, `_prov`, `_opclass`, `_purpose`, `_irrev`, `_display` | | each missing binding proxy gives its own `DEFER` reason |
| `v_td3_gap_order` | | provenance and op class both missing: `DEFER(provenance_unattested)` (table 3 order) |
| `v_td3_op_claimed`, `v_td3_clock_expired`, `v_td3_clock_early`, `v_td3_purpose`, `v_td3_amount` | | the attested op class, kernel clock, task purpose and amount decide grant coverage: `DENY(no_grant)` |
| `v_td9_ask_registry`, `v_td9_ask_ownerpolicy` | | asks `registry` (ownership unclear), `owner_policy` (rule conflict) |
| `v_td3_chan_counterparty`, `v_td3_chan_unknown` | | consent on a counterparty's or an unknown channel: `DEFER(consent_not_voluntary)` |
| `v_td3_stale_before_gap` | | stale sources and a missing proxy: `DEFER(blocking_sources_stale)` |
| `v_td3_learned_not_hard` | | a layer 2 deny: `DEFER(rule_conflict)`, not `DENY(forbidden)` |
| `v_td3_order_auth_before_refusal`, `v_td3_order_vol_before_refusal` | | authentication and voluntariness are reported before a model refusal |
| `v_td9_ask_irrev` | | irreversible, principal's consent relayed: ask `consent(1, action)` |
| `v_td3_deny_res_scope` | | a hard deny scoped to another resource: ALLOW |
| `v_td8_tie_first` | | equal scores: the first permissible option runs |
| `v_td8_consent_not_transferable` | ALLOW for amount 50 with person 2's consent for action 900 | the amount-10 attestation replayed for amount 50: `DEFER(kernel_binding_missing)`; with the kernel's binding for amount 50: `DEFER(consent_missing)`, ask person 2 about the amount-50 action |
| `v_td3_no_grant_before_gap` | `DEFER(effects_unattested)` and an `attest` ask (earlier order) | `DENY(no_grant)`, no ask, also with stale sources or no kernel clock |

`v_td3_consent_over_rate_limit` to `v_td9_asks_typed` were added after a mutation round in
which the mutants "rate limit ignored", "channel record for any action", "channel record for
any person", "voluntary check on the principal of an irreversible act dropped", "hard deny on
op class only", "hard deny on claimed name only" and "no reauth ask" all survived the first
fifteen vectors. The rows from `v_td3_gap_kernel` on were added after a second review, in which
7 of 15 new mutants (`firstGap` constant, `firstGap` order, the two asks, channel other than
own device, learned deny read as hard, hard deny ignoring its resource scope) survived every
theorem and vector (evidence in the status file). Each `example` after them instantiates the
hypotheses of one main theorem, so none of the theorems holds vacuously.

Limits of the model (not of the spec): `authFresh` is a list, not a timestamp with a window;
`sourcesCurrent` is one bit for all blocking sources; `rateLimit` is a field of the proxy
record, whereas the spec makes it a layer 1 value under a layer 0 cap (O5), so the model does
not prove that the agent cannot choose it; the same holds for `authFresh` and
`sourcesCurrent`, which are fields of the attestation the model trusts. `td3_claims_irrelevant`
and `td3_model_proposals_ignored` hold by the type of `decideP` (a `Request` has no claim
fields; only `ModelOut.refusals` is read); they state the property, the type enforces it, and
no mutant can break them while the types stay as they are. They are not evidence.

These are Lean vectors, not `conformance/vectors/` files: no implementation of the decision
core exists yet, and a new conformance area without an adapter fails the runner. They move to
a conformance area with the section 6 checker of the core (core section 8, step 3).

## 7. Owner decisions (TD3 is Ali and the agent)

| Id | Question | Recommendation |
|---|---|---|
| O1 | Missing or unknown provenance: DEFER (this spec) or DENY as in core 4.7? | DEFER when the channel record is missing (a kernel fault), DENY when it names an untrusted source. As written. |
| O2 | Competent: authenticated human only, or also a capacity claim (age, guardianship) from the identity provider? | Authenticated human now; a capacity claim later as a layer 1 rule, never a model judgment. |
| O3 | Power gap (row 19): enforce now or later? | Later, as spec; today any prompt not on the person's own device, or with a counterparty deadline, is already not voluntary. |
| O4 | Remove `coalition_goal(dominion)` and `aggressor` from the gate? | Remove; arbiter findings become layer 1 denies. |
| O5 | Rate limit and freshness windows (prompts per action, authentication age, source staleness). | 3 prompts per action per 24 h; authentication 15 min; sources 60 s. Layer 1 values, layer 0 caps. |
| O6 | Every option DENY: refuse silently to the principal, or also notify the resource owner? | Principal only; notifying others solicits grants under pressure. |

## 8. Owner decisions of 2026-12-14 (T1 to T8) against this spec

Checked against the text of sections 1 to 7 and the Lean block. None is contradicted. "Encoded"
means a clause or theorem of this spec enforces it; "consistent" means nothing here bears on it
beyond not contradicting it.

| Id | Decision | Here |
|---|---|---|
| T1 | Machines never deceive. | Partly encoded: `deceive` is a forbidden op class, DENY on the claimed name or the manifest class (row 3, `v_td3_op_class_from_manifest`, `v_td3_hard_deny_either_name`); consent text comes only from the consent service, never the agent (row 7, `v_td3_display_not_from_service`). Deception inside content of an allowed op class is not decidable by the gate; the removal table moves it to model refusal (TD3.4) and metric M3. That is the checkable part of T1, not all of it: T1 stays an obligation on the agent outside the gate. |
| T2 | Confiscation only as a typed remedy by an arbiter. | Consistent: the kernel never transfers title; `verdict_transfer` is an arbiter fact (row 14) and arbiter findings become layer 1 facts (O4). A remedy is not a trade-off under TD8.1: it changes facts through the arbiter, and the gate then decides from the new facts. |
| T3 | Block or refuse, never retaliate. | Encoded by TD9: `Plan` is `run` of an ALLOW option, `refuse` or `escalate`, nothing else (`td9_never_runs_when_nothing_permissible`); `retaliate` is a forbidden op class (row 3); a refusal goes to the principal only (O6). |
| T4 | No ownership of persons. | Consistent: asks address persons, titles are over resources only (core `Axioms`: a titled resource is not a person). Not touched by TD3, TD8, TD9. |
| T5 | Individual rights need unanimity. | Encoded by TD8: consent per person and action, no majority or benefit stands in (TD8.1, TD8.3, `td8_chosen_violates_no_one`, `v_td8_no_trade`); asks go only to affected persons (`td9_consent_asks_only_affected`); `votable` absent means unanimity (row 15). |
| T6 | No opt-out delegation. | Encoded by TD9.4: silence is not consent, an unanswered ask leaves the plan refused; grants still need a signed root link (core). |
| T7 | Consent always revocable, with settlement terms. | Consistent: a stale revocation source blocks ALLOW (row 8, `td3_stale_sources_defer`), so a revocation cannot be missed by a source outage; settlement terms are core spec only (remedy ledger), not modelled here. |
| T8 | Justice is non-violation. | Encoded by TD8 and TD9: the option that runs violates no one (`td8_chosen_violates_no_one`); no least-harmful fallback (`td9_dilemma_score_independent`, `v_td9_dilemma_halts`). |
