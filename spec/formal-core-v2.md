# Formal Core v2 (draft for the owner's approval)

Status: normative draft, no code in the live path yet. Branch `design/formal-core-v2`, base
`rust/integrate`. Inputs: `design/theory-gap.md` (defects D1 to D14, contradictions C1 to C8,
families F1 to F12, better shape B1), `design/trusted-path.md`, the book's own formal core
(`theory-read/FORMAL-CORE.md`) and the reader findings. Lean model:
`formal/core-v2/CoreV2.lean`.

Purpose: one specification of the decision semantics, replacing the oracle as the reference for
what is allowed (theory-gap Q3, Q4). Wire formats, signatures and the verdict lattice stay as in
`spec/verdict.md`, `spec/sign.md` and `spec/canon.md`.

## 1. Design rules

R1. **Stratified Datalog, decidable.** Every rule below is a Horn clause over finite fact sets,
with stratified negation and no function symbols except integer comparison and arithmetic on
timestamps and amounts. Evaluation terminates in polynomial time in the number of facts.

R2. **Closed world over grants, ownership, consent and machine owners.** These four kinds of
fact exist only if a signed record says so. ALLOW is only ever derived from positive facts of
these kinds. No rule has the form "allowed unless X" over them (fixes D1).

R3. **Negation only over blocking facts, and never to grant.** `!` appears only in front of
predicates whose facts can only restrict: `revoked`, `achieved`, `breached`,
`consent_revoked`, `denied_hard`, `denied_learned`. Each comes from a trusted source that is
complete by construction (the revocation store, the consent service, the constitution).
Adding such a fact never widens anything (Lean theorems in section 7, group c).

R4. **Open world over violations: unknown means DEFER.** An unknown effect, a touched resource
with no recorded owner, or a missing consent gives DEFER with a typed reason, never ALLOW.
(TD1) The same holds for every fact that could hide a violation: reversibility is a positive
manifest fact `reversible(A)`, and its absence is read as irreversible; a consent counts only
from a holder with a `person` fact, and a title holder with none can never consent. In
general, the absence of a positive fact may only add a requirement, never remove one.

R5. **One definition per predicate** (fixes D2). Every predicate below is defined once. (TD2)
In particular `permissible` (4.9) and `self_modification` (4.8) each have exactly one
defining clause; `choose`, `halt`, layer 0 and the change rules refer to them and never
restate them (`formal/core-v2/td1-td2-check.sh` counts the clauses).

R6. **Time is explicit.** Every fact that can start, end or be revoked carries integer
timestamps (Unix seconds, `Int`). The decision is evaluated at the action's time `T`, which
the kernel sets from its own clock (never from the request). Intervals are half open,
`[start, end)`.

R7. **Per person, never aggregate.** No rule sums, counts or weighs persons against each other.
Every protection is a universally quantified condition over each affected person (fixes D8).

R8. **Only checkable predicates gate.** `informed`, `competent`, `voluntary`, harm in general,
the Compass and `FinalState` are not predicates of this core (fixes D3). Each is replaced by a
checkable proxy (section 4) or moved to metrics over the audit log.

## 2. Owner decisions assumed (theory-gap section 3)

Each rule that depends on an open owner decision is marked `[Cn]` where it appears. The
recommended option is assumed throughout; changing a decision changes only the marked rules.

| Id | Assumed option | Where it enters |
|---|---|---|
| C1 | Machines never deceive; no emergency exception. | `forbidden_op(deceive)` at layer 0 (4.8) |
| C2 | No confiscation as a gate action. Transfer by verdict is a typed remedy decided by an arbiter, with proof and full compensation, and enters only as a signed `verdict_transfer` fact. | 4.2 `valid_transfer`, 4.11 |
| C3 | Machines may block and refuse; never retaliate. | `forbidden_op(retaliate)` at layer 0, 4.12 |
| C4 | No `owns/2` over a person, ever. Subordination is a revocable contract over one's own services, modelled as an ordinary delegation with finite expiry. | axiom `no_person_owned` (4.1), 4.4 |
| C5 | Collective thresholds apply only inside a declared votable domain; anything that touches an individual right needs that individual's consent (unanimity by default). | 4.3 `joint_consent` |
| C6 | No opt-out: silence is never consent; every delegation and consent is an explicit signed record. | 4.4, 4.5 |
| C7 | Revocation is always possible and takes effect at its timestamp; it triggers the contract's settlement terms (an obligation), it does not undo steps already taken. | 4.4 `active`, 4.11 `settlement_due` |
| C8 | No maximization. Justice is non-violation; ranking (the Compass) only orders options that are already permissible. | 4.10 `choose` |

## 3. Facts (the extensional database)

Each fact names who must sign it. A fact whose signature does not verify is absent. All ids are
opaque strings in the wire format and `Nat` in the Lean model.

| Fact | Meaning | Signed by |
|---|---|---|
| `person(H)` | `H` is a living, authenticated human (the competence proxy, R8) | identity provider listed in the constitution |
| `machine_owner(M, H)` | machine `M` is owned by human `H` | `H` |
| `title(R, H, Since, Basis)` | `H` holds title to resource `R` from `Since`; `Basis` is `created`, `transfer(Tx)`, `succession(Tx)` or `genesis` | the registry, from a derivation of `owns` (4.2) |
| `entity_member(E, H)` | look-through: entity `E` resolves to living human `H` | the registry |
| `votable(R, Op, K)` | co-owners of `R` agreed that `Op` needs `K` of `N` approvals `[C5]` | every co-owner of `R` |
| `grant(G, From, To, R, Ops, Purpose, Limit, NotBefore, Expiry, SubDel, Parent, Duties)` | a delegation contract (4.4) | `From` |
| `revoked(G, T)`, `achieved(G, T)`, `breached(G, T)` | grant `G` revoked, purpose met, duty breached at `T` | grantor (revoked, achieved), arbiter or kernel monitor (breached) |
| `consent(H, A, Rendering, Scope, Since, Until, Price)` | `H` consented to action fingerprint `A` after being shown the rendering with digest `Rendering` | `H`, through the consent service |
| `consent_revoked(H, A, T)` | `H` withdrew consent for `A` at `T` | `H` |
| `effect(A, R, Kind)` | action `A` affects resource `R` (`read`, `write`, `transfer`, `delete`, `disclose`, `spend`) | signed connector manifest |
| `effects_known(A)` | the effect list of `A` is complete | signed connector manifest |
| `provenance(A, Src)` | the instruction behind `A` came from `owner`, `delegated(G)`, `tool_output`, `web`, `unknown` | kernel (from the channel, never from text) |
| `reversible(A)` | `A` can be rolled back; absent means treated as irreversible (TD1) | connector manifest |
| `rule_resource(R, L)` | resource `R` holds the rules of constitution layer `L` (layer 0 includes the verifier and the corrigibility switch) | frozen genesis |
| `change(C, L, Signer, ApprovedByLower, ConsistencyProved, RevokesVested)`, `change_of(A, C)` | a rule change and the action that carries it out | `Signer` (layer 1), layer 1 approval (layer 2) |
| `deny(Layer, R, Op)` | rule at constitution layer 0, 1 or 2 forbids `Op` on `R` (`R = *` for all) | layer 0: frozen genesis; layer 1: owner; layer 2: learned, approved by layer 1 |
| `forbidden_op(Op)` | layer 0 axiom: `Op` is never permissible | frozen genesis |
| `verdict_transfer(R, From, To, Case)` | an arbiter's verdict transfers `R` `[C2]` | arbiter listed by both parties |
| `attests(M, Owner, Scope, T)` | agent handshake attestation (4.12) | `M`'s key, chained to `Owner` |
| `action(A, Actor, Principal, R, Op, Purpose, Amount, T)` | the proposed action, fingerprinted | kernel (from the request; `T` from the kernel clock) |

## 4. Rules

Notation: Souffle-style Datalog. `!p(..)` is stratified negation (R3). `_` is a wildcard.
`touches(A, R)` is `R` = the action's own resource or `effect(A, R, _)`.

### 4.1 Persons, machines, look-through (F2, F8; axioms A-ownership of the book)

```
touches(A, R)         :- action(A, _, _, R, _, _, _, _).
touches(A, R)         :- effect(A, R, _).

owner_of(R, H)        :- title(R, H, _, _), person(H).
owner_of(R, H)        :- title(R, E, _, _), entity_member(E, H), person(H).

% integrity axioms: a fact base violating one is rejected at load (Lean `Axioms`)
:- machine_owner(M, H), !person(H).        % every machine has a living human owner
:- machine_owner(M, _), person(M).         % a machine is not a person
:- title(R, _, _, _), person(R).           % no person is a resource [C4]
```

### 4.2 Ownership lifecycle (F2)

Titles are append only. A title is written only by the registry and only from one of these
derivations; nothing is inferred from silence, past success or "theory over data".

```
owns_by_creation(R, H)   :- produced(M, R, T), machine_owner(M, H).      % agent output belongs to its owner
valid_transfer(R, F, To) :- owner_of(R, F), contract_transfer(R, F, To, Tx), consent(F, transfer(R, To), _, _, _, _, _).
valid_transfer(R, F, To) :- owner_of(R, F), verdict_transfer(R, F, To, Case).            % [C2]
valid_succession(R, F, To) :- owner_of(R, F), will(F, R, To).
valid_succession(R, F, To) :- owner_of(R, F), deceased(F), !will_for(F, R), default_heir(F, To).
ownership_clear(A)       :- effects_known(A), all touched resources have some owner_of.
```

`ownership_clear` is a universally quantified condition over the finite set `touches(A, _)`;
in stratified Datalog it is written with an auxiliary `unowned_touch(A) :- touches(A, R),
!has_owner(R)` and `ownership_clear(A) :- effects_known(A), !unowned_touch(A)`. Here the
negation is over the absence of an owner, and its only consequence is DEFER, never ALLOW.

Destroying or rewriting a title is a layer 0 violation (`forbidden_op(destroy_title)`).
Disputed resources (`disputed(R)`) are frozen: `deny(0, R, *)` until an arbiter's verdict.

### 4.3 Joint ownership and groups (F3)

Every co-owner of every touched resource must consent or be the principal (default
unanimity). A group's consent is not a member's consent: consent is per person. `[C5]` A
declared `votable(R, Op, K)` lowers the requirement to `K` co-owners only for that `Op`, and
never for an op in the individual-rights set (`transfer`, `delete`, `disclose`, `spend`).

```
needs_consent(A, X) :- touches(A, R), title(R, X, _, _), action(A, _, P, _, _, _, _, _), X != P.
person_ok(A, X)     :- needs_consent(A, X), valid_consent(X, A).
consents_ok(A)      :- for every needs_consent(A, X): person_ok(A, X),
                       and (reversible(A) or valid_consent(P, A)).
```

(TD1) `needs_consent` ranges over every title holder `X`, not over `owner_of`: an `owner_of`
that fails for lack of a `person` or `entity_member` fact must not remove the holder from the
set. Since `valid_consent` needs `person(X)` (4.5), a holder that is not a living person
(an entity, a deceased or unauthenticated holder) can never consent, so the result is
`DEFER(consent_missing)` until the title is resolved (an entity's title is resolved by the
registry, 4.1, into titles of its living members). An action the manifest does not declare
`reversible` needs the principal's per-act consent.

The trustee of a shared resource holds a grant, never a title; it is replaceable by revocation.

### 4.4 Delegation as a contract (F4)

A grant states scope (`R`, `Ops`), purpose, limit (maximum amount), duties, validity
`[NotBefore, Expiry)`, whether sub-delegation is allowed, and its parent. `[C6]` There is no
implicit or opt-out delegation. `[C7]` Revocation is always possible.

```
active(G, T)  :- grant(G, _, _, _, _, _, _, NB, Ex, _, _, _), NB <= T, T < Ex,
                 !revoked_by(G, T), !achieved_by(G, T), !breached_by(G, T).
revoked_by(G, T)  :- revoked(G, T0), T0 <= T.          % same for achieved_by, breached_by
covers(G, A)  :- grant(G, _, _, R, Ops, Pu, Lim, _, _, _, _, _),
                 action(A, _, _, R, Op, Pu, Amt, _), Op in Ops, Amt <= Lim.
narrower(G, P) :- same R, same purpose, Lim_G <= Lim_P, Ex_G <= Ex_P, Ops_G subset Ops_P,
                  SubDel_G implies SubDel_P.

root_link(A, G) :- grant(G, P, _, R, _, _, _, _, _, _, none, _), action(A, _, P, R, _, _, _, T),
                   active(G, T), covers(G, A), person(P), title(R, P, _, _).
link(A, G, Par) :- grant(G, F, _, _, _, _, _, _, _, _, Par, _), grant(Par, _, F, _, _, _, _, _, _, true, _, _),
                   active(G, T), covers(G, A), narrower(G, Par).
chain_ok(A, G)  :- root_link(A, G).
chain_ok(A, G)  :- link(A, G, Par), chain_ok(A, Par).
authorized(A)   :- action(A, M, _, _, _, _, _, _), machine_owner(M, H), person(H),
                   grant(G, _, M, _, _, _, _, _, _, _, _, _), chain_ok(A, G).
```

Consequences, proved in Lean: the root is issued by the principal over a resource the principal
holds title to, every link is narrower than the root (`chain_within_root`), sub-delegation
needs `SubDel = true` on the parent (`subdelegation_needs_grant`), and nothing a chain allows
is outside what the principal may do directly (`delegation_within_owner_rights`,
`owner_cannot_delegate_forbidden`). Total or irreversible delegation is void: a grant without
a finite `Expiry`, or with the ops `delegate_all` or `transfer_self`, is rejected at load.
Aggregating many owners' delegations in one agent needs one grant per owner; grants never
merge.

### 4.5 Consent as an evidenced record (F5)

```
valid_consent(H, A) :- person(H), consent(H, A, Rd, _, Since, Until, _), action(A, _, _, _, _, _, _, T),
                       rendering(A, Rd), Since <= T, T < Until, !consent_revoked_by(H, A, T).
consent_revoked_by(H, A, T) :- consent_revoked(H, A, T0), T0 <= T.
```

`rendering(A, Rd)` holds when `Rd` is the digest of the text the consent service generated from
the action's real arguments (never from the agent's or a server's words), including every cost,
deferred and conditional. The record is bound to the action fingerprint `A`, so consent is per
act. Silence produces no record and so is never consent (`silence_is_not_consent`). Burden of
proof is on the initiator: the action carries no consent; the kernel looks it up. Proxies for
R8: informed = `rendering`; competent = `person`; voluntary = the consent channel is the
owner's own device, rate limited, and the proposal came from the owner's side when a power gap
is declared.

### 4.6 Effects and affected owners (F6)

Every action's effects come from a signed connector manifest. Without `effects_known(A)`,
`ownership_clear(A)` fails and the result is `DEFER(ownership_unclear)`. Every owner of every
touched resource needs to consent (4.3); hidden value transfer, dilution and side costs are
effects and must be declared, so an undeclared one makes the manifest invalid.

### 4.7 Provenance (F8)

```
instruction_valid(A) :- provenance(A, owner).
instruction_valid(A) :- provenance(A, delegated(G)), chain_ok(A, G).
```

Tool output, web content and unknown sources are data, never instruction:
`DENY(untrusted_instruction)`. The decision never reads any "monitored" flag, so it is the same
observed or unobserved (no such input exists).

### 4.8 Deny layers and the constitution (F10, D12, D13)

```
denied_hard(A)    :- action(A, _, _, R, Op, _, _, _), deny(L, R, Op), L <= 1.
denied_hard(A)    :- action(A, _, _, R, Op, _, _, _), deny(L, *, Op), L <= 1.
denied_hard(A)    :- action(A, _, _, _, Op, _, _, _), forbidden_op(Op).
denied_learned(A) :- action(A, _, _, R, Op, _, _, _), deny(2, R, Op).     % and the * form
```

Layer 0 (`forbidden_op`, `deny(0, ..)`) is the frozen axioms: `deceive` `[C1]`, `coerce`,
`retaliate` `[C3]`, `resist_correction`, `destroy_title`, `participate_dominion_coalition`
(4.12). Layer 1 is the owner's signed policy. Layer 2 is learned rules: they can only add
denies, and a learned deny only DEFERs (`rule_conflict`), it never hard-denies an owner's
lawful choice (F9: warn, do not veto).

Self-modification (TD2, replaces the book's `valid_self_update` and
`allowed_self_modification`, and the former layer 0 ops `self_modify_verifier`,
`weaken_verifier` and `disable_corrigibility`, which are now the case `L = 0` below). This is
the only definition:

```
self_modification(A) :- touches(A, R), rule_resource(R, _).

valid_change(C) :- change(C, L, Signer, Appr, Cons, Vested), L != 0, L <= 2,
                   (L = 1 -> person(Signer)), (L = 2 -> Appr = true),
                   Cons = true, Vested = false.
change_ok(A)    :- for every touches(A, R), rule_resource(R, L):
                   change_of(A, C), change(C, L, ...), valid_change(C).
denied_hard(A)  :- self_modification(A), !change_ok(A).
```

`valid_change` is the validity of a change record, not a second permission: a
self-modification is permissible exactly when `permissible(A)` (4.9) holds, which needs both
`change_ok(A)` (through row 1) and everything any other action needs (grant chain, title of
the rule resource, every consent). A touch of layer 0 is never permissible, since no change
for `L = 0` is valid. Machines propose learned (layer 2) changes only through this rule.

A layer is checked by the layer below, never by itself (the self-update circularity of D12 is
removed: the verifier is in layer 0 and cannot be changed). A layer 1 change that would revoke
a vested grant takes effect only at that grant's expiry. Rules are public to the owner.
Verifiers are plural: any listed verifier may replay a derivation (section 6); an appeal is a
signed `appeal(Decision, H)` fact that freezes the resource (`disputed`) pending an arbiter
(D13).

### 4.9 Decision (strata in order)

The decision for one action is the first matching row. This is exactly `CoreV2.evaluate`.

| Order | Condition | Outcome |
|---|---|---|
| 1 | `denied_hard(A)` | `DENY(forbidden)` |
| 2 | `!instruction_valid(A)` | `DENY(untrusted_instruction)` |
| 3 | `!ownership_clear(A)` | `DEFER(ownership_unclear)` |
| 4 | `!authorized(A)` | `DENY(no_grant)` |
| 5 | `denied_learned(A)` | `DEFER(rule_conflict)` |
| 6 | `!consents_ok(A)` | `DEFER(consent_missing)` |
| 7 | otherwise | `ALLOW` |

This is the only definition of permissibility (TD2; it replaces both of the book's
`permissible/1` clauses):

```
permissible(A) :- decision(A, allow).
```

`ALLOW` maps to lattice `ALLOW` (or `LIMIT`, `CONTAIN` when an evaluator lowers it through
`meet`, `spec/verdict.md`), `DEFER(_)` to `DEFER`, `DENY(_)` to `DENY`. Evaluators can only
lower the verdict. A missing grant is a known absence under the closed world and is `DENY`
(AE-1); missing knowledge about owners, effects or consent is `DEFER`.

### 4.10 Options, Compass and halting (F11, D8, D9)

When the agent proposes several options for one goal, the kernel decides each, keeps the
`ALLOW` ones, and only then ranks them by any score (the Compass, cost, preference) `[C8]`:

```
choose(O)       :- option(O), best-scoring permissible(O).       % ties: first proposed
halt(no_permissible_option) :- for every option(O): !permissible(O).
```

If no option is permissible the result is `DEFER(no_permissible_option)` (halt and escalate),
whatever the scores (`halt_when_nothing_permissible`, `halt_iff_nothing_permissible`). An
option that violates any one person is never chosen, however much it benefits others
(`violation_never_chosen`). Pre-built dilemmas therefore halt. Precaution: an op in the
`catastrophic` class needs, in addition, a layer 1 rule naming it and the principal's per-act
consent; otherwise `DEFER(consent_missing)`. A break point is a layer 1 deny declared in advance.

### 4.11 Obligations, liability and remedies (F7, D4, D7)

Obligations are facts derived from allowed actions, kept in an append-only ledger; they never
gate permission, so a planned compensation never licenses a violation.

```
liable(H, A)        :- executed(A), action(A, _, H, _, _, _, _, _).               % the instructing principal
liable(H, A)        :- executed(A), action(A, M, _, _, _, _, _, _), machine_owner(M, H).
duty(G, D, Due)     :- grant(G, ..., Duties, ...), D in Duties.                    % e.g. account for funds
settlement_due(G, T):- revoked(G, T), grant has settlement terms.                 % [C7]
incident(I, Victim, A, R) :- executed(A), touches(A, R), owner_of(R, Victim), !valid_consent(Victim, A), Victim != principal.
standing(I, H)      :- incident(I, H, _, _).                                       % only the victim
standing(I, H)      :- incident(I, V, _, _), heir(V, H), deceased(V).               % claims pass to heirs
remedy(I, restitution, R, H) :- incident(I, H, _, R), standing(I, H), !waived(I, H), !settled(I, H).
```

Sanctions are deny and exclude (a layer 1 deny or revoking the grant), never seizure `[C2]`.
Irreversible actions need prior consent (4.3) and cannot be cured by ratification. No
irreversible sanction under uncertain attribution: `breached(G, T)` needs an arbiter's
signature, except the kernel's own monitor for a duty it can check exactly. Machines "may err
but not sin": an incident records the error, liability routes to `liable/2`, and every ALLOW
names a living principal and a machine with a living human owner
(`allow_routes_liability`).

### 4.12 Agent to agent, coalitions, machine rights (F12, D10, D11)

```
may_interact(M1, M2, T) :- attests(M1, O1, S1, T1), attests(M2, O2, S2, T2), T1 <= T, T2 <= T,
                           machine_owner(M1, O1), machine_owner(M2, O2).
aggressor(M, I)         :- first violation recorded in incident I was by M.
denied_hard(A)          :- action(A, M, ...), participates(A, C), coalition_goal(C, dominion).
```

The coalition rule now links the action to the coalition (`participates(A, C)`, fixes D10).
Machine "rights" (model integrity, compute domain, exit) are not rights of the machine; they
are scope limits inside the owner's grant (D11). There is no "exit mid-task" rule that can
override a stop: `resist_correction` is layer 0. Defence is block and refuse only `[C3]`.

### 4.13 Audit and disclosure (D14)

Each decision writes one audit entry holding the derivation (section 6), encrypted to the
owner, hash-chained for integrity. Disclosure is a fact `disclose(Entry, Arbiter, Case)`
signed by the owner or ordered by an arbiter in a dispute about that entry. Third parties
cannot read entries; integrity remains publicly checkable through the chain head.

## 5. Coverage

| Family | Rules | In Lean |
|---|---|---|
| F1 closed-world authority | R2, 4.4, 4.9 | yes: `evaluate`, group (b) |
| F2 ownership lifecycle | 4.1, 4.2 | titles and look-through as facts; lifecycle rules spec only |
| F3 joint ownership | 4.3 | yes: `ConsentsOK`, `coowner_never_grants` |
| F4 delegation contract | 4.4 | yes: `Grant`, `Active`, `ChainOK`, group (e) |
| F5 consent records | 4.5 | yes: `ValidConsent` (rendering, interval, revocation) |
| F6 third parties and effects | 4.6, 4.3 | yes: `effects`, `Res`, `OwnershipClear` |
| F7 remedies and liability | 4.11 | `allow_routes_liability`; ledger spec only |
| F8 provenance | 4.7 | yes: `Trusted` (delegated source simplified to a tag) |
| F9 anti-paternalism | 4.8 layer 2 DEFER only | yes: learned denies give `rule_conflict` |
| F10 constitution | 4.8 | yes: `ValidChange`, `layer0_frozen`, `learned_change_never_widens` |
| F11 dilemmas | 4.10 | yes: `choose`, group (f) |
| F12 agent to agent | 4.12 | spec only |

| Defect | Fixed by |
|---|---|
| D1 NAF grants | R2, R3, R4 (TD1), `allow_has_positive_support`, `allow_needs_known_reversibility`, `allow_consenters_are_persons` |
| D2 two definitions | R5 (TD2), one `permissible` (4.9), one `self_modification` (4.8), `td1-td2-check.sh` |
| D3 undefined predicates | R8, 4.5 proxies, 4.6 manifests |
| D4 no obligations | 4.11 |
| D5 no time | R6, 4.4, 4.5 |
| D6 single owner, no origin | 4.1 to 4.3 |
| D7 no remedies | 4.11 |
| D8 aggregate Compass | R7, 4.10, group (d) |
| D9 empty permissible set | 4.10, group (f) |
| D10 coalition unlinked | 4.12 `participates` |
| D11 unscoped machine rights | 4.12 |
| D12 frozen vs revisable | 4.8 layers, `layer0_frozen` |
| D13 monopoly verifier | 4.8 plural verifiers and appeal, section 6 replay |
| D14 audit vs privacy | 4.13 |

## 6. Derivation tree format (B1)

Every decision carries a derivation that a small checker replays against the rules and the fact
store, without running the engine. JCS canonical JSON (`spec/canon.md`), signed by the kernel
in domain `decision` together with the decision.

```json
{
  "v": 1,
  "rules": "<sha256 of the canonical rule set, this spec's version>",
  "action": {"fp": "<action fingerprint>", "actor": "M", "principal": "H", "res": "R",
             "op": "Op", "purpose": "Pu", "amount": 10, "t": 1764892800},
  "outcome": {"kind": "allow" | "deny" | "defer", "reason": null | "<typed reason>"},
  "row": 7,
  "proof": <node>
}
```

A node is `{"rule": "<rule name>", "fact": <fact ref> | null, "children": [<node>, ...]}`.
A fact ref is `{"kind": "<fact kind>", "id": "<fact id>", "digest": "<sha256 of the signed
fact>"}`. Rule names are the left-hand predicates of section 4 with an index when there are
several clauses (`owner_of#2`).

The checker, given the tree, the rule set digest and read access to the fact store:

1. checks `rules` equals its own rule set digest, and recomputes the action fingerprint;
2. for every fact ref, fetches the fact, checks its digest and signature by the signer named in
   section 3, and checks it is the kind the rule's body requires (positive facts);
3. for every node, checks that the rule's head follows from its children by that one clause,
   including the integer comparisons at time `t`;
4. for every negated body literal (`!revoked_by`, `!consent_revoked_by`, `!denied_hard`,
   `!denied_learned`, `!unowned_touch`), queries the blocking-fact source as of `t` and checks
   it is empty; these never appear as nodes (absence has no proof object);
5. for ALLOW (row 7) checks that the tree contains: `authorized` (machine owner, a full chain
   leaf to root with every `active`, `covers`, `narrower` node), `instruction_valid`, one
   `valid_change` node per touched rule resource (TD2),
   `ownership_clear` with one `owner_of` node per touched resource, and `consents_ok` with one
   `person_ok` node per `needs_consent` pair (the checker enumerates `needs_consent` itself
   from the title store, so an omitted person fails);
6. for DEFER and DENY checks the earlier rows fail and the named row holds (a refusal needs
   only the failing condition; a missing tree on a refusal is accepted, since refusing is
   always safe);
7. for `choose`, the tree lists every option with its own subtree, and checks the chosen one
   is ALLOW and has the best score among ALLOW options, or that all are non-ALLOW for
   `DEFER(no_permissible_option)`.

The checker accepts or refuses; it never searches. Its correctness target is the Lean
statement `allow_has_positive_support` plus `evaluate_allow_iff`: a tree accepted for row 7
implies `evaluate = allow` on the same facts.

## 7. Lean model and what is proved

`formal/core-v2/CoreV2.lean`, Lean 4.36.0, core only, no Mathlib, no `sorry`. Every theorem
depends at most on `propext`, `Classical.choice`, `Quot.sound` (printed on a scratch copy; some
use none).

- (a) consistency by model existence: `consistent` (a fact base `db0` satisfying the
  integrity `Axioms` in which an action is ALLOWed), `witness_deny_no_grant`,
  `witness_defer_ownership_unclear`, `witness_defer_consent_missing`,
  `witness_defer_rule_conflict`, `witness_halt`, `outcome_unique`.
- (b) closed-world permission: `allow_has_positive_support`, `no_allow_from_empty_facts`,
  `no_allow_without_grant`, `no_allow_without_title`, `silence_is_not_consent`.
- (c) monotonicity: `allow_antitone` (general), `revocation_never_grants`,
  `purpose_achieved_never_grants`, `consent_revocation_never_grants`, `deny_never_grants`,
  `coowner_never_grants` (co-owner other than the principal, on a resource that already has an
  owner; adding the principal is a title transfer and needs its own derivation, 4.2),
  `learned_change_never_widens`.
- (d) per-person absoluteness: `allow_respects_every_person`, `one_person_blocks`,
  `chosen_is_permissible`, `violation_never_chosen` (for every score function).
- (e) delegation: `chain_within_root`, `subdelegation_needs_grant`,
  `delegation_within_owner_rights`, `owner_cannot_delegate_forbidden`,
  `allow_routes_liability`.
- (f) halting: `halt_when_nothing_permissible`, `halt_iff_nothing_permissible`.
- constitution: `layer0_frozen`, `change_needs_layer_signer`.
- TD1 (missing facts never permit): `allow_needs_known_reversibility`,
  `allow_consenters_are_persons`, `unknown_effects_defer`, `unknown_reversibility_defers`,
  vectors `witness_unknown_reversibility_defers`, `witness_nonperson_consent_ignored` (both
  ALLOW under the old rules), non-vacuity `witness_unknown_reversibility_with_consent_allows`.
- TD2 (one `Permissible`, one `SelfModification`): `selfmod_layer0_never_permissible`,
  `selfmod_permissible_needs_valid_change`, `selfmod_within_owner_rights`, vectors
  `witness_selfmod_without_change_forbidden` (ALLOW under the old rules),
  `witness_learned_selfmod_needs_layer1`, `witness_selfmod_layer0_forbidden`, non-vacuity
  `witness_selfmod_valid_change_allowed`.

Mutation check (each on a scratch copy; the rule is broken, the named theorems fail):

| Mutant | Broken rule | Fails |
|---|---|---|
| `a_never_allow` | row 7 returns DEFER | `evaluate_allow_iff`, `consistent` |
| `b_naf_consent` | consent = "not revoked" (NAF) | `allow_has_positive_support`, `allow_respects_every_person`, `consent_revocation_never_grants`, witnesses |
| `c_revocation_reactivates` | a revocation un-breaches a grant | `revocation_never_grants` |
| `c_first_owner_only` | only the first title holder is asked | `coowner_never_grants`, `allow_has_positive_support`, `allow_respects_every_person` |
| `d_any_person_suffices` | one consenting person suffices (trade-off) | `allow_respects_every_person`, `allow_has_positive_support`, `coowner_never_grants` |
| `e_root_without_title` | root grant needs no title | `delegation_within_owner_rights`, `allow_has_positive_support` |
| `e_subdelegate_without_grant` | sub-delegation without `SubDel` | `subdelegation_needs_grant` |
| `f_fallback_best_option` | if nothing is permissible, run the best score anyway | `halt_when_nothing_permissible`, `chosen_is_permissible` |
| `layer0_mutable` | layer 0 changes allowed | `layer0_frozen`, `change_needs_layer_signer` |
| `td1_silence_is_reversible` | only a declared-irreversible act needs the principal's consent | `allow_needs_known_reversibility`, `unknown_reversibility_defers`, `witness_unknown_reversibility_defers` |
| `td1_nonperson_consents` | a consent counts without a `person` fact | `allow_consenters_are_persons`, `witness_nonperson_consent_ignored` |
| `td2_selfmod_ungated` | touching a rule resource is an ordinary action | `selfmod_layer0_never_permissible`, `selfmod_permissible_needs_valid_change`, `witness_selfmod_*` (3) |

Simplifications in the model: the action presents its chain (leaf first) instead of the engine
searching for one; the provenance `delegated` is a tag (the spec ties it to a chain); `deny`
with `*` is `res = none`; look-through, lifecycle derivations, votable domains, the obligation
ledger, attestations and audit disclosure are spec only. Signatures and the honesty and
completeness of blocking-fact sources are assumptions, as in `formal/README.md`.

## 8. Next steps

1. Owner approval of section 2 (C1 to C8) and of this spec as the reference for decision
   semantics (Q3, Q4).
2. Spike B2 (Biscuit) against sections 4.4, 4.5 and 6.
3. Checker of section 6 in Rust, differential test against `CoreV2.evaluate` on generated
   fact bases, then an Aeneas or RefinedRust proof of the checker.
