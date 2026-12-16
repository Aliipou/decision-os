# Design: ownership registry (workstream F, crate `dos-registry`)

Sources: `theory-read/JUDGE-SYNTHESIS.md` row F and decision E36 (PROVISIONAL, lead decision
2026-12-15); judge findings J2-01, J2-03, J3-02, J3-10, J4-01, J4-04, J5-12, J7-02, J7-03,
J7-31, J8-09, J8-11, J8-12. Lean: `formal/core-v2/CoreV2.lean` part 3 (`reg_*`).

## Goal

Answer "who decides this object?" from evidence only, in a way the operator, the kernel, the
attestors and a majority cannot change, and that fails closed when the registry itself is
attacked. The answer is a verdict on the `dos_core` lattice that is only ever MET with the other
verdicts, so it can lower a decision and never raise one.

## Two approaches and the choice

**A. Constitutive registry (a table of owner records signed by a registrar or by the owner
itself).** This is the stub on `task/ownership` (`dos-ownership`: self-signed titles, most
specific pattern wins, conflicts refused). Simple, but title would then be whatever the
registrar or the first signer wrote: a registrar key is an operator path to title (J2-01), and
"first to register wins" is the appropriation vector (J7-31). It has no dispute state, no
commons, no joint rule, no death, no evidence types.

**B. Declaratory registry: title is the fold of a closed list of evidence records (chosen).**
State is never written; it is derived by replaying signed evidence over an append-only,
replicated, anchored log. Every title change needs the signatures of the parties whose right
it is. Costs: more record kinds, a signing domain question (E-REG-1), and multi-party
signatures for joint holdings.

## Mechanism

### Parties and ids

- person: the 32-hex `Kid` of an Ed25519 key, registered by `register_person` (the key's own
  signature plus a k-of-n quorum of personhood attestors fixed in the genesis, k >= 2). An
  attestor key can never also be a person.
- entity: `entity:<name>`, class `private` or `state`, with direct members (persons or
  entities). Every member's human roots sign the registration and every amendment.
- machines and agents are never parties: they hold nothing.
- object: 1..256 printable ASCII bytes, no `*`.

### Evidence records (closed list, `record.rs`)

`{"body": {"t": "dos-registry/v1/<kind>", "registry", "version", ...}, "sigs": [...]}`.
Exact member sets; any other tag (an admin decree, an operator assignment, a vote) is
`not_evidence`. `registry` binds the record to one registry; `version` is the current nonce of
the object (or person or entity) it is about, so no record can be replayed after the state
moved on (a revoked mandate or a withdrawn challenge cannot be replayed back).

| Kind | Who must sign (all living) | Effect |
|---|---|---|
| `acquire` (first_possession, improvement) | claimant + at least one independent registered witness | no record: held by claimant, actionable only after the genesis challenge window; existing record: DISPUTED (never overwrites) |
| `create_artifact` | the agent key, carrying a capability chain verified with the registry's living persons as anchors; the leaf is the agent and covers the artifact with `write` | held by the chain ROOT (the delegating principal), computed from the chain, never read from the record; existing record: DISPUTED |
| `transfer` (deed, contract, sale, gift) | every human root of the current holding and every human root of the recipients | held by the recipients; refused while disputed, commons, inside the challenge window or with a dead root |
| `will` | the testator (a direct holder), while living | recorded, bound to the title version |
| `succession` | every root of the heirs of a will registered before death, after an attested death | deceased replaced by the heirs |
| `challenge` | an identified living person, with a non-zero grounds digest | DISPUTED |
| `withdraw` | the challenger | claim removed; no claims left restores the prior holding |
| `appoint` | the party (living), naming a living arbiter | recorded, bound to the title version |
| `adjudicate` (arbitration, court) | an arbiter appointed at the current title version by EVERY party (prior roots and claimants; a dead root's appointment counts only if made while alive at this version) | award to parties of the dispute only; only for DISPUTED objects or estates. An undisputed title of living holders is immune |
| `dedicate_commons` | every root of the holding | COMMONS, one way |
| `joint_mandate` | every root of a joint holding | one co-owner may act until expiry; bound to the title version and to the exact root set |
| `revoke_mandate` | any one co-owner | mandate removed |
| `attest_death`, `attest_incapacity` | k-of-n attestors | status change only (no title) |
| `restore_capacity` | the person and k-of-n attestors | living again |

Signatures are over `JCS(body)` under the `consent` domain plus the body's own type tag; a
dedicated `title` domain is E-REG-1.

### Title states and the lookup (`lookup.rs`)

`Registry::decide(object, principal, access, now)`, in order:

1. bad object id or principal id: DENY `bad_query`; unknown principal: DENY; dead: DENY
   `principal_deceased`; incapacitated: DENY.
2. commons (genesis pattern or dedicated): `use` is ALLOW (the access floor, for every living
   person), `exclusive` is DENY `commons_non_exclusive`.
3. no record: DEFER `no_owner`, routed to nobody. Never a default owner, never the operator.
4. disputed: DEFER `disputed`, routed to the prior roots and the claimants.
5. held: look through every holder to its human roots (unknown member, cycle or nominee loop,
   state-class entity, deeper than 8: DENY `look_through_rejected`). Inside the challenge
   window: DEFER. A dead root: DEFER `estate` (frozen until succession or adjudication, never
   escheat to the state). An incapacitated root: DEFER. Principal not a root: DEFER
   `owner_consent_required`, routed to the roots (E36, E38). Sole root = principal: ALLOW
   `owner`. Several roots: ALLOW only with a live mandate signed by exactly the current roots,
   else DEFER `joint_rule_required` routed to the other co-owners.

`decide_root` is the same for the root of a capability chain, but stricter: commons is DEFER
`commons_no_root` (nobody can root a delegation over it) and someone else's object is DENY
`not_owner`.

### Wiring

- `dos-pep`: `Pep::execute_titled(req, &dyn TitleSource, effect)`. The signed decision must
  carry `title: {object, principal, access}`; the PEP asks its own trusted `TitleSource` at its
  monotone `now` and meets the answer in (codes `title_missing`, `title_unavailable`,
  `title_defer`, `title_deny`; a title LIMIT owes a minimized payload like any other). `execute`
  is unchanged. `Registry` and `AnchoredRegistry` implement `TitleSource`.
- `dos-decision`: `with_title(result, answer)` meets the gateway authority result with the title
  answer in every mode: observe mode, a human approval or a learned allow never lift a title
  DEFER or DENY (E41). A registry that cannot answer is DENY.
- E15 owned-only chains: `dos_registry::chain_verdict` verifies the chain with
  `verify_chain_owned` using the registry's living persons as human anchors (a dead root lapses
  every chain it rooted), runs the builtin PDP, then applies `decide_root` to the resource:
  joint without mandate, commons, disputed, estate and unowned are DEFER (no owner is picked),
  someone else's is DENY.

### Replication and anchoring (`log.rs`)

Each entry is a canonical JCS line `{at_ms, hash, prev, record, seq}` hash-chained under the tag
`dos-registry/v1/entry`. `AnchoredRegistry::submit` applies the record to a copy, appends the
line to EVERY replica, then publishes the head to EVERY anchor (`dos_audit::Anchor`, e.g. the
signed `FileAnchor`); only then the new state is visible. Any failure poisons the handle.
`load` takes the highest anchored head, needs `min_intact_replicas` replicas whose chain reaches
exactly that head, checks every other anchored head lies on the chain (a rolled-back anchor is
harmless, a forked one is `anchor_conflict`), checks the genesis hash pinned in the policy, and
replays every record with every rule and signature check. A replica with a tail past the head
(a crash between append and anchor) is ignored for state and blocks appends until repaired.

Every load failure (`no_anchors`, `anchor_unavailable`, `no_anchored_head`, `anchor_conflict`,
`insufficient_replicas`, `genesis_mismatch`, `corrupt`) makes every lookup DENY
`registry_unverifiable`. Loss is never "empty": a registry with no anchored head is lost.

## Threat model (the registry is the first attack target, J5-12)

| Attacker / attack | Outcome |
|---|---|
| Operator or kernel key writes a title (decree, assignment, "registrar" record) | not evidence; no kind accepts a non-party signer as sufficient (`no_operator_admin_or_attestor_path_changes_title`, proptest `operator_and_attestors_never_change_title`, Lean `reg_operator_never_changes_title`, `reg_operator_trace_never_changes_title`) |
| Attestors collude | they can register people, kill or incapacitate people (lapse and freeze: DENY/DEFER, never a title change) and restore capacity only with the person. Their power is a denial of service, not appropriation. Personhood is as strong as the attestor set (assumption, see below) |
| First-come registration of someone else's thing | becomes DISPUTED; a fresh possession claim is not actionable or transferable inside the challenge window |
| Self-witnessed or decree-based acquisition | refused (independent witness required, basis closed list) |
| Agent claims its output | owner is computed from the verified chain root; an agent is never a person (Lean `reg_agent_never_holds_trace`) |
| Laundering through entities, nominees, state fronts | look-through to living human roots; cycles, loops, state class and depth > 8 refused; members sign their own membership |
| Forum shopping | the arbiter must be appointed by every party at the current version; the award goes to parties only; undisputed living titles are immune |
| Using a dead person's stolen key | every required signer must be living; wills must be registered while alive |
| Replay of an old transfer, mandate or challenge | per-object nonce in every body; registry id in every body |
| Deleting the registry, its anchors or a replica; truncation; rollback | DENY `registry_unverifiable`; quorum of intact replicas; highest anchored head wins; anchors are signed (`FileAnchor`) |
| Rewriting history and re-anchoring with stolen anchor keys | replay re-verifies every record's signatures and rules: forged records are `corrupt` (`a_rewritten_chain_with_a_reanchored_head_still_fails_replay`). Dropping valid records and re-anchoring a shorter chain is NOT detected if the attacker holds every anchor key and every replica: anchors must be held by independent parties (owners' own copies, J5-12) |
| Swapping the title question at the PEP | the question is a signed member of the decision; the source is the PEP's own |
| Registry unavailable at decision time | PEP `title_unavailable` (refuse), gateway DENY |

## What it does NOT do

- Proof of personhood is delegated to the genesis attestor set (k >= 2). The registry does not
  know who a key belongs to beyond that.
- Entity classes are attested by the members who register them; "state" is a label humans put on
  an entity (J8-09: the machine cannot classify). An unlabelled state front made only of humans
  is indistinguishable from a private entity.
- The commons access-denial predicate (hoarding, cutting a necessity, J7-03) is not defined: an
  exclusive act on commons is refused, but an effect elsewhere that starves a commons is out of
  scope (open dependency from the governance part).
- No `votable` lowering of the joint rule (spec 4.3 `[C5]`) and no default heir rule: an estate
  with no registered will stays frozen until an arbiter appointed by every party (including the
  deceased, while alive) decides. This is deliberately stricter than spec 4.2 (`default_heir`),
  recorded as E-REG-3.
- Revocation of the capability chain of an artifact is checked at admission only; replay
  re-verifies signatures and structure, not historical revocation state.
- No wire API, CLI or service: the crate is a library; `dos-gateway` does not call it yet.
- No partial-order/ concurrency control across writers: one writer per registry is assumed;
  concurrent writers fork the chain and the next load refuses (`anchor_conflict` or
  insufficient replicas).

## Test plan and evidence

`crates/dos-registry/tests/registry.rs` (rules), `tests/log.rs` (replication, anchoring, loss,
tamper, rollback, partial writes, file replica + signed file anchor), `tests/props.rs`
(proptest: operator/attestor-only traces never change a title; lookup invariants in every
reachable state), `crates/dos-pep/tests/titled.rs`, `crates/dos-decision/tests/titled.rs`.
Results and mutants: `status/registry.md`.
