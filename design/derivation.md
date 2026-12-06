# Derivation checker (spike, crate `dos-derive`)

Spec: `spec/formal-core-v2.md` section 6 (branch `design/formal-core-v2`, PR #14). Lean model:
`formal/core-v2/CoreV2.lean` (not changed here).

## Goal

A decision carries its own proof. A reference evaluator (untrusted) decides a request like
`CoreV2.evaluate` and writes down a derivation; a small checker (trusted) replays the
derivation against the policy and the fact set and returns the verdict that follows, or
refuses. The checker never trusts the claimed verdict, never searches, never infers a
permission from the absence of a fact, and refuses cycles, unknown rules, facts outside the
fact set and oversized derivations.

Out of scope for the spike: the JSON wire format and JCS, fact digests and signatures (a fact
is cited by value and looked up by membership), the action fingerprint, `choose` (spec 6
step 7; `DEFER(no_permissible_option)` is refused as `Unsupported`), the lifecycle rules of
4.2, look-through (`entity_member`), and the live path (nothing calls this crate yet).

## Approaches

A. **Generic Datalog proof checker.** Rules as data (a parsed rule text), nodes carry a rule
name and children, the checker unifies heads and bodies, enumerates `all(...)` domains and
evaluates builtins. One checker for any rule set. A previous attempt at this (left untracked
in this worktree, `spikes/derivation`, about 50 KB with a parser, a unifier and a Kani
harness) was set aside: the trusted base includes a parser and a unifier, the mapping to
CoreV2.lean is indirect (Lean has no rule text), and it was not wired into the gates.

B. **Checker specialised to the Core v2 rule set (chosen).** Each rule name is one CoreV2.lean
definition; the checker has one match arm per rule that checks exactly that definition's
conjuncts against premises it already checked. The rule set is fixed (`RULE_SET`), the
policy is the constitution's deny list. Small (one file of about 300 lines), no parser,
nothing to unify, and the mapping to Lean is one to one, which is what a later proof of the
checker (Aeneas or a Lean statement) needs.

Format choice: a flat list of steps, each naming a rule and the indices of its premises,
which must be earlier steps. A DAG in topological order has no cycles by construction; any
self or forward reference is refused as `Cycle`. Steps carry no conclusions: the checker
computes them. Leaves are `fact` steps citing a positive fact by value.

## Checker rules and their Lean definitions

| Rule | CoreV2.lean | Premises (in order) | Checked here |
|---|---|---|---|
| `fact` | `x ∈ db.persons`, `db.machines`, `db.titles`, `db.grants`, `db.consents` | none | membership of the cited value |
| `root_link` | `RootLink` | grant, person, title | `Active` (incl. revoked/achieved/breached queries), `Covers`, `parent = none`, `grantor = principal`, person = principal, title = `(res, principal)` |
| `link` | `Link` (so `ChainOK`) | grant, a `ChainOk` step | `Active`, `Covers`, `parent = some p.id`, `grantor = p.grantee`, `p.subDelegate`, `Narrower` |
| `authorized` | `Authorized` | machine, person, a `ChainOk` step | machine = `(actor, h)`, person = `h`, leaf grantee = actor |
| `trusted` | `Trusted` | none | `src ∈ {owner, delegated}` |
| `ownership_clear` | `OwnershipClear` | one title per touched resource | effects known, every `x ∈ Res a` cited, no other premise |
| `valid_consent` | `ValidConsent` | consent | action id, rendering, `since ≤ t < upto`, no consent revocation as of `t` |
| `consents_ok` | `ConsentsOK` | `ValidConsent` steps | the checker enumerates who must consent from the title set (`needs_consent`) |
| `allow` | `evaluate_allow_iff` | trusted, ownership_clear, authorized, consents_ok | `¬HardDenied`, `¬LearnedDenied` (policy query) |
| refusal claim | `evaluate` rows 1 to 6 | empty, or ending in `authorized` | rows 1, 2, 3, 5, 6 decided from request, policy and bounded fact lookups; row 4 only from a checked `authorized` step |

Every negation the checker evaluates is over a blocking source (revocations, achieved,
breaches, consent revocations, denies), as in CoreV2.lean and spec R3. A grant, title,
consent or machine-owner fact contributes only through a `fact` step that found it in the
set. `Authorized` is never decided by search: without a checked `authorized` step the only
row-4 outcome is `DENY(no_grant)`, which is a refusal (closed world, spec AE-1).

Differences from the Lean model: Lean's `Action` carries its `chain`; here the chain is in
the derivation and the request has none. An accepted ALLOW derivation determines a chain
(the `link`/`root_link` steps under `authorized`), and the checker's conditions for that
chain are those of `evaluate_allow_iff` with `a.chain` set to it.

## Failure modes (each refuses)

| Input | Error |
|---|---|
| rule set id of derivation or policy differs | `RuleSetMismatch` |
| more than `MAX_STEPS` (256) steps or `MAX_PREMISES` (64) premises | `TooLarge` |
| rule name not in the table | `UnknownRule` |
| premise index is the step itself or later | `Cycle` |
| cited fact not in the fact set (including a changed field) | `FactNotInSet` |
| wrong premise kinds, count or order; a fact on a non-fact step | `Malformed` |
| right shape, side condition false (expired, revoked, not covered, wrong principal, consent missing, denied) | `RuleFails` |
| a step the root does not use | `UnusedStep` |
| claim ALLOW without a final `allow` step; refusal ending in anything but `authorized` | `MissingRoot` |
| claimed refusal is not the row that follows (including a refusal when the facts prove ALLOW) | `ConclusionMismatch` |
| `DEFER(no_permissible_option)` | `Unsupported` |

Refusal precision: a refusal claim is accepted only if it is exactly the row that follows,
except that `DENY(no_grant)` is accepted without a proof of absence when rows 1 to 3 pass and
no `authorized` step is given. A producer can therefore lower a would-be DEFER to
`DENY(no_grant)` by omitting the chain. That is safe (DENY is below DEFER), never the
reverse: a hard-denied action cannot be presented as DEFER, because row 1 is decided here.

## Test plan

1. Unit (`tests/unit.rs`): the Lean witnesses `consistent`, `witness_deny_no_grant`,
   `witness_defer_ownership_unclear`, `witness_defer_consent_missing`,
   `witness_defer_rule_conflict` on `db0`/`a0`, with outcomes from Lean's `decide`; one test
   per error kind; stale proofs (grant revoked, consent revoked after the proof was made);
   `no_allow_from_empty_facts`; an omitted co-owner.
2. Properties (`tests/props.rs`, proptest), random policies, facts and requests with planted
   one- and two-link chains so every row occurs (checked by `scenarios_cover_every_row`):
   - every reference derivation is accepted with its own verdict;
   - every single mutation (drop a step with or without renumbering, swap adjacent steps,
     swap a fact for every other fact of its kind and for an out-of-set one, change the
     claim to each other verdict, rename a rule, drop, redirect or duplicate a premise,
     change the rule set) is refused or yields a sound verdict: ALLOW only if the reference
     is ALLOW, and anything other than `DENY(no_grant)` equal to the reference;
   - a derivation made for one fact set and policy, replayed against a perturbed one (a
     fact removed, a blocking fact or deny added, a co-owner added, the request changed),
     is refused or sound against the reference for the perturbed inputs;
   - random derivations obey the same soundness condition.
3. Mutation check of the checker (by hand, recorded in `status/derivation.md`): each of
   six deliberate checker bugs must make some test fail.

Correlation risk: the evaluator and the checker share `model.rs` (one function per Lean
definition). A bug there would be invisible to the property tests; the unit tests pin the
Lean witnesses to guard against it, and a proof of the checker against CoreV2.lean is the
real fix (spec 8.3).
