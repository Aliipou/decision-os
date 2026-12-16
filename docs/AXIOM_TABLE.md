# Axiom table: what each checked invariant depends on

For every invariant the stack checks by machine: the evidence (proof, test or CI job), the
book axioms that *motivate* it, the engineering assumptions it *depends on*, and whether it
needs A0 (the theological axioms, see [`ASSUMPTIONS.md`](ASSUMPTIONS.md)). Only merged work on
`rust/integrate` is cited as evidence. Everything else is marked `planned (X)` with its
workstream id (A-G, see the end of this file).

Scope of every proof here: **relative consistency and correctness of a model**, checked by
Lean 4 with only the standard axioms `propext`, `Quot.sound`, `Classical.choice`
(CI: [`formal.yml`](../.github/workflows/formal.yml), job `lean`). A model is not the program;
the link from models to Rust is tests, conformance vectors and Kani on pure functions
([`formal/README.md`](../formal/README.md)). The stack claims only the **decidable safety
fragment**: rules a machine can decide from signed inputs. Everything else is DEFER, a
ranking, or an assumption.

## Axiom keys

| key | axiom (book, FORMAL-CORE) | kind |
|---|---|---|
| A0 | Person(h) -> OwnedByGod(h); A1 Tawhid (no ultimate authority over another); A2 Ma'ad (final hidden accountability); closure of the axiom set | theological, uninterpreted |
| O1 | No person owns another person | ontology |
| O2 | Every machine has an identifiable human owner | ontology |
| O3 | Machine scope is within the owner's property scope; machines do not own humans | ontology |
| O4 | Delegated property needs explicit delegation from an owner | ontology |
| C | Consent: specific, revocable, by the right person (structural part, D3) | consent |
| AU | Audit: no action without trace, responsibility, owner | audit |
| M2 | Consistency: no derived result contradicts another | meta |
| X-crypto | Ed25519 unforgeable under `verify_strict`; SHA-256 collision resistant | engineering |
| X-store | Key store, revocation source and spent store answer honestly or fail; `try_spend` is atomic | engineering |
| X-time | Time is supplied by the caller and does not go backwards | engineering |

## Invariants with evidence (merged)

| invariant | evidence | motivated by | depends on | needs A0 |
|---|---|---|---|---|
| No grant, no effect: ALLOW needs the authority to ALLOW | [`Pep.lean`](../formal/pep/Pep.lean) `final_allow_needs_authority` `empty_evaluators_allow_needs_authority`; [`Authority.lean`](../formal/authority/Authority.lean) `empty_chain_grants_nothing` | O4, A0 (A1 shadow) | X-crypto | no |
| DENY absorbs; composition is the meet of a lattice | [`Verdict.lean`](../formal/audit/Verdict.lean) `deny_absorbs` `meet_comm` `meet_assoc`; Kani [`verdict.rs`](../crates/dos-core/src/verdict.rs) `deny_is_absorbing` (CI [`formal.yml`](../.github/workflows/formal.yml) job `kani`) | M2 | none | no |
| Constraint inputs only lower a verdict, never grant | [`Pep.lean`](../formal/pep/Pep.lean) `final_rank_evaluator` `final_permitting`; property test [`props.rs`](../crates/dos-pep/tests/props.rs) `effect_runs_only_if_every_input_permits` | O3, D1 | none | no |
| Delegation never amplifies (non-appropriation) | [`Authority.lean`](../formal/authority/Authority.lean) `grants_within_root` `chain_narrower_root` `attenuates_monotone`; Kani [`chain.rs`](../crates/dos-authority/src/chain.rs) `rights_subset_does_not_amplify` | O3, O4, A0 (A1 shadow) | X-crypto | no |
| A revoked, expired or stale-epoch link invalidates the chain | [`Authority.lean`](../formal/authority/Authority.lean) `revoked_chain_invalid` `expired_chain_invalid` `stale_epoch_invalid`; tests [`chain.rs`](../crates/dos-authority/tests/chain.rs) `sg1_revoked_leaf_middle_and_root_each_refuse` `expired_capability_denied` `revocation_error_refuses` | C (revocable), E41 | X-store, X-time | no |
| Trust anchors carry a human owner and a resource domain; a machine anchor is refused | [`Authority.lean`](../formal/authority/Authority.lean) `owned_chain_within_domain` `machine_anchor_refused` `unknown_anchor_refused`; tests [`owner_domain.rs`](../crates/dos-authority/tests/owner_domain.rs) `machine_anchor_is_refused` `delegated_child_cannot_leave_the_domain` | O2, O3, H4 | X-crypto, X-store | no |
| A decision runs its effect at most once; a down store refuses | [`Pep.lean`](../formal/pep/Pep.lean) `second_spend_refused` `no_second_grant` `store_down_refuses`; tests [`props.rs`](../crates/dos-pep/tests/props.rs) `replays_run_the_effect_at_most_once` `sixteen_threads_one_decision_exactly_one_effect` | AU, A0 (A2 shadow: no replayed act escapes the record) | X-store | no |
| The audit log is a hash chain: edits, reordering and forks are visible. Tail truncation is visible only against the anchor, and today the anchor is a file next to the log, so whoever can rewrite both is not detected; an anchor on a separate host (E10 AnchorSink) is planned | [`Audit.lean`](../formal/audit/Audit.lean) `fork_free` `truncation_visible` `anchor_binds`; tests [`audit.rs`](../crates/dos-audit/tests/audit.rs) `edit_field_detected` `reorder_delete_insert_detected` `tail_truncation_needs_anchor`; external anchor: planned (PR #12) | AU, A0 (A2 shadow) | X-crypto; anchor kept out of the writer's reach (not yet) | no |
| If the audit log cannot be written, the call is refused and the effect never runs | tests [`proxy.rs`](../crates/dos-exec/tests/proxy.rs) `audit_failure_refuses_before_the_effect` (upstream never called); [`wire.rs`](../crates/dos-gateway/tests/wire.rs) `an_unusable_audit_log_runs_nothing`; [`e2e.rs`](../crates/dos-cli/tests/e2e.rs) `proxy_fails_closed_when_the_audit_log_is_unusable` (the shipped binary) | AU | none | no |
| An ask nobody answers is refused, never allowed | tests [`proxy.rs`](../crates/dos-exec/tests/proxy.rs) `ask_times_out` `ask_without_a_human_is_refused` | D4, E38 | none | no |
| One approval releases one call | test [`redteam_gateway.rs`](../crates/dos-gateway/tests/redteam_gateway.rs) `rt_fail_one_approval_releases_one_call` | C (specific) | none | no |

Important limit, measured on `rust/integrate` 7c82417: the shipped `decision-os` binary
(`dos-cli`) depends on `dos-decision`, `dos-exec`, `dos-gateway` and `dos-audit`, **not** on
`dos-pep` or `dos-authority`. The proofs and tests about the PEP and delegation chains are
about crates that the shipped path does not call yet. Wiring them in is the trusted path,
`planned (D)` (open PR #17).

## Planned invariants (not merged)

| invariant | evidence | motivated by | needs A0 |
|---|---|---|---|
| Revocation epoch checked by PEP and minter; beats a minted-unspent token; stale revocation state refuses | planned (A) | C, E41 | no |
| WYSIWYS approval text; consent bound to request fingerprint; right class waivable/inalienable | planned (B); Formal Core v2 TD8.3 is in open PR #14 (PR #25 merged into it) | C, D3 | no |
| E36 veto list; reversibility class per effect; unknown effect type gives DEFER | planned (C) | O1-O4, E36 | no |
| No superuser: k-of-n minter, no break-glass, no mode relaxes enforcement | planned (D) | A0 (A1 shadow), E41 | no |
| Write-ahead audit entry before effect release; owner-held replicas | planned (E) | AU | no |
| Ownership registry with provenance, disputed/joint/commons states, look-through to a living human | planned (F) | O1-O4, R5 | no |
| Closed axiom core: pinned `#print axioms` inventory, conservative-extension amendments, constitution-hash handshake | planned (G) | A0 (closure), E42 | no (the gate is about the Lean core, not about A0) |
| Decision semantics TD3 (no grant: DENY before evidence-gap DEFER), TD8 (no trade-offs), TD9 (typed halting) | planned (PR #14), Formal Core v2 (includes PR #25) | D4, D5, M2 | no |

## The A0-free core

No row above needs A0. Every merged invariant is stated and proved without any theological
symbol; A0 motivates some of them (column "motivated by"), but no proof uses it. This is by
design (J2-39: A0 stays undefined, no kernel symbol).

The consequence is an **overlapping consensus**: the same core rules can be accepted from three
different groundings, each of which supplies its own reason for O1-O4 and C:

| core rule | religious grounding (the book) | natural-rights grounding (Locke) | contractarian grounding |
|---|---|---|---|
| No person owns another (O1) | every person is owned by God exclusively (A0.1) | self-ownership: "every man has a property in his own person" (Second Treatise, ch. V, s. 27) | no one would agree to a rule under which they could be owned |
| Authority only by delegation from an owner (O4) | no human is God (A1) | legitimate power rests on consent of the governed | parties grant exactly what they agreed to grant |
| Revocable delegation (E41) | "his free will to revoke the condition of slavery must likewise be guaranteed" (part-5 L1473-1474) | inalienable rights cannot be alienated by contract | rational parties keep an exit |
| Every effect is attributable (AU) | every act is answerable (A2) | wrongs need an identifiable wrongdoer for remedy | enforcement of agreements needs records |
| Agents are instruments (H4) | machines have no free will (part-1 L1407) | only persons hold natural rights | only parties to the agreement have standing |

What the formal side shows about this, and no more:

- The book's whole axiom set (A0 + ontology) is satisfiable by a finite model (two humans, one machine), and
  the ontology without A0 is satisfiable on its own, and in that model reading `OwnedByGod` as
  empty violates A0.1, so the core does not force A0 (nearly trivial: the core has no God
  symbol at all). This is in
  the Sluicegate kernel repository, file `formal/lean4/FreedomKernel/A0FiniteModel.lean` on
  local branch `ws/a0-model` (commit 3061f15, lean exit 0, standard axioms only, 7 of 7
  mutants killed). It is **not merged or pushed**: planned, pending owner review. The earlier
  `OntologicalRootModel.lean` on branch `nazariye-azadi` covers only the two A0 ownership
  axioms and interprets ownership as empty.
- Nothing here shows that any grounding is true. Relative consistency means: if Lean's logic
  is consistent, these axioms do not contradict each other.

## Workstream ids

A revocation · B consent v2 · C veto, floor, effects · D no superuser / trusted path · E audit
write-ahead · F ownership registry · G amendment and federation · H documentation (this file).
Source: lead synthesis of 2026-12-15 (judge reports J1-J8).
