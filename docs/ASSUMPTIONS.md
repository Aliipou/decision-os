# Assumptions register

Every premise the stack (Decision OS + the Sluicegate kernel) rests on that is normative,
metaphysical, empirical or otherwise not checkable by a machine. For each: what it means in
plain words, what breaks if it is false, and how it is checked today.

The *How checked* column uses three values only:

- **model**: a machine-checked consistency model shows the premise does not contradict the
  others. This says nothing about whether it is true.
- **code**: a test, proof or CI job checks a mechanism that *reduces the damage* if the premise
  fails. The premise itself is still not checked.
- **nothing**: no artifact checks it. It is stated so that nobody mistakes it for something the stack enforces.

No row in this file is enforced by the kernel. The kernel enforces the decidable safety
fragment listed in [`AXIOM_TABLE.md`](AXIOM_TABLE.md); this file is the list of what that
fragment silently depends on. Book cites are `part-N Lnnnn` of the English text of the book
(`whole-theory-as-axioms.md`, parts 1-8), as cited by the judge reports of 2026-12-15
(finding ids `Jn-mm`).

## A0. Theological axioms (uninterpreted)

The book's root (FORMAL-CORE: A1 Tawhid, A2 Ma'ad, `Person(h) -> OwnedByGod(h)`). The stack
treats them as **uninterpreted assumptions**: there is no God, afterlife or judgment symbol in
the kernel, in the policy language or in the Lean core, and none may be added (J2-39: the book
itself says "any attempt to rigidly define God ultimately results in an assault on individual
Liberty", part-2 L169-170). Each A0 axiom has an *operational shadow* that the kernel does
enforce; the shadow is listed so the reader can see what is and is not inherited.

| id | assumption | plain meaning | what breaks if false | operational shadow (enforced, see AXIOM_TABLE) | how checked |
|---|---|---|---|---|---|
| A0.1 | Every person is owned by God, exclusively: a human being is "owned by God, not by another human" (part-8 L3719; FORMAL-CORE `Person(h) -> OwnedByGod(h)`) | No human, institution or machine owns a person | The book's *reason* for the rule that persons are not owned goes away; the rule itself can still be adopted on other grounds (see the A0-free core) | No human or machine owns a person; trust anchors carry a human owner (OWNER-DOMAIN) | model (sluicegate `OntologicalRootModel.lean` on branch `nazariye-azadi`; finite model (two humans, one machine) of the whole axiom set on local branch `ws/a0-model`, reviewed, not merged) |
| A0.2 | Tawhid: no human has ultimate authority over another (J5-20, part-5 L2376) | Nobody is a superuser over anyone else | Justification for *no superuser* changes; the operator-root problem remains either way | Authority only by owned-only delegation chains; no break-glass (planned, workstream D) | model; code for the chain part |
| A0.3 | Ma'ad: a final, hidden time at which every act is answerable (J5-21, part-5 L2387-2388; J1-02, part-1 L2186) | Every act will be judged, at a time nobody can compute | The book's game-theoretic answer to last-round defection fails for AI agents, which have no hereafter (J6-30, part-6 L2855-2856) | Attribution of every effect to a signed principal chain; audit with no expiry; liability outliving the agent session (planned, workstream E) | model for consistency; nothing for the "hidden" part |
| A0.4 | Prophethood closes the axiom set (J1-01, part-1 L3916, L3895) | No one may add a new axiom | Without it, amendment of the core has no principled limit | Closed axiom core, conservative extension only (E42, planned, workstream G) | nothing |
| A0.5 | Mahdism is a final foundation among the axioms (J7-37, part-7 L1615-1616, L1975-1979) | A hidden future guide completes the system | The book says dropping it leaves the system "incomplete"; so the book's "formal system" and the stack's Lean core are **different objects** | none; out of scope | nothing |
| A0.6 | Duties owed to God are unenforceable by any earthly system (J5-24, part-5 L1531-1533) | Inner religious obligations are not anyone's business to audit | If the stack audited them it would become the "camera" the book warns against (J2-27) | Audit records effects only, never beliefs or inner states | nothing (scope statement) |

## Persons, will and competence

| id | assumption | plain meaning | what breaks if false | how checked |
|---|---|---|---|---|
| H1 | Key holders in owner and consent roles are free-willing humans (J2-25, part-2 L137-139; J1-32, part-1 L1407; J5-25, part-5 L3138) | The key that approves is held by a person who chose freely | Consent-as-root collapses: an automated or coerced key holder makes every "consented" effect unconsented. The structural part of consent still holds; the semantic part (D3) does not | code, partial: OWNER-DOMAIN refuses machine trust anchors ([`owner_domain.rs`](../crates/dos-authority/tests/owner_domain.rs) `machine_anchor_is_refused`). Human presence at the key is **not** checked (planned: attested presence ceremony, workstream B) |
| H2 | Owners are not manipulated when they approve (J1-21, part-1 L2919; J4-18, part-4 L4144-4145; J7-39, part-7 L1722-1725) | Approval reflects the owner's will, not a persuasion campaign or duress | Approval becomes a rubber stamp; WYSIWYS fails | nothing today. Planned proxies (workstream B): approval text rendered from the canonical request only, cooling-off, duress disavowal channel |
| H3 | Humans are competent to review a DEFER (J8-27, J8-28, part-8 L254-256) | The person a DEFER is routed to can understand it and decide | DEFER degrades into silent approval; D4 fails without anyone noticing | nothing. An unanswered ask is refused, not allowed ([`proxy.rs`](../crates/dos-exec/tests/proxy.rs) `ask_times_out`, `ask_without_a_human_is_refused`) |
| H4 | Agents are instruments, never principals. The book says "Machines do not possess free will" (part-1 L1406-1407) and that AI has not gained free will (part-2 L137-139, J2-25); that agents therefore never own or consent is **our inference**, not a claim of the book (J4-41) | A model or agent never owns, never consents, never holds rights | If agents were rights-holders, the rule that an agent never consents would wrong them; if a model could consent, every guard is bypassed | code, partial: machine anchors refused (above). *A model may propose, never permit* is a design rule of the trusted path (planned, PR #17 / workstream D) |
| H5 | Humans refrain from wrong when unobserved (J4-39, part-4 L719-722; J7-38, part-7 L2610-2621) | The book's ideal society needs inner restraint, not cameras | The stack does **not** rely on this for agents: the kernel assumes adversarial agents and operators. For humans it is not assumed either; the stack makes no claim about human conduct | nothing (and not relied on) |
| H6 | "human nature is pure" (part-4 L3257; also L2141); prayer, fasting and gratitude restrain (part-4 L564-567; J4-40, J6-29) | Normative anthropology | Nothing in the stack depends on it | nothing (out of scope) |
| H7 | Love, sincerity, fear of God alone, hope (J6-29, part-6 L984-985, L2822-2823; J7-38) | Subjective dimension of liberty | Nothing in the stack depends on it | nothing (out of scope) |

## Rights and ownership

| id | assumption | plain meaning | what breaks if false | how checked |
|---|---|---|---|---|
| R1 | Liberty is individual property rights (single root) (J1-31, part-1 L867) | Every right is a property right, including self-ownership | Harms that are not obviously property (honour, privacy, reputation) fall outside the veto list (J7-24, part-7 L742-746) | nothing. Planned (workstream C): effect harming a person with no registered claim gives DEFER, not ALLOW |
| R2 | Ownership is decidable for every effect class (J6-26, part-6 L1360-1361; J1-11) | For each effect we can say who owns the thing affected | Owned-only chains are ill-defined for shared, co-owned or disputed resources | code, partial: unknown anchor or empty domain refuses ([`owner_domain.rs`](../crates/dos-authority/tests/owner_domain.rs) `unknown_anchor_and_store_error_refuse`, `empty_domain_is_refused`). Disputed/joint/commons states: planned, workstream F |
| R3 | Rights precede registration (J7-01, part-7 L3417; J8-02, part-8 L2122-2123; J3-02, part-3 L2087-2089) | A registry recognises rights, it does not create them | If the registry were constitutive, unregistered people would have no standing | nothing today. Planned (workstreams C, F): E36 (provisional), evidenced-unregistered rights veto; unknown parties give DEFER |
| R4 | Rights are not votable (J8-28, part-8 L789-793; J2-05, part-2 L1949-1950) | No majority can vote a right away | The closed veto list and the rule that the compass only ranks (D1) collapse | nothing |
| R5 | A living accountable human is the ultimate owner behind every entity (J8-09). The book requires look-through of direct and indirect ownership for state and quasi-state entities (part-8 L2328-2331); extending it to a living-human root for every entity is **our inference**, not the book's claim | Look-through to a person behind companies and funds | If a living-human root can be spoofed, owned-only verification is hollow | nothing today; planned, workstream F |
| R6 | Nominalist enforcement, essentialist validity (J3-33, part-3 L1850-1855 vs L1892) | We *enforce* through contracts and registries; we *assume* the core rights hold independently of any authority | The book contradicts itself here; the stack picks this position explicitly | nothing (position statement) |
| R7 | The registry starts at a declared genesis; history before it is out of scope (J3-31, part-3 L1256-1269) | The stack does not restitute pre-registry injustice | Claims of historic wrongs cannot be decided by the kernel | nothing (scope statement) |
| R8 | Inalienable vs waivable rights can be told apart (J6-01, part-6 L3487 vs L1994 vs L3669) | Some rights can be waived by consent, some cannot | The book is internally inconsistent; the stack must pick. Planned: right class on every consent record (workstream B) | nothing today |

## Formal system and claims

| id | assumption | plain meaning | what breaks if false | how checked |
|---|---|---|---|---|
| F1 | The theory's axioms are consistent (J3-34, part-3 L3201-3203; J4-32, part-4 L3095-3097) | No contradiction follows from the book's axioms | The stack inherits nothing from this claim. What it has instead: relative consistency of its own Lean models, nothing more | model, for the formal core only (see A0.1 row). The book's full text is not formalised |
| F2 | Consistency implies the axioms are objective or true (J4-31, part-4 L743-745) | Not accepted | Nothing: the stack never argues from consistency to truth | nothing (rejected premise) |
| F3 | One unique consistent axiom set exists (J2-32, part-2 L1494-1495; J1-19) | All honest derivations reach the same system | Two federations can be locally consistent and disagree; federation needs a constitution-hash handshake that refuses on mismatch | nothing today; planned, workstream G |
| F4 | The Lean model matches the Rust code. **Our assumption**; the book only states "the precedence of theory over data" (part-3 L50-51, J3-27), which we do not read as support for it | What is proved of the model holds of the program | Proofs say nothing about the shipped binary | code, partial: tests, conformance vectors and Kani on pure helpers ([`formal/README.md`](../formal/README.md)). No refinement proof |
| F5 | Machines halt on contradiction; AI "does not sin" (J5-32, part-5 L2482, L2142-2143, L2293-2294) | Rejected: neither LLMs nor rule engines halt on contradiction | The stack assumes the opposite: the model may propose, never permit | nothing (rejected premise) |
| F6 | Finite axioms stop jailbreaks; a machine judge makes no deals (J5-35, part-5 L2214-2221, L2575-2576) | Rejected | Implementation exploits remain; only the deterministic verifier judges, and it can be wrong | nothing (rejected premise; see claims rules in [`README-draft.md`](README-draft.md)) |

## Economics, outcomes and politics

| id | assumption | plain meaning | what breaks if false | how checked |
|---|---|---|---|---|
| E1 | Liberty has no losers; reforms benefit the less privileged first (J8-22, part-8 L1215-1217, L929-930) | Empirical outcome claim | Nothing in the kernel; claims about social outcomes must not be made | nothing |
| E2 | The economic predicates (related-party deal, self-dealing fee, rent) are definable (theory-gap PR #9; J1-22, part-1 L2160-2161) | A machine can tell a fair deal from a self-dealing one | The kernel cannot decide them; they must be DEFER or an attested input | nothing. No workstream owns them yet; see [`vision/SCENARIOS.md`](vision/SCENARIOS.md) scenario 1 |
| E3 | A7 deprivation compass has an operational definition (J5-29, part-5 L614-616; J2-24) | We can measure how much liberty is lost | E39 (provisional): count of encroached owned rights, reporting only, never in the permit path | nothing today; planned, workstream C |
| E4 | Power balance: people can physically override and see violations (J8-27, part-8 L227-229, L254-256) | Humans can stop machines and notice abuse | Revocation and STOP must work regardless (E41) | code, partial: revoked capability refuses ([`chain.rs`](../crates/dos-authority/tests/chain.rs) `sg1_revoked_leaf_middle_and_root_each_refuse`); holder-only immediate revoke: planned, workstream A |
| E5 | Governance preferences (autocracy over republic, tenure) (J7-30, part-7 L3756-3763) | The book's political preference | Not adopted; the stack picks no governance model | nothing (not adopted) |
| E6 | Mutual-defence duty among members (J3-29, part-3 L1895-1899; J2-14) | Members must defend each other | Cannot be kernel-enforced (E37: the kernel never takes defensive action); only exit/exclusion is implementable | nothing |
| E7 | Clean-hands standing; the duty lapses if one suspects "the person addressed will not listen" (J2-30, part-2 L1990-1992) | Standing depends on own conduct | Predictive, not enforceable | nothing |

## Explicit non-imports

Items in the book that the stack must never encode, listed so that nobody "finishes" the
implementation by adding them: coercive custody or forced labour of prisoners (J5-25, part-5
L1789-1796); corporal punishment (J2-40); identity-group categories in decision predicates
(J2-23); an LLM's judgment as proof of the theory (J6-31, part-6 L3335-3336); expected-value
trading of rights (J5-06, part-5 L42-46; TD8 forbids it).
