# Deviations register: where the stack departs from the book

The book is *whole-theory-as-axioms.md* (English text, parts 1-8). Cites are `part-N Lnnnn`
as given in the judge reports of 2026-12-15 (finding ids `Jn-mm`). Each deviation says what
the book says, what the stack does instead, why, and its status.

The book itself requires that every departure be justified by a derivation within the axioms,
or declared as an explicit external assumption, and stay open to challenge by anyone ("If the
theory is tied to the person, the theory collapses with the person's slip", part-6 L3361-3363,
J6-09). So every row below carries a **basis**: `derived` (follows from the book's own axioms
or from another passage of the book), or `assumption` (an engineering premise added by us,
listed in [`ASSUMPTIONS.md`](ASSUMPTIONS.md) or here). Challenges go through the amendment
process in [`vision/AMENDMENT-RFC.md`](vision/AMENDMENT-RFC.md).

Status values:

- **owner-accepted**: the project owner accepted the deviation. D1-D4 were accepted before
  2026-12-15 (lead record, judge brief of 2026-12-15); they are **not yet written in
  `ESCALATION.md`**, see entry E-DOCS-1 there.
- **provisional**: a lead decision of 2026-12-15 (E36-E42); the owner may override it.

## D1-D5

| id | the book says | the stack does | why | basis | status |
|---|---|---|---|---|---|
| D1 | Justice is maximised subject to non-violation; the compass moves the system toward the final order (FORMAL-CORE "Justice", "Compass") | The justice / deprivation compass only **ranks** options that are already permissible; it never gates and never permits. Exception (E39): for amendments and transitions, rights-clarity non-regression is a gate | The book puts liberty before justice: "liberty and individual property rights come before justice" (part-4 L4640-4641, J4-42); justice "equal to or prior to Liberty is also considered communist" (part-1 L3531, J1-26); "we do not begin by pursuing justice itself" (part-2 L1458-1459, J2-24). A gate on a contested justice metric would let the metric override a right. But "No reform is legitimate unless ... it makes individual property rights clearer" (part-8 L1144, J8-04) makes direction of travel a gate for reforms, hence E39 | derived | owner-accepted (E39 scope: provisional) |
| D2 | A machine may update itself if consistency is preserved, rights preserved, conflict reduced, verifier preserved (FORMAL-CORE "Guidance") | The machine never updates its own approval rules. Policy is installed and revoked only by the owner | No entity may self-assign a mandate: "does not fall into the illusion that revelation has descended upon him" (part-1 L3990, J1-14); the book's "guidance and updating" function is promised but not specified (part-5 L2449-2453, J5-34). An agent cannot be trusted to judge *conflict reduced* about its own rules | derived (no self-mandate) plus assumption (agents are adversarial, H4) | owner-accepted |
| D3 | `valid_consent` = informed, voluntary, specific, revocable, competent, not coerced, not deceived (FORMAL-CORE "Consent"); "Coercion undermines its truth and validity from the root" (part-1 L2919, J1-21) | Consent is split into a **structural** part the kernel enforces (signed, bound to the request fingerprint, specific, revocable, by the right person) and a **semantic** part it cannot enforce (free, uncoerced, undeceived, competent) | The book makes valid consent conditional on both parties being "conscious and free to act" and not "under psychological pressure or compulsion" (part-4 L4144-4145, J4-18). That a machine cannot observe this is **our inference**, not the book's claim. Claiming to enforce them would be a false claim. Proxies (cooling-off, WYSIWYS, duress channel) narrow the gap (workstream B) | assumption (H1, H2) | owner-accepted |
| D4 | On unclear ownership: clarify; if insufficient, request guidance (FORMAL-CORE "Conflict"); the machine "simply stops and waits for a new instruction" (part-7 L193-196, J7-07) | Unresolved conflicts give DEFER to humans; the agent never decides them. E38 fixes who: the affected owners or arbiters each party appointed in advance, never a party alone, never the operator by default; DEFER never times out into ALLOW | Matches the book's stop-and-wait. E38 adds what the book requires elsewhere: "religion cannot, and should not, be governed by fallible persons" (part-1 L3425, J1-06); arbitration is "decentralized and non-exclusive", an arbiter from each side (part-4 L3623-3624, L4341-4342, J4-08); justice is not delegated to "the preferences or judgments of human beings" as a group (part-5 L1231-1233, J5-19). The book also admits DEFER is a stall, not a resolution (part-3 L1519-1526, J3-16) | derived | owner-accepted (E38 routing: provisional) |
| D5 (E40) | Everything is permitted unless it violates another: "He had permitted everything except that one tree" (part-2 L3024; also L3015-3016, God "prohibited only one", J2-29); "I do not become an aggressor against the life, property, agency ... of another" (part-7 L2856-2858, J7-22) | Closed-world default-deny (TD3) for **agent-delegated effects only**. The stack is never a permission layer over a human acting on their own domain | Agent authority is delegated, so the agent starts with nothing (capability presumption); the human keeps the liberty presumption. The book's central threat is a global permission layer, "no one can move without permission" (part-7 L2394, J7-23), so the scope limit is mandatory | derived (delegation) | provisional |

## E36-E42: provisional lead decisions of 2026-12-15

These refine or correct the stack's earlier position against the book. Several move the stack
*closer* to the book; they are listed here because each changes a rule the code or spec had.

| id | decision | book cites | relation to the book | status |
|---|---|---|---|---|
| E36 veto list | A veto reason is: a right of an identified person (registered OR evidenced-unregistered), a valid contractual duty, or a law only where it protects such a right. Unknown, unregistered or challenged affected party: DEFER, never ALLOW. Vague or unevidenced claims give no veto | rights precede registry (part-7 L3417, J7-01; part-8 L2122-2123, L144, J8-02); registered is not rightful (part-3 L2087-2089, J3-02); law opposing liberty "must be vetoed" (part-8 L51-53, J8-03); the state "has no property that would allow it to file a complaint" (part-5 L286-287, J5-11); accusation without a named violator creates no duty (part-7 L618-619, J7-05) | Correction toward the book: the earlier list (*specific law violation, registered third-party right, valid contractual duty*) let state law veto on its own and ignored unregistered people | provisional |
| E37 TD8 and defence | The kernel never trades rights and never takes defensive or punitive action. Proportional forfeiture exists only outside the kernel, by k-of-n independent attestors, reversible, recorded | defence allowed, proportional (part-4 L3030-3031, J4-11; part-7 L2856, L3610-3623, J7-04); sanctions reversible under doubt (part-4 L4705-4709, J4-12); lesser-evil cooperation (part-3 L3768-3772, J3-19) | Deviation: the book permits defensive force and shrinking an aggressor's rights; the kernel does neither, because it cannot verify aggression, and an automated punisher is the superuser A0.2 forbids | provisional |
| E38 D4 resolver | See D4 | see D4 | Refines D4 | provisional |
| E39 D1 scope | Compass ranks for agent actions; rights-clarity non-regression gates amendments and transitions. A7 operational form: count of encroached owned rights, reporting only | part-8 L1144, L1133 (J8-04); "Whatever remains of the right is exactly how much Liberty remains" (part-5 L614-616, J5-29) | Refines D1 | provisional |
| E40 TD3 scope | See D5 | see D5 | Is D5 | provisional |
| E41 I8 reframed | No irrevocable delegation: a revoke path the delegate or operator cannot block, reaching already-minted capabilities. Human override may only STOP/HOLD within the overrider's own domain; no mode (observe, incident, emergency) relaxes enforcement | "his free will to revoke the condition of slavery must likewise be guaranteed" (part-5 L1473-1474, J5-01); voluntary servitude is valid (part-1 L1852, L1854, J1-09); our inference from the warning against the moment one says "I am the exception" (part-4 L582-583) and against keeping "a back door open" (part-4 L3012; J4-09); no emergency exception (part-4 L1862-1863, J4-10); duty to refuse an illegitimate command (part-8 L183-189, J8-16) | Correction: the earlier I8 (*non-transferable human override*) is not in the book, which allows total delegation provided the way back stays open | provisional |
| E42 amendment | Closed axiom core with a pinned `#print axioms` inventory; amendments are conservative extensions only, need a machine-checked consistency witness; loosening is time-locked, tightening immediate; vested grants are never reduced | "no one, at any time, under any pretext ... has the authority to alter it" (part-3 L1892-1893, J3-01); closure (part-1 L2780, L3916, J1-01; part-2 L4783-4784, J2-21; part-7 L3417, L3253-3258, J7-12); replacement only with a demonstrated inconsistency and a consistent replacement (part-4 L1010-1016, J4-30); "no Friday morning surprises" (part-8 L1185-1189, L1292-1293, J8-07) | Mostly the book's own position. Deviation: the book admits replacing an axiom after a demonstrated inconsistency; E42 admits only conservative extensions, and a core change makes a **different system** (new constitution hash, J8-08) | provisional |

## Smaller recorded departures

- **Non-appropriation is a consequence, not an axiom.** The stack derives it from
  non-amplification of delegated authority (Lean `grants_within_root` in
  [`Authority.lean`](../formal/authority/Authority.lean)) rather than adding it to the core.
  Status: owner-accepted.
- **EV wording.** The book's "1 percent, multiplied by an effectively infinite cost" argument (part-5 L42-46,
  J5-06) is read as an illustration of a lexical rule (irreparable effects need prior explicit
  consent), never as an expected-value computation. Status: provisional (workstream C).
- **Inalienability.** The book says liberty is inalienable (part-6 L3487) and also that some
  "freely choose ... the path of servitude" (part-6 L3669, J6-01). The stack picks: personal
  claims are waivable; liberty status, override, life and bodily integrity are not (planned,
  workstream B). Status: provisional.
