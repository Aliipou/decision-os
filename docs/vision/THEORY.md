# The theory behind the stack, in three parts

Version: theory document v0.1 (2026-12-15). Changes go through
[`AMENDMENT-RFC.md`](AMENDMENT-RFC.md).

Decision OS and the Sluicegate kernel started from a book: *whole-theory-as-axioms*, a
theory of liberty as individual property rights, built on three theological axioms and
written with an explicit chapter on artificial intelligence. This document separates three
things that are easy to blur: what the book says (part 1), what the stack changed and why
(part 2), and what nobody has verified (part 3). Cites are `part-N Lnnnn` of the English text,
as found by the eight judge reports of 2026-12-15 (finding ids `Jn-mm`).

## Part 1. What the book says

**Root.** Liberty "is nothing other than individual property rights" (part-1 L867, J1-31).
Property is wide: "life, will, time, labor, thought, reputation, family" (part-1 L870, J1-11).
Three theological axioms (A0) ground it: Tawhid, "no human being is God" (part-1 L2614); Ma'ad,
a final reckoning "with the time of its occurrence hidden" (part-1 L2697); and Prophethood,
which "provides closure and protects the integrity of the axiomatic system" (part-1 L3916).
The book argues the minimum number of axioms "appears to be three" (part-1 L2841).

**A formal system.** The book claims to be a consistent axiomatic system (part-5 L2412), finite
and minimal (part-5 L2422), and "translated, with complete ease" into machine language
(part-5 L2314-2317). It also says "we do not have a solution that is both Consistent and
complete" (part-1 L1892), and that the axioms cannot be proven inside the system (part-5
L2975-2984).

**Ownership hierarchy.** God owns humans; humans do not own each other; humans own machines;
machines hold only delegated rights (FORMAL-CORE). Every machine has an identifiable human
owner; its scope is inside its owner's property; delegation must be explicit.

**Consent.** Valid consent is informed, voluntary, specific, revocable, competent, not coerced,
not deceived. "Coercion undermines its truth and validity from the root" (part-1 L2919).

**Liberty before justice.** "Liberty and individual property rights come before justice"
(part-4 L4640-4641). No emergency suspends the axioms (part-4 L1862-1863). Rights are not
votable (part-8 L789-793). Law that opposes individual liberty "must be vetoed"
(part-8 L51-53). Rights precede any registry (part-8 L2122-2123).

**On machines.** "Machines do not possess free will" (part-1 L1407). On contradiction, a
machine "simply stops and waits for a new instruction" (part-7 L193-196). The book also
claims more than this: that a machine with contradictions halts (part-5 L2142-2143), that
finite axioms stop jailbreaks (part-5 L2214-2221), and that the theory "can even solve the
contemporary problem" of general AI (part-6 L3181-3182).

**Closure.** The core is unchangeable: "no one, at any time, under any pretext ... has the
authority to alter it" (part-3 L1892-1893). A replacement is admissible only after
demonstrating an internal inconsistency and presenting a consistent replacement (part-4
L1010-1016).

## Part 2. What we changed, and why

The stack is an engineering artifact: a kernel that decides, for one proposed action of an AI
agent, ALLOW, LIMIT, CONTAIN, DEFER or DENY, and an executor that runs the effect only on a
signed permitting decision. To build it we kept the parts of the book a machine can decide and
changed the rest. The full register is [`../DEVIATIONS.md`](../DEVIATIONS.md); in summary:

1. **D1. The justice compass only ranks.** Among already-permitted options it may order; it
   never permits and never forbids. The book itself puts liberty before justice. For
   amendments, the book's "no reform is legitimate unless ... it makes individual property
   rights clearer" (part-8 L1144) is kept as a gate (E39).
2. **D2. The machine never updates its own approval rules.** The book allows guided
   self-update; we do not, because an agent cannot be the judge of its own mandate (part-1
   L3990).
3. **D3. Consent is split.** The kernel enforces the structural part (signed by the right
   person, bound to the exact request, specific, revocable). It cannot enforce the semantic
   part (free, uncoerced, competent), and says so.
4. **D4. Unresolved conflicts become DEFER**, routed to the affected owners or to arbiters they
   appointed in advance, never to one party alone and never to the operator by default
   (E38). DEFER never times out into ALLOW.
5. **D5. Default-deny applies to agents only.** The book's liberty presumption ("permitted
   everything except that one tree", part-2 L3024) stays with humans acting on their own
   domain. An agent's authority is delegated, so it starts from nothing.

Further provisional decisions (E36-E42) correct the veto list toward the book (rights precede
registration), keep defence and punishment out of the kernel, make every delegation
revocable, and close the axiom core to everything but conservative extensions.

What we did **not** take from the book is equally deliberate: no God, afterlife or judgment
symbol in any code or proof (the book: "any attempt to rigidly define God ultimately results in
an assault on individual Liberty", part-2 L169-170); no appeal to an AI's judgment as evidence;
no expected-value weighing of rights; no identity-group predicates; none of the book's
political preferences.

## Part 3. What is unverified

**A0.** The theological axioms are not checked and cannot be. The stack treats them as
uninterpreted assumptions. What has been checked is narrower: the book's whole axiom set
(A0 plus the ownership ontology) is satisfiable by a finite model (two humans, one machine), and the
ontology is satisfiable without A0 (relative consistency only; Lean file prepared on a local
Sluicegate branch, not yet merged: see [`../AXIOM_TABLE.md`](../AXIOM_TABLE.md)). This says the
axioms do not contradict each other. It does not say they are true.

**A7, the deprivation compass.** The book makes remaining liberty measurable in principle
("Whatever remains of the right is exactly how much Liberty remains", part-5 L614-616) but
gives no operational definition. The provisional definition (E39) is a count of encroached
owned rights, for reporting only. It is not built.

**Economic predicates.** Related-party deals, self-dealing fees, rent, the return of common revenues to the people "on an equal,
per-capita, and direct basis" (part-4 L2261-2262): the book treats these as recognisable; no machine
definition exists. The kernel cannot decide them. Today they can only become DEFER, or an
input attested by someone accountable. See scenario 1 in [`SCENARIOS.md`](SCENARIOS.md).

**Persons.** That key holders are free-willing humans, that they are not manipulated, and that
they are competent to answer a DEFER are assumptions, listed with what breaks in
[`../ASSUMPTIONS.md`](../ASSUMPTIONS.md).

**The model-to-code link.** Lean proves properties of models. The Rust code is tied to those
models by tests, conformance vectors and bounded Kani checks, not by a refinement proof.

**What the formal side can claim.** Relative consistency of the formal model, and correctness
of the decidable safety fragment with respect to that model. Never that the theory is
consistent as a whole, never that it is the only consistent theory, never that it is free of
gaps (the book itself cites incompleteness, part-5 L3108-3110).
