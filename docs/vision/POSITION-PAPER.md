# Contained, not aligned: a property-rights kernel for AI agent actions

*Position paper draft for AIES or Philosophy & Technology. Draft v0.1, 2026-12-15. Not
submitted. Every claim about the software refers to merged, tested work or is marked as
planned.*

## Abstract

Most work on governing AI agents tries to shape what a model wants or says. We argue for a
complementary and narrower target: governing what an agent's actions may *do* to other
people's property, by a small deterministic kernel that sits between the agent and every
effect. We start from an explicit normative theory, liberty as individual property rights,
taken from a book that grounds it in three theological axioms. We show how to separate that
theory into (i) a decidable safety fragment a machine can enforce, (ii) deliberate deviations
where enforcement would overreach, and (iii) assumptions no machine can check. The fragment
does not depend on the theological axioms: it is the object of an overlapping consensus
between religious, natural-rights and contractarian groundings. We describe the
implementation (Decision OS with the Sluicegate kernel), the machine-checked models behind it,
and, as important, what it cannot do. The claim is containment of agent effects within
delegated authority, not alignment of agent values.

## 1. Introduction

An AI agent with tools can pay, delete, send and sign. The question this paper asks is not
*does the agent mean well?* but *may this action happen, on whose authority, and who said
yes?* The first question is open and may stay open; the second can be answered by a machine
for a well-defined class of actions, if the answer is written down as rules over signed
facts.

We take a position with three parts:

1. **Govern effects, not outputs.** The unit of control is an effect on someone's resource,
   mediated by an executor that holds the only handles to tools. Model text is not gated; the
   model may propose, never permit.
2. **Start from an explicit theory and register its gaps.** Normative content enters through a
   stated axiom set. Everything the machine cannot check is listed as an assumption, with what
   breaks if it is false.
3. **Claim only the decidable fragment.** The kernel decides ALLOW, LIMIT, CONTAIN, DEFER or
   DENY from signed inputs. Where the rules do not decide, the answer is DEFER to accountable
   humans, never a model's judgment.

## 2. The theory and its root

The book behind the stack holds that liberty "is nothing other than individual property
rights" (part-1 L867) and grounds this in three axioms: no human is God (no ultimate authority of one human
over another), a final and hidden accountability for every act, and closure of the axiom set.
From these it derives an ownership hierarchy: persons are not owned; humans own machines;
machines hold only delegated rights within their owner's property; delegation is explicit;
consent is informed, voluntary, specific and revocable; liberty comes before justice; and no
emergency suspends the axioms.

Three features make the book unusually suitable as a starting point for an AI governance
mechanism. It is written as axioms with derived rules, it addresses machines directly ("Machines
do not possess free will", part-1 L1406-1407), and it prescribes the right failure behaviour: on an unresolved
contradiction the machine "simply stops and waits for a new instruction" (part-7 L193-196).

It also makes claims we do not inherit: that the system is consistent because no
contradiction has been observed, that finite axioms prevent jailbreaks, that a machine with a
contradiction halts, and that the theory settles the problem of general AI. Each is either
false of current systems or outside what any artifact can show.

## 3. From axioms to a kernel

The mechanism has four parts.

**Delegation.** Authority is a chain of signed capabilities rooted at a trust anchor that
carries a human owner and a resource domain; every link narrows its parent and needs the
parent's right to delegate; expiry, epoch and revocation of any link invalidate the chain. In
the implementation this is a Rust crate with Lean models of attenuation and chain validity
(theorems `grants_within_root`, what a valid chain grants is within its root, and
`machine_anchor_refused`), Kani bounded checks on the pure helpers, and property and red-team tests.

**Composition.** Verdicts form a lattice ALLOW < LIMIT < CONTAIN < DEFER < DENY; inputs combine
by meet; constraint inputs can only lower the verdict, and ALLOW requires the authority itself
to allow. This is the formal shape of the rule that constraints can only narrow and only a grant can permit.

**Execution.** A policy enforcement point verifies the signed decision, recomputes the binding
to the exact request, spends a one-time token, writes the audit entry, and only then runs the
effect; any failure refuses. One-time spend and its failure modes are modelled in Lean.

**Record.** A hash-chained, signed audit log makes edits, reordering and forks visible. Tail
truncation is visible only against the anchor, and today the anchor is a file next to the log, so
whoever can rewrite both is not detected; an anchor on a separate host is planned (PR #12).

A limit must be stated plainly: at the time of writing, the shipped command-line product routes
calls through a gateway policy and the audit log, while the delegation and enforcement crates
are proved and tested but not yet on the shipped path. Wiring them in is the next planned step.

## 4. Deviations: where enforcement would overreach

We record five deviations from the book, each with its textual basis.

- **D1.** A justice or deprivation measure only ranks permitted options. Gating on a contested
  metric would let the metric override a right, which the book's "liberty and individual property rights come before justice" (part-4 L4640-4641)
  forbids. For amendments the book's own rule, that reforms must make rights clearer, is a
  gate.
- **D2.** The machine never edits its own approval rules.
- **D3.** Consent is split into a structural part (who signed, for exactly what, revocably),
  which the kernel enforces, and a semantic part (free, uncoerced, competent), which it cannot
  observe and therefore does not claim.
- **D4.** Unresolved conflicts go to the affected owners or to arbiters appointed in advance,
  never to one party and never to the operator by default; silence never becomes permission.
- **D5.** Default-deny applies to agents, whose authority is delegated; people acting on their
  own property keep the book's presumption of liberty. The kernel must never become the
  global permission layer the book identifies as its central threat ("no one can move
  without permission", part-7 L2394).

## 5. The A0-free core and overlapping consensus

No enforced invariant uses a theological symbol. The theological axioms motivate the
ownership ontology but are not premises of any proof. We formalised the book's axiom set as a
structure in Lean and exhibited a finite model with two humans and one machine; we also showed
that the ownership ontology alone is satisfiable, in a model where reading the God-ownership
predicate as empty violates the first theological axiom, so the ontology does not force it
(relative consistency only; this model is prepared but not yet merged). The practical point is
Rawlsian: the same core rules (no person is owned; authority only by revocable delegation;
every effect attributable) can be accepted for religious reasons, on Lockean self-ownership,
or as what rational parties would agree to. A governance mechanism for AI that many
communities must share benefits from a core that does not require agreement on its grounds.

## 6. What the kernel cannot do

We think this section matters most for policy readers.

- It cannot detect coercion, deception or incapacity behind a valid signature.
- It cannot decide economic predicates (is this a related-party deal, is this price fair)
  unless an accountable party attests the facts; a model-asserted fact yields DEFER.
- It cannot prevent collusion between agents of different owners that stays within each
  owner's grant.
- It cannot verify that a key holder is a free human; it can only refuse machine trust anchors.
- Its proofs are about models; the link to code is tests, vectors and bounded checks.
- It decides a fragment. Everything else is DEFER, and DEFER is a stall, not a resolution: the
  quality of the outcome depends on the humans and institutions it defers to.

## 7. Related work

*Constitutional AI* (Bai et al., 2022) and guardrail systems shape model behaviour with
written principles enforced through training or a classifier; our kernel is outside the
model and never trusts its judgment to permit. Object-capability security (Miller, 2006) and
the principle of least authority are the engineering lineage of our delegation chains; *Gaming
the Future* (Duettmann, Peterson and Miller, 2022) argues for voluntary cooperation secured by
such mechanisms at civilisational scale, of which this is one small instance. Saltzer and
Schroeder (1975) give the reference-monitor requirements of mediation and fail-safe defaults.
Locke (1689) and Nozick (1974) supply the self-ownership and entitlement structure; Rawls
(1993) the idea of overlapping consensus.

## 8. Conclusion

A theory of rights can be turned into a mechanism for AI agents if one is strict about three
boundaries: what a machine can decide, where the designers chose to depart from the theory,
and what remains an assumption. We offer the registers for all three alongside the software,
and invite correction of each. The aim is containment that people with different
foundations can accept, not a claim that agents have been made good.

## References

- Bai, Y. et al. (2022). *Constitutional AI: Harmlessness from AI Feedback.* arXiv:2212.08073.
- Duettmann, A., Peterson, C., Miller, M. S. (2022). *Gaming the Future: Technologies for
  Intelligent Voluntary Cooperation.* Foresight Institute.
- Locke, J. (1689). *Second Treatise of Government.*
- Miller, M. S. (2006). *Robust Composition: Towards a Unified Approach to Access Control and
  Concurrency Control.* PhD thesis, Johns Hopkins University.
- Nozick, R. (1974). *Anarchy, State, and Utopia.* Basic Books.
- Rawls, J. (1993). *Political Liberalism.* Columbia University Press.
- Saltzer, J. H., Schroeder, M. D. (1975). The Protection of Information in Computer Systems.
  *Proceedings of the IEEE* 63(9).
- The book: *whole-theory-as-axioms* (English text, parts 1-8). Citation details to be
  supplied by the owner.

Evidence for every software claim: [`../AXIOM_TABLE.md`](../AXIOM_TABLE.md). Assumptions:
[`../ASSUMPTIONS.md`](../ASSUMPTIONS.md). Deviations: [`../DEVIATIONS.md`](../DEVIATIONS.md).
