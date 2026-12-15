# Positioning: Gaming the Future, Locke, Nozick

Where the stack sits relative to three bodies of work it is most often compared with. Each
section says what we share, where we differ, and what the stack adds or lacks. Readings of the
three works are ours and are summarised, not quoted at length; corrections are welcome
through [`AMENDMENT-RFC.md`](AMENDMENT-RFC.md).

## Gaming the Future (Duettmann, Peterson, Miller, 2022)

*Gaming the Future: Technologies for Intelligent Voluntary Cooperation* (Foresight Institute)
argues that a good future with powerful AI comes from extending the voluntary, decentralised
cooperation that already works among humans, rather than from one central controller; and
that computer security, in particular object capabilities and the principle of least
authority, is a precondition for that.

**Shared.**
- Voluntary cooperation as the organising principle; no single authority over everyone.
  Our version: authority flows only from owners by explicit, revocable delegation (O4, E41).
- Security by construction rather than by monitoring. Our kernel works with least authority:
  a delegated capability grants a subset of its parent and never outlives it (Lean
  `grants_within_root`, see [`../AXIOM_TABLE.md`](../AXIOM_TABLE.md)).
- Plural, multipolar actors: many owners, many agents, many issuers (planned, workstream G).

**Different.**
- Gaming the Future is a strategy book about civilisation-scale dynamics. The stack is a
  single, narrow mechanism: a decision kernel and an executor for AI agent actions.
- We start from an explicit normative axiom set (property rights, with a stated grounding)
  and keep a register of what is assumed. Gaming the Future is pragmatic and does not commit
  to one grounding.
- We add a formal layer: machine-checked models of the decision rules, and a closed axiom
  core with a conservative-extension amendment rule (E42).

**What the stack offers that work:** a concrete, checkable instance of "least authority for AI
agents" with consent bound to exact requests, revocation, and a tamper-evident record.
**What it lacks:** the market and institutional side (reputation, insurance, arbitration
markets) the book treats as essential. The stack only routes conflicts to humans (DEFER);
it does not supply the institutions that resolve them.

## Locke: self-ownership and property

Locke's *Second Treatise of Government* (1689) grounds property in self-ownership ("every man
has a property in his own person", ch. V, s. 27) and in mixing one's labour with what is
unowned, subject to the proviso that "enough, and as good" is left for others; government
exists to protect property and rests on consent.

**Shared.** The stack's ontology is Lockean in shape: persons are not owned; a person's body,
time, labour, data and consent are theirs; authority over a machine comes from its owner; an
agent acts only within the property scope its owner delegated. The book under the stack
grounds self-ownership theologically (God owns persons; humans hold property rights against
each other); Locke also grounds it in a divine workmanship argument. The stack takes the
consequence and leaves the grounding as an assumption (A0, see
[`../ASSUMPTIONS.md`](../ASSUMPTIONS.md)).

**Different.** Locke's proviso and his theory of appropriation are not decidable by a machine.
The stack does not decide original acquisition at all: a registry records evidence-backed
title with provenance, and first registration is never treated as acquisition (planned,
workstream F). The commons ("people are partners in three things: water, fire, and pasture",
part-4 L2338-2344) is a book requirement the closed-world default does not yet handle.

## Nozick: entitlement theory

Nozick's *Anarchy, State, and Utopia* (1974) holds that a distribution is just if it arose by
just acquisition and just transfer, with rectification of past injustice; rights act as
*side constraints* on action, not goals to be maximised; and the minimal state is a framework
within which people may form their own communities ("utopia as framework").

| Nozick | stack |
|---|---|
| Rights as side constraints, not goals | TD8 no trade-offs (rights are never weighed against benefits); D1 compass ranks only within the permitted set |
| Justice in transfer (voluntary exchange) | delegation and consent bound to the exact request; revocable (E41) |
| Justice in acquisition | not decided by the kernel; registry records evidence only (planned, F) |
| Rectification | outside the kernel: reversible, k-of-n attested, recorded (E37) |
| Minimal state | the kernel holds no authority of its own; it only checks delegated grants (no superuser, planned D) |
| Framework for utopia | federation: nested scopes may only tighten the floor; exit and portability; constitution-hash handshake (planned, G) |

**Different.** Nozick's theory is historical; the kernel sees only a single proposed action
and the signed records it is given. It cannot check the history of a holding beyond the
registry's genesis (assumption R7). And the stack makes no claim about the justice of any
distribution, only about whether one agent's action stays inside what its owner delegated
and what others consented to.

## One line each

- **Gaming the Future:** same direction (voluntary cooperation, least authority); the stack is
  one small, checkable mechanism inside that strategy.
- **Locke:** same ontology (self-ownership, consent-based authority); the stack leaves
  acquisition and the proviso undecided and says so.
- **Nozick:** same structure (side constraints, just transfer); the stack checks transfers of
  authority for agents, not the justice of holdings.
