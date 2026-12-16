# Note to the author of the book (draft, not sent)

Status: **draft only**. Not to be sent without the project owner's review. Written
2026-12-15.

---

Dear author,

We are building software that tries to take your theory seriously where a machine can: a
decision kernel that lets an AI agent act only within what its human owner explicitly
delegated, binds consent to the exact request, keeps every delegation revocable, and records
every effect before it happens. Eight readers went through the English text of your book in
full and checked it against what we built.

Where we could, we followed the book. In five places we departed from it, and in several
others we chose between passages that seem to us to pull in different directions. We would
value your view on each: whether you agree, disagree, or think we misread the text. A short
answer per item is enough.

| # | what we did | the passages we relied on | your view |
|---|---|---|---|
| D1 | The justice and deprivation "compass" only ranks options that are already permitted; it never permits or forbids an agent's action. For reforms and amendments, we keep your rule that a reform must make property rights clearer at the moment of implementation. | part-4 L4640-4641; part-1 L3531; part-2 L1458-1459; part-8 L1144 | agree / disagree / misread |
| D2 | A machine never changes its own approval rules, even when the change would reduce conflict. Only the human owner installs or removes policy. | part-1 L3990; part-5 L2449-2453 | agree / disagree / misread |
| D3 | We split valid consent: the machine checks that consent is signed by the right person, specific to the exact request and revocable; it cannot check that consent was free, uncoerced and informed, and we say so openly rather than claim it. | part-1 L2919; part-4 L4144-4145 | agree / disagree / misread |
| D4 | When the axioms do not settle a conflict, the agent stops and the question goes to the affected owners, or to arbiters each side appointed in advance; never to one party alone, never to the operator by default; and silence never counts as permission. | part-7 L193-196; part-1 L3425; part-4 L3623-3624, L4341-4342 | agree / disagree / misread |
| D5 | "He had permitted everything except that one tree" (part-2 L3024) applies to people acting on their own property. An agent, whose authority is only delegated, starts with nothing and may do only what it was given. The system is never a permission layer over people themselves. | part-2 L3015-3016; part-7 L2856-2858, L2394 | agree / disagree / misread |

Three further choices where we would value your correction:

1. **Defence.** Your text allows proportional defence and the shrinking of an aggressor's
   rights (part-4 L3030-3031; part-7 L2856). Our kernel never takes defensive or punitive
   action; any such determination is made outside it, by several independent people, reversibly
   (because of part-4 L4705-4709 on the innocent among the punished).
2. **Revocable delegation.** Your text allows voluntary servitude (part-1 L1852) and also
   requires that "his free will to revoke the condition of slavery must likewise be
   guaranteed" (part-5 L1473-1474). We made the second the rule: any delegation can be
   revoked by the one who gave it.
3. **The core and its amendment.** We treat the axiom core as closed, admit only additions
   that change nothing already derivable, and treat any change to the core as a new system
   rather than an amendment (part-3 L1892-1893; part-4 L1010-1016).

What we did not do: we did not encode God, the hereafter, or any theological predicate in the
software, in line with your warning that "any attempt to rigidly define God ultimately results
in an assault on individual Liberty" (part-2 L169-170). The theological axioms stand in our
documents as stated assumptions, and we checked only that the axioms as formalised do not
contradict one another.

With respect and thanks,

[name of the project owner]
