# Workstream H: documentation and claims discipline

## Goal

Present the stack as an AI governance project without claiming anything that is not merged
and tested: an assumptions register, a deviations register, an axiom dependency table with the
A0-free core, a vision pack, a README draft, and a mechanical check of the claims. Plus a
finite consistency model of the book's axiom set (A0 + ontology) in the Sluicegate repo.

## Approaches

A. Prose only, reviewed by hand. Rejected: claims drift silently as code changes.
B. Prose plus a test that pins the claim rules (chosen): forbidden wording outside quotations,
   every relative link resolves, every theorem or test named next to a linked `.lean`/`.rs`
   file is declared there, every evidence cell has a link or a `planned (A-G | PR #n)` marker,
   and the registers carry their required rows.

## Mechanism

`tests/docs/test_claims.py` parses the markdown (tables, links, backticked identifiers) of the
governance documents. It strips fenced code, inline code and quotations before the wording
check, so the book and rejected claims can be quoted. A non-vacuity guard requires at least 30
cited identifiers to be parsed.

## Threat model (what the test catches and what it does not)

Catches: an overclaiming word added to prose; a renamed or deleted theorem or test still cited;
a moved file; an evidence row with neither link nor workstream; a deviation without a book cite
or status; an assumption without a "how checked" value.

Does not catch: a claim that is false but worded within the rules; a link to the wrong (but
existing) theorem; a book line cite that is wrong (cites are copied from the judge reports and
were not re-checked line by line); quotation marks used to smuggle a forbidden word. These
need review.

## What it does NOT do

It does not prove the documents true. It does not check the Sluicegate A0 model (that has its
own mutation script in that repo).
