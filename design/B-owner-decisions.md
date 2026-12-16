# B: record the owner decisions of 2026-12-14 in ESCALATION.md

## Goal

Append an `Owner decisions 2026-12-14` section to `ESCALATION.md` that records, in the owner's
words, the decisions on E5, E6, E8, E9, E10, E11, E12, E15, E16, E33, the consent rule and the
theory rules T1-T8. Nothing else in the file changes.

`main`'s `ESCALATION.md` holds E1-E7 only; E8-E16 and E33 were written on other branches
(`rust/integrate`, `design/theory-gap`, `task/trusted-path-1`). The section names the branch where
each item's options are written, so a reader of `main` can find them.

## Approaches

A. Append to `main`'s file, with a pointer per item to the branch that has the options (chosen:
   `main` is where the PR goes, and the decisions should not wait for those branches).
B. Append to the copy on `rust/integrate`. Would bury the decisions behind an unmerged draft PR.

## Conflict check (each decision against the options already written)

| item | written options / recommendation | decision | conflict |
|---|---|---|---|
| E5 | 1: same verdict + fingerprint, each verifies its own (rec.) | same | no |
| E6 | Q1 policy input from policy, never request; Q2 drop flags; Q3 in or out | same, Q3 out | no |
| E8 | accept the fail-closed divergence (rec.; accepted 2026-11-28) | accept | no |
| E9 | 1: oracle change to >= 49.0.6 (rec.) | 1 | no |
| E10 | E-A1 external anchor, E-A2 one canonical path, E-A3 compat mode limits | same | no |
| E11 | accept the recommended fixes (accepted 2026-11-28) | accept | no |
| E12 | 1 supersession, 2 edit vectors, 3 do not diverge | accept divergence | no (rules out 3; 1 vs 2 and (a)/(b) stay open) |
| E15 | owned-only now (rec.) | same | no |
| E16 | approve both facets (rec.) | same | no |
| E33 | 1: change the two legacy tests and flip the default (rec.) | 1 | no |
| consent, T1-T8 | no options written in ESCALATION.md | recorded | no |

No conflicts found, so every decision is recorded.

## Failure modes

- A decision recorded with different wording than given (the test checks each phrase).
- Existing text changed (the test checks the old file is a prefix of the new one).

## Test plan

`tests/docs/test_owner_decisions.py`: the section exists once, every listed item is present with
its key phrase, and `origin/main`'s `ESCALATION.md` is an unchanged prefix.
