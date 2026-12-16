# B: owner decisions 2026-12-14, status

Done: `ESCALATION.md` has a new `## Owner decisions 2026-12-14` section (append only; 0 lines
removed). Design and conflict table: `design/B-owner-decisions.md`. No decision conflicts with
the options already written, so all were recorded.

## Tests first (before the section existed)

```
> python -m pytest -p no:cacheprovider -q tests/docs
FAILED tests/docs/test_owner_decisions.py::test_decision_recorded[T6-no opt-out delegation]
FAILED tests/docs/test_owner_decisions.py::test_decision_recorded[T7-always revocable]
FAILED tests/docs/test_owner_decisions.py::test_decision_recorded[T8-non-violation]
26 failed, 1 passed in 4.76s
```

## After

```
> python -m pytest -p no:cacheprovider -q tests/docs
...........................                                              [100%]
27 passed in 3.50s

> git diff --stat origin/main -- ESCALATION.md
 ESCALATION.md | 37 +++++++++++++++++++++++++++++++++++++
 1 file changed, 37 insertions(+)
```

Not done: nothing is implemented by this PR. E12's mechanism (supersession or editing the six
vectors, and its (a)/(b)) stays open; E13 follow-ups and every E17/E18 item stay open.
