# A4: workflows are code-owned

Owner task (2026-12-14). Closes E2's CODEOWNERS half.

## Goal

`/.github/workflows/  @Aliipou` in `.github/CODEOWNERS`, so a PR that hollows out an oracle CI
job needs the owner's review. Also `/.github/oracle-freeze @Aliipou` (new kit file from A5/A6).

## Approaches

A. One directory line `/.github/workflows/` (chosen: new workflows are covered without edits).
B. One line per workflow file (misses the next workflow, as E2 describes).

The existing `/.github/workflows/protected.yml` line stays (redundant, harmless, keeps the diff
to an append).

Not done here: adding `.github/workflows/` to the guard's frozen list or to the kit list of
`check-protected.sh`. That would stop agents from writing any workflow (a future
`conformance.yml`), a broader choice than A4 asks for. Listed in the report.

## Failure modes

- A line that GitHub cannot parse silently owns nothing: the test checks the exact line and that
  every owned path starts with `/` and has an `@owner`.

## Test plan

`tests/kit/test_codeowners_a4.py`: the file has `/.github/workflows/` owned by `@Aliipou`, and
`/.github/oracle-freeze` owned by `@Aliipou`.
