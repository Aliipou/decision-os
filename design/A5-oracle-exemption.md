# A5: no branch name bypasses the oracle freeze; untracked kit files are caught

Owner task (2026-12-14). Closes E3 and E4. Builds on PR #5 (`kit/protected-head-ref`, 412276b):
this branch is based on it, so merging this PR also lands #5's commit.

## What PR #5 already did

- Untracked, non-ignored kit files count as kit changes (`git ls-files --others
  --exclude-standard`). Kept.
- The exemption reads `GITHUB_HEAD_REF` in CI and is refused outside CI. Not enough: in CI the
  head ref is still just a branch name the PR author chooses, so any agent PR named
  `oracle-change/x` changes `oracle/` with only the review as control, and the review is Ali's
  own identity (E1).

## Goal

1. A branch name, in CI or locally, never decides whether `oracle/` may change.
2. An oracle change passes only if the exact `oracle/` tree at HEAD was approved by the owner on
   `main`: a line `approve <tree> <note>` in `.github/oracle-freeze`, a kit file (only Ali
   changes it, on main; any change on a branch fails the kit check, and it is code-owned).
3. Uncommitted or untracked changes under `oracle/` always fail.
4. Ignored files under kit paths count too (for example a gitignored
   `.claude/settings.local.json`, which can switch hooks off). `__pycache__` is skipped.

## Approaches

A. Keep the branch exemption and additionally require a PR label or an approving review via
   the GitHub API. Labels and reviews come from the same `gh` identity the agents use (E1), so
   they add nothing, and the check would need a token and network.
B. Approve content, not names: pin the approved `oracle/` tree hashes in a kit file. The check
   is offline, works on detached CI checkouts and on `push` to main, and a different byte in
   `oracle/` gives a different tree. Chosen.

Flow for a real oracle change (for example PR #4, E9): Ali reviews the PR, commits
`approve <tree> wasmtime 49.0.6 (E9)` to `.github/oracle-freeze` on main, the PR is rebased, the
check passes. After the merge Ali cuts the new tag and moves the `tag` line.

## Failure modes (each must refuse)

- Branch `oracle-change/x` with a changed `oracle/`, with and without `GITHUB_ACTIONS`,
  `GITHUB_EVENT_NAME=pull_request`, `GITHUB_HEAD_REF=oracle-change/x`.
- A committed oracle change whose tree is not approved.
- An approved tree at HEAD plus an untracked or modified file in `oracle/`.
- An untracked kit file, ignored or not.

Known limit: CI runs the PR's own copy of `check-protected.sh`, so a PR that edits the script can
make it pass; that PR is a kit change, code-owned, and the real fix is E1 option 1. Stated.

## Test plan

`tests/kit/test_check_protected.py` builds throwaway git repos with a copy of the script and
asserts the exit code for each case above, plus the positive cases (untouched oracle passes; an
approved tree passes).
