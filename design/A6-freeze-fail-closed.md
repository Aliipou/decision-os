# A6: the oracle freeze fails closed when the tag is missing

Owner task (2026-12-14). Closes E7 option 3 (the check half).

## Goal

`check-protected.sh` exits 1 when it cannot prove `oracle/` is frozen:

- `.github/oracle-freeze` is missing or has no single `tag <name> <tree>` line;
- the pinned tag (`oracle-v0` today) does not exist locally (deleted, or a clone without tags:
  CI uses `fetch-depth: 0`, which fetches tags);
- the tag exists but its `oracle/` tree is not the pinned tree (the tag was moved);
- `oracle/` at HEAD is neither the pinned tree nor an approved one (A5).

Phase 0 is over (`oracle-v0` exists on the remote), so the "no tag yet, oracle/ not checked"
bootstrap branch is removed.

## Approaches

A. Fail when `oracle/` exists and `git tag --list 'oracle-v*'` is empty (E7 option 3 as written).
   Still trusts whichever `oracle-v*` tag sorts last, so pushing a new `oracle-v9` at a modified
   oracle (or deleting the newest tag to fall back to an older one) moves the reference.
B. Pin the tag name and its `oracle/` tree in a kit file, and require both. Chosen: deleting,
   moving or adding tags cannot change what counts as frozen.

## Failure modes (each must refuse)

Tag deleted; tag moved to a commit with another oracle tree; freeze file missing; freeze file
without a tag line; two tag lines; `oracle/` deleted at HEAD.

## Test plan

In `tests/kit/test_check_protected.py`: one throwaway repo per case, exit code 1 and the reason
on stdout; the untouched repo exits 0.
