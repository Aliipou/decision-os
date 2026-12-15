#!/usr/bin/env bash
# The backstop behind the hooks: whatever an agent did, through a tool or the
# shell, this fails if a frozen path changed or an append-only file was edited
# or deleted on this branch. Runs in both gates and in CI.
set -uo pipefail
root="$(git rev-parse --show-toplevel)" || exit 1
cd "$root"
fail=0
# The base is origin/main from a fresh fetch, never the local main: an agent can move a local
# ref (`git update-ref refs/heads/main HEAD`) and make its own commits the base.
base=""
if git remote get-url origin >/dev/null 2>&1; then
  if ! git fetch -q origin '+refs/heads/main:refs/remotes/origin/main' 2>/dev/null; then
    echo "note: could not fetch origin main; comparing with the last fetched origin/main"
  fi
  base="$(git merge-base HEAD refs/remotes/origin/main 2>/dev/null || true)"
fi
if [ -z "$base" ]; then
  echo "no origin/main to compare with, so committed changes cannot be checked (fail closed)."
  fail=1
fi

# The agent kit itself. Ali changes these directly on main, never on a branch.
freeze=.github/oracle-freeze
kit=(.claude docs/agents CLAUDE.md RUST_REWRITE.md .github/CODEOWNERS .github/workflows/protected.yml "$freeze" scripts/gate-fast.sh scripts/check-protected.sh)
append_only=(conformance/vectors findings)

changed() {  # committed changes on this branch plus uncommitted ones
  # untracked files count too: a new file under .claude/ is a kit change (E4)
  { [ -n "$base" ] && git diff --name-status "$base" -- "$@"; git diff --name-status HEAD -- "$@";
    git ls-files --others --exclude-standard -- "$@" | sed 's/^/A\t/'; } | sort -u
}

ignored_kit() {  # gitignored new files under kit paths count too: a gitignored
  # .claude/settings.local.json can switch the hooks off. Bytecode caches are skipped.
  git ls-files --others --ignored --exclude-standard -- "${kit[@]}" | grep -v '__pycache__/' | sed 's/^/A\t/'
}

out="$( { changed "${kit[@]}"; ignored_kit; } | sort -u)"
if [ -n "$out" ]; then
  echo "agent-kit files changed on this branch (only Ali changes these, on main):"
  echo "$out"
  fail=1
fi

out="$(changed "${append_only[@]}" | grep -E '^(M|D|R)' || true)"
if [ -n "$out" ]; then
  echo "append-only files were modified, deleted or renamed (add new files instead):"
  echo "$out"
  fail=1
fi

# The oracle is frozen. What counts as frozen is pinned in $freeze (a kit file):
#   tag <name> <tree>        the oracle tag and the git tree of oracle/ it must hold
#   approve <tree> <note>    an oracle/ tree Ali reviewed and approved, on main
# A branch name never decides anything (E3): an oracle change passes only when the
# exact oracle/ tree at HEAD is the tagged one or an approved one. Whatever cannot
# be proved fails closed (E7): no freeze file, not exactly one tag line, the tag
# missing (deleted, or a clone without tags) or moved.
oracle_fail() { echo "oracle/: $*"; fail=1; }
if [ ! -f "$freeze" ]; then
  oracle_fail "$freeze is missing, so the freeze cannot be checked (fail closed)."
else
  freeze_text="$(tr -d '\r' <"$freeze")"  # a CRLF checkout must not change the trees
  tag_lines="$(printf '%s\n' "$freeze_text" | grep -E '^tag[[:space:]]' || true)"
  if [ "$(printf '%s' "$tag_lines" | grep -c .)" -ne 1 ]; then
    oracle_fail "$freeze must have exactly one 'tag <name> <tree>' line (fail closed)."
  else
    read -r _ tag_name tag_tree _ <<<"$tag_lines"
    if ! git rev-parse -q --verify "refs/tags/$tag_name" >/dev/null; then
      oracle_fail "the oracle tag $tag_name is missing (deleted, or fetched without tags; CI needs fetch-depth: 0). Fail closed."
    elif [ "$(git rev-parse -q --verify "refs/tags/$tag_name^{commit}:oracle" 2>/dev/null)" != "$tag_tree" ]; then
      oracle_fail "the tag $tag_name does not hold the pinned oracle tree $tag_tree (the tag was moved). Fail closed."
    fi
    head_tree="$(git rev-parse -q --verify "HEAD:oracle" 2>/dev/null || echo none)"
    if [ "$head_tree" != "$tag_tree" ] && \
       ! printf '%s\n' "$freeze_text" | \
         awk -v t="$head_tree" '$1 == "approve" && $2 == t { found = 1 } END { exit !found }'; then
      oracle_fail "oracle/ at HEAD (tree $head_tree) is neither $tag_name nor an approved tree in $freeze." \
        "An oracle change needs Ali to add 'approve <tree> <why>' to $freeze on main; a branch name does not exempt it."
    fi
    dirty="$(git status --porcelain --untracked-files=all -- oracle/)"
    if [ -n "$dirty" ]; then
      oracle_fail "uncommitted or untracked changes under oracle/ (frozen):"
      echo "$dirty"
    fi
  fi
fi

[ $fail -eq 0 ] && echo "protected paths: unchanged"
exit $fail
