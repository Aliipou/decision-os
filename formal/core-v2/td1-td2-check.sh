#!/usr/bin/env bash
# TD1/TD2 checks for formal/core-v2/CoreV2.lean (design/TD1-TD2.md).
#
# 1. Single definitions (TD2): exactly one definition of `permissible` and of
#    `self_modification` in spec/formal-core-v2.md, and of `Permissible` and
#    `SelfModification` in CoreV2.lean; `choose` filters by `Permissible`.
# 2. Old-rule mutants (TD1, TD2): each mutant puts one old rule back into a scratch copy of
#    CoreV2.lean; the file must then FAIL, and the theorems named must be among the failures.
#    A mutant that still checks means the new theorems do not pin the new rule.
#
# Usage: formal/core-v2/td1-td2-check.sh [lean command, default "lean"]
set -uo pipefail
LEAN=${LEAN:-lean}
root=$(cd "$(dirname "$0")/../.." && pwd)
src="$root/formal/core-v2/CoreV2.lean"
spec="$root/spec/formal-core-v2.md"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail=0

count() { grep -cE "$1" "$2" || true; }

check_one() { # name pattern file
  local n
  n=$(count "$2" "$3")
  if [ "$n" = 1 ]; then echo "ok   one definition: $1 ($n)"; else echo "FAIL one definition: $1 ($n)"; fail=1; fi
}
check_one "spec permissible"        '^permissible\(' "$spec"
check_one "spec self_modification"  '^self_modification\(' "$spec"
check_one "lean Permissible"        '^(abbrev|def) Permissible ' "$src"
check_one "lean SelfModification"   '^(abbrev|def) SelfModification ' "$src"
if grep -qE 'opts\.filter \(fun o => decide \(Permissible db o\)\)' "$src"; then
  echo "ok   choose filters by Permissible"
else
  echo "FAIL choose does not use Permissible"; fail=1
fi

# failing theorem names: map each error line to the enclosing theorem
failing() { # file errors
  grep -oE '\.lean:[0-9]+' "$2" | cut -d: -f2 | sort -un | while read -r l; do
    awk -v l="$l" 'NR<=l && /^theorem /{n=$2} NR==l{print n}' "$1"
  done | sort -u
}

mutant() { # name from to expected-theorems...
  local name=$1 from=$2 to=$3; shift 3
  local f="$tmp/$name.lean"
  if ! grep -qF -- "$from" "$src"; then echo "FAIL mutant $name: pattern not found"; fail=1; return; fi
  awk -v a="$from" -v b="$to" '{ i=index($0,a); if(i){ $0=substr($0,1,i-1) b substr($0,i+length(a)) } print }' "$src" > "$f"
  if $LEAN "$f" > "$tmp/$name.out" 2>&1; then
    echo "FAIL mutant $name: still checks"; fail=1; return
  fi
  local got; got=$(failing "$f" "$tmp/$name.out" | tr '\n' ' ')
  local miss=""
  for t in "$@"; do case " $got " in *" $t "*) ;; *) miss="$miss $t";; esac; done
  if [ -n "$miss" ]; then echo "FAIL mutant $name: expected failures missing:$miss (got: $got)"; fail=1
  else echo "ok   mutant $name fails: $got"; fi
}

# TD1-a old rule: only a declared-irreversible action needs the principal's consent
# (manifest silence counts as reversible).
mutant td1_silence_is_reversible \
  '(a.reversible = false → ValidConsent db a.principal a)' \
  '(False → ValidConsent db a.principal a)' \
  witness_unknown_reversibility_defers allow_needs_known_reversibility unknown_reversibility_defers

# TD1-b old rule: a consent record counts without a `person` fact for its signer.
mutant td1_nonperson_consents \
  '  p ∈ db.persons ∧' \
  '  True ∧' \
  witness_nonperson_consent_ignored allow_consenters_are_persons

# TD2 old rule: touching a rule resource is an ordinary action (no single self-modification
# definition gating it).
mutant td2_selfmod_ungated \
  '∨ ¬ ChangeOK db a' \
  '∨ False' \
  witness_selfmod_without_change_forbidden witness_learned_selfmod_needs_layer1 \
  witness_selfmod_layer0_forbidden selfmod_layer0_never_permissible \
  selfmod_permissible_needs_valid_change

exit $fail
