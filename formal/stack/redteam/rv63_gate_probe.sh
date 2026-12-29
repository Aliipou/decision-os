#!/usr/bin/env bash
# Review rv63: check.sh must fail when the red-team history it guards is gutted.
set -uo pipefail
here=formal/stack/redteam
bad=0

# RV63-1: eight rows that all name round 1 leave rounds 2-8 unchecked.
cp $here/targets.txt /tmp/targets.orig
row="$(grep -E '^RedTeam\.lean\.in' /tmp/targets.orig)"
for _ in 1 2 3 4 5 6 7 8; do echo "$row"; done > $here/targets.txt
if bash $here/check.sh > /tmp/dup.log 2>&1; then
  echo "RV63-1 FAIL: check.sh passed although rounds 2-8 were not checked"; tail -3 /tmp/dup.log; bad=1
fi
cp /tmp/targets.orig $here/targets.txt

# RV63-2: a round whose counterexamples are replaced by a trivial theorem.
cp $here/RedTeam8.lean.in /tmp/r8.orig
printf 'import Stack\nnamespace RedTeam8\ntheorem gutted : True := trivial\nend RedTeam8\n' > $here/RedTeam8.lean.in
if bash $here/check.sh > /tmp/gut.log 2>&1; then
  echo "RV63-2 FAIL: check.sh passed with round 8's counterexamples deleted"; grep 'RedTeam8' /tmp/gut.log; bad=1
fi
cp /tmp/r8.orig $here/RedTeam8.lean.in
exit $bad
