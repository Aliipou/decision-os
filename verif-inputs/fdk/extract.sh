#!/usr/bin/env bash
# Charon + Aeneas on the tree SRC, variant name VARIANT (status/refine-fdk.md).
# Extracts dos_consent::legit (gate_core, class_of, outcome_refusal and what they call) and
# dos_core::verdict::meet to Lean, into $HOME/out/VARIANT/{consent,core}, and appends one row to
# $HOME/out/summary.md: | VARIANT | charon C | aeneas A | sorry S | files |. Never aborts.
set -u
v="$1"; src="$2"
out="$HOME/out/$v"; rm -rf "$out"; mkdir -p "$out"
CH="$HOME/aeneas/charon/bin/charon"; AE="$HOME/aeneas/bin/aeneas"
[ -f "$HOME/out/summary.md" ] || printf '| variant | charon | aeneas | sorry | files |\n|---|---|---|---|---|\n' > "$HOME/out/summary.md"
# shellcheck disable=SC2086
( cd "$src/crates/dos-consent" && "$CH" cargo --preset=aeneas $CONSENT_START \
    --dest-file "$out/dos_consent.llbc" -- --ignore-rust-version ) > "$out/charon-consent.log" 2>&1; c1=$?
# shellcheck disable=SC2086
( cd "$src/crates/dos-core" && "$CH" cargo --preset=aeneas $CORE_START \
    --dest-file "$out/dos_core.llbc" -- --ignore-rust-version ) > "$out/charon-core.log" 2>&1; c2=$?
"$AE" -backend lean -split-files "$out/dos_consent.llbc" -dest "$out/consent" > "$out/aeneas-consent.log" 2>&1; a1=$?
"$AE" -backend lean -split-files "$out/dos_core.llbc" -dest "$out/core" > "$out/aeneas-core.log" 2>&1; a2=$?
ext=""
for d in consent core; do
  for t in "$out/$d"/*External_Template.lean; do
    [ -e "$t" ] || continue
    cp "$t" "${t%_Template.lean}.lean"; ext="$ext EXTERNALS:$d/$(basename "$t")"
  done
done
if [ -f "$out/consent/Funs.lean" ] && [ -f "$out/core/Funs.lean" ]; then
  s=$(cat "$out"/consent/*.lean "$out"/core/*.lean | grep -cE '\bsorry\b' || true)
else
  s=missing
fi
c=$(( c1 != 0 || c2 != 0 )); a=$(( a1 != 0 || a2 != 0 ))
[ "$c1$c2" = 00 ] && c=0 || c="${c1}/${c2}"
[ "$a1$a2" = 00 ] && a=0 || a="${a1}/${a2}"
echo "| $v | charon $c | aeneas $a | sorry $s | consent: $(ls "$out/consent" 2>/dev/null | tr '\n' ' ') core: $(ls "$out/core" 2>/dev/null | tr '\n' ' ')$ext |" >> "$HOME/out/summary.md"
for f in charon-consent charon-core aeneas-consent aeneas-core; do
  sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g' "$out/$f.log" | tr '\r' '\n' | grep -E '^\[?(Error|ERROR|error|Warn)' -A3 | head -20 | sed "s/^/[$v $f] /"
done
exit 0
