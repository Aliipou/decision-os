#!/usr/bin/env bash
# Charon + Aeneas on the tree SRC, variant name VARIANT (status/refine-authority.md).
# Extracts dos_authority::attn (the attenuation core and what it calls) to Lean, into
# $HOME/out/VARIANT/auth, and appends one row to $HOME/out/summary.md:
# | VARIANT | charon C | aeneas A | sorry S | files |. Never aborts.
set -u
v="$1"; src="$2"
out="$HOME/out/$v"; rm -rf "$out"; mkdir -p "$out"
CH="$HOME/aeneas/charon/bin/charon"; AE="$HOME/aeneas/bin/aeneas"
[ -f "$HOME/out/summary.md" ] || printf '| variant | charon | aeneas | sorry | files |\n|---|---|---|---|---|\n' > "$HOME/out/summary.md"
# shellcheck disable=SC2086
( cd "$src/crates/dos-authority" && "$CH" cargo --preset=aeneas $AUTH_START \
    --dest-file "$out/dos_authority.llbc" -- --ignore-rust-version ) > "$out/charon.log" 2>&1; c=$?
"$AE" -backend lean -split-files "$out/dos_authority.llbc" -dest "$out/auth" > "$out/aeneas.log" 2>&1; a=$?
ext=""
for t in "$out/auth"/*External_Template.lean; do
  [ -e "$t" ] || continue
  cp "$t" "${t%_Template.lean}.lean"; ext="$ext EXTERNALS:$(basename "$t")"
done
if [ -f "$out/auth/Funs.lean" ]; then
  s=$(cat "$out"/auth/*.lean | grep -cE '\bsorry\b' || true)
else
  s=missing
fi
echo "| $v | charon $c | aeneas $a | sorry $s | $(ls "$out/auth" 2>/dev/null | tr '\n' ' ')$ext |" >> "$HOME/out/summary.md"
for f in charon aeneas; do
  sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g' "$out/$f.log" | tr '\r' '\n' | grep -E '^\[?(Error|ERROR|error|Warn)' -A3 | head -20 | sed "s/^/[$v $f] /"
done
exit 0
