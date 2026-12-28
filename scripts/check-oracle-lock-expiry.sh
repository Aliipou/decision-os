#!/usr/bin/env bash
# Fails if an exception in conformance/oracle-locks/*.toml has passed its "EXPIRES yyyy-mm-dd".
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
today="$(date -u +%Y-%m-%d)"
bad=0
for f in conformance/oracle-locks/*.toml; do
  while read -r d; do
    if [[ "$d" < "$today" ]]; then echo "EXPIRED $d in $f (today $today)"; bad=1; fi
  done < <(grep -oE 'EXPIRES [0-9]{4}-[0-9]{2}-[0-9]{2}' "$f" | awk '{print $2}')
done
[ "$bad" = 0 ] && echo "oracle lock exceptions: none expired ($today)"
exit "$bad"
