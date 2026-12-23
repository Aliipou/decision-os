#!/usr/bin/env bash
# Machine-enforced Rust policy (RUST_REWRITE ground rules 3 and 4, CHECKLIST).
# Usage: scripts/check-rust-policy.sh [ROOT]   (ROOT defaults to the repo root)
# Exit 0 when clean, 1 on any violation. Plain bash + POSIX awk + grep.
#
# Rules (each violation line is tagged):
#   [ed25519-strict]  non-test code uses the non-strict Ed25519 verify
#   [unsafe]          crate without workspace lint inheritance, workspace without
#                     unsafe_code = "forbid", or dos-core/dos-pep without the attribute
#   [core-purity]     dos-core / dos-pep touch clock, filesystem, network, process, env
#   [debug-macros]    dbg!, todo! or unimplemented! in non-test code
#   [todo-issue]      TODO or FIXME without an issue reference (#123 or issues/123)
# "Non-test code" excludes tests/, benches/, examples/ and #[cfg(test)] items.
# Comments and string literals are ignored by the code rules (not by todo-issue).
set -uo pipefail
export LC_ALL=C
if [ -n "${1:-}" ]; then root="$1"; else root="$(git rev-parse --show-toplevel)" || exit 1; fi
cd "$root" || exit 1
fail=0
report() { echo "$1"; fail=1; }

# Non-test source files: crates/**/*.rs outside tests/, benches/, examples/.
files="$(find crates -name '*.rs' -not -path '*/tests/*' -not -path '*/benches/*' -not -path '*/examples/*' 2>/dev/null | sort)"

# One awk pass over all non-test files. Emits "path:line:code" for each line of
# live code: comments, string literals and #[cfg(test)] items are blanked.
code=""
if [ -n "$files" ]; then
code="$(echo "$files" | tr '\n' '\0' | xargs -0 awk '
  function clean(s,   out, i, n, ch, nx, j, q) {
    if (!blk && s !~ /[\/"\047]/) return s
    out = ""; n = length(s); i = 1
    while (i <= n) {
      ch = substr(s, i, 1); nx = substr(s, i + 1, 1)
      if (blk) {
        if (ch == "*" && nx == "/") { blk = 0; i += 2 } else i++
        continue
      }
      if (ch == "/" && nx == "/") break
      if (ch == "/" && nx == "*") { blk = 1; i += 2; continue }
      if (ch == "\"") {
        i++
        while (i <= n) {
          q = substr(s, i, 1)
          if (q == "\\") { i += 2; continue }
          if (q == "\"") break
          i++
        }
        i++; out = out "\"\""; continue
      }
      if (ch == "\047") {
        if (substr(s, i + 2, 1) == "\047") { i += 3; out = out "c"; continue }
        if (nx == "\\") {
          j = index(substr(s, i + 2, 8), "\047")
          if (j > 0) { i += 2 + j; out = out "c"; continue }
        }
      }
      out = out ch; i++
    }
    return out
  }
  FNR == 1 { blk = 0; pend = 0; started = 0; depth = 0; allskip = 0 }
  {
    c = clean($0)
    if (allskip) next
    if (!pend && $0 ~ /^[ \t]*#!\[cfg\(test\)\]/) { allskip = 1; next }
    if (!pend && $0 ~ /^[ \t]*#\[cfg\(test\)\]/) { pend = 1; started = 0; depth = 0; next }
    if (pend) {
      o = gsub(/\{/, "{", c); cl = gsub(/\}/, "}", c)
      depth += o - cl
      if (o > 0) started = 1
      if (started && depth <= 0) pend = 0
      else if (!started && c ~ /;/) pend = 0
      next
    }
    if (c ~ /[^ \t]/) print FILENAME ":" FNR ":" c
  }')"
fi

scan() {  # scan TAG REGEX MESSAGE [PATH_REGEX]
  local tag="$1" re="$2" msg="$3" pre="${4:-.}" hits
  hits="$(printf '%s\n' "$code" | grep -E "$pre" | grep -E "^[^:]*:[0-9]+:.*($re)" || true)"
  [ -n "$hits" ] && while IFS= read -r l; do
    local f="${l%%:*}" rest="${l#*:}"
    report "[$tag] $f:${rest%%:*}: $msg"
  done <<< "$hits"
  return 0
}

# Rule 4: Ed25519 strict only. Importing the dalek Verifier trait is the only way
# to call the non-strict verify, so it is banned, with verify_batch and prehashed.
scan ed25519-strict 'Verifier\b|verify_batch|verify_prehashed' \
  'non-strict Ed25519 verification (use verify_strict)'
# A .verify( call in a file that names ed25519_dalek is the dalek call (our own
# wrapper is also called verify but lives in files that wrap, see sign.rs, so
# only the dalek-typed field call "self.0.verify(" or "vk.verify(msg, &sig)" with
# the dalek path is flagged).
scan ed25519-strict 'ed25519_dalek::[A-Za-z_:]*(::|\.)verify[[:space:]]*\(|\.0\.verify[[:space:]]*\(' \
  'non-strict Ed25519 verify call (use verify_strict)'

# Unsafe: workspace forbids it, every crate inherits, core crates carry the attribute.
if ! awk '/^\[workspace\.lints\.rust\]/{s=1;next} /^\[/{s=0} s && /^[ \t]*unsafe_code[ \t]*=[ \t]*"forbid"/{ok=1} END{exit !ok}' Cargo.toml 2>/dev/null; then
  report '[unsafe] Cargo.toml: [workspace.lints.rust] must set unsafe_code = "forbid"'
fi
for m in crates/*/Cargo.toml; do
  [ -f "$m" ] || continue
  if ! awk '/^\[lints\]/{s=1;next} /^\[/{s=0} s && /^[ \t]*workspace[ \t]*=[ \t]*true/{ok=1} END{exit !ok}' "$m"; then
    report "[unsafe] $m: missing [lints] workspace = true"
  fi
done
for c in dos-core dos-pep; do
  [ -d "crates/$c" ] || continue
  if ! grep -qE '^[[:space:]]*#!\[forbid\(unsafe_code\)\]' "crates/$c/src/lib.rs" 2>/dev/null; then
    report "[unsafe] crates/$c/src/lib.rs: missing #![forbid(unsafe_code)]"
  fi
done

# Rule 3: core crates are pure: no clock, filesystem, network, process, environment.
scan core-purity 'SystemTime|Instant::now|chrono|std::(fs|net|process|env)\b|std::\{[^}]*\b(fs|net|process|env)\b|TcpStream|UdpSocket|Command::new' \
  'dos-core and dos-pep must stay pure (no clock, fs, net, process, env)' '^crates/dos-(core|pep)/'
for c in dos-core dos-pep; do
  m="crates/$c/Cargo.toml"
  if [ -f "$m" ] && awk '/^\[dependencies/{s=1;next} /^\[/{s=0} s && /^[ \t]*chrono[ \t]*[=.]/{f=1} END{exit !f}' "$m"; then
    report "[core-purity] $m: depends on chrono"
  fi
done

# Debug leftovers in non-test code.
scan debug-macros '\b(dbg|todo|unimplemented)!' 'dbg!/todo!/unimplemented! in non-test code'

# TODO/FIXME need an issue reference. Non-test .rs files (not under tests/, benches/,
# examples/, like the other rules), comments included.
hits="$(grep -rnE --include='*.rs' --exclude-dir=tests --exclude-dir=benches --exclude-dir=examples '\b(TODO|FIXME)\b' crates 2>/dev/null | grep -vE '(TODO|FIXME)[^#]*#[0-9]+|issues/[0-9]+' || true)"
[ -n "$hits" ] && while IFS= read -r l; do
  f="${l%%:*}"; rest="${l#*:}"
  report "[todo-issue] $f:${rest%%:*}: TODO/FIXME without issue reference"
done <<< "$hits"

if [ "$fail" -ne 0 ]; then echo "check-rust-policy: FAILED"; exit 1; fi
echo "check-rust-policy: ok"
