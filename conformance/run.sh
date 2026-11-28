#!/usr/bin/env bash
# Conformance entry point (gate and CI). Builds the runner and the Rust adapter, then
# runs the selected vector areas through every adapter in conformance/adapters/.
#
#   conformance/run.sh --all                    every area, every adapter
#   conformance/run.sh --changed-since <rev>    areas whose vectors changed since <rev>
#                                               (all areas if the runner, an adapter,
#                                               a crate, the oracle or the spec changed)
#   options: --adapter <name> (only that adapter), --json-dir <dir> (one report each)
#
# Each adapter directory must hold manifest.json ({"v":1,"command":[...],"required":[...],
# "oracle":bool}, see crates/dos-conformance/src/manifest.rs); a directory without one
# is an error, never skipped. An "unsupported" answer fails the run unless the manifest lists
# the area in "unsupported_ok" (and never in "required"). Exit 0 only if every adapter passed.
set -uo pipefail

root="$(git rev-parse --show-toplevel 2>/dev/null)" || { echo "conformance: not in a git checkout" >&2; exit 2; }
cd "$root" || exit 2

mode=""; base=""; only=""; json_dir=""
while [ $# -gt 0 ]; do
  case "$1" in
    --all) mode=all ;;
    --changed-since) mode=changed; base="${2:-}"; [ -n "$base" ] || { echo "conformance: --changed-since needs a revision" >&2; exit 2; }; shift ;;
    --adapter) only="${2:-}"; [ -n "$only" ] || { echo "conformance: --adapter needs a name" >&2; exit 2; }; shift ;;
    --json-dir) json_dir="${2:-}"; [ -n "$json_dir" ] || { echo "conformance: --json-dir needs a directory" >&2; exit 2; }; shift ;;
    *) echo "conformance: unknown argument $1" >&2; exit 2 ;;
  esac
  shift
done
[ -n "$mode" ] || mode=all

vectors=conformance/vectors
areas=()
if [ "$mode" = changed ]; then
  git rev-parse --verify --quiet "$base^{commit}" >/dev/null || { echo "conformance: unknown revision $base" >&2; exit 2; }
  # Committed and uncommitted changes since base, plus untracked files. quotepath=off so
  # a non-ASCII name reaches the patterns below as itself, not as a quoted escape.
  changed="$( { git -c core.quotepath=off diff --name-only "$base" --; git -c core.quotepath=off ls-files --others --exclude-standard; } | sort -u)"
  # Only `<area>/<name>.json` with portable names is understood incrementally. Anything
  # else under the vectors directory (a stray file, an odd name) or a change that alters
  # how vectors are checked out (.gitattributes) makes the whole tree the subject, so
  # `--all` reports it instead of this mode skipping it (red team H3).
  safe='^conformance/vectors/[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*\.json$'
  odd="$(printf '%s\n' "$changed" | grep -E '^conformance/vectors(/|$)' | grep -vE "$safe" || true)"
  # A deleted area is a change too: its directory is gone, so it cannot be selected.
  gone=""
  while IFS= read -r p; do
    a="$(printf '%s\n' "$p" | sed -n "s#^$vectors/\([^/]*\)/.*#\1#p")"
    [ -n "$a" ] && [ ! -d "$vectors/$a" ] && gone="$a"
  done < <(printf '%s\n' "$changed")
  if [ -n "$odd" ] || [ -n "$gone" ] || printf '%s\n' "$changed" | grep -qE '^(crates/|conformance/(run\.sh|adapters/)|oracle/|spec/|Cargo\.(toml|lock)$|rust-toolchain\.toml$|\.gitattributes$)'; then
    mode=all
    echo "conformance: runner, adapters, crates, oracle, spec, an irregular vector path or a deleted area changed since $base; running all areas"
  else
    while IFS= read -r a; do
      [ -n "$a" ] && [ -d "$vectors/$a" ] && areas+=("$a")
    done < <(printf '%s\n' "$changed" | sed -n "s#^$vectors/\([^/]*\)/.*#\1#p" | sort -u)
    if [ ${#areas[@]} -eq 0 ]; then
      echo "conformance: no vector area changed since $base; nothing to run"
      exit 0
    fi
    echo "conformance: changed areas: ${areas[*]}"
  fi
fi

echo "conformance: building runner and Rust adapter"
if ! cargo build --quiet --locked -p dos-conformance -p dos-core-adapter --bins; then
  echo "conformance: build failed" >&2
  exit 1
fi

area_args=()
for a in "${areas[@]+"${areas[@]}"}"; do area_args+=(--area "$a"); done
[ -z "$json_dir" ] || mkdir -p "$json_dir" || exit 2

fail=0; ran=0
for dir in conformance/adapters/*/; do
  name="$(basename "$dir")"
  [ -z "$only" ] || [ "$name" = "$only" ] || continue
  ran=$((ran + 1))
  echo
  echo "=== adapter $name"
  if [ ! -f "$dir/manifest.json" ]; then
    echo "conformance: $dir has no manifest.json" >&2
    fail=1
    continue
  fi
  json_args=()
  [ -z "$json_dir" ] || json_args=(--json "$json_dir/$name.json")
  if ! cargo run --quiet --locked -p dos-conformance --bin dos-conformance -- \
      --manifest "$dir/manifest.json" --vectors "$vectors" \
      "${area_args[@]+"${area_args[@]}"}" "${json_args[@]+"${json_args[@]}"}"; then
    echo "conformance: adapter $name FAILED"
    fail=1
  fi
done

if [ "$ran" -eq 0 ]; then
  echo "conformance: no adapter ran${only:+ (no adapter named $only)}" >&2
  exit 1
fi
echo
if [ $fail -eq 0 ]; then echo "conformance: all adapters passed"; else echo "conformance: FAILED"; fi
exit $fail
