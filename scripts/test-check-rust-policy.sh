#!/usr/bin/env bash
# Self-test for scripts/check-rust-policy.sh: a clean fake tree must pass and each
# rule, given one violation in a fresh copy of that tree, must fail with exit 1 and
# its own tag. Cases that look like violations but are allowed must still pass.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
policy="$here/check-rust-policy.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
pass=0; bad=0

mk() {  # mk DIR : write the clean tree
  local d="$1"
  mkdir -p "$d/crates/dos-core/src" "$d/crates/dos-pep/src" "$d/crates/other/src" "$d/crates/other/tests"
  cat > "$d/Cargo.toml" <<'T'
[workspace]
members = ["crates/*"]
[workspace.lints.rust]
unsafe_code = "forbid"
T
  for c in dos-core dos-pep other; do
    printf '[package]\nname = "%s"\n\n[dependencies]\n\n[lints]\nworkspace = true\n' "$c" > "$d/crates/$c/Cargo.toml"
  done
  for c in dos-core dos-pep; do
    printf '#![forbid(unsafe_code)]\npub fn f(x: u32) -> u32 { x + 1 }\n' > "$d/crates/$c/src/lib.rs"
  done
  printf 'pub fn g(k: &str) -> bool { k.is_empty() }\n' > "$d/crates/other/src/lib.rs"
  printf '#[test]\nfn t() { dbg!(1); }\n' > "$d/crates/other/tests/t.rs"
}

# run NAME EXPECT_EXIT EXPECT_TAG MUTATION_CMD   (MUTATION_CMD runs with $d set)
run() {
  local name="$1" want="$2" tag="$3" mut="$4" d out rc
  d="$tmp/$name"; mk "$d"
  ( cd "$d" && eval "$mut" ) || { echo "FAIL $name: mutation failed"; bad=$((bad+1)); return; }
  out="$(bash "$policy" "$d" 2>&1)"; rc=$?
  if [ "$rc" -eq "$want" ] && { [ -z "$tag" ] || echo "$out" | grep -q "\[$tag\]"; }; then
    echo "ok   $name (exit $rc${tag:+, $tag})"; pass=$((pass+1))
  else
    echo "FAIL $name: exit $rc, wanted $want${tag:+ with [$tag]}"; echo "$out" | sed 's/^/     /'; bad=$((bad+1))
  fi
}

run clean-tree 0 "" ':'
run a-trait-import 1 ed25519-strict "printf 'use ed25519_dalek::Verifier;\n' >> crates/other/src/lib.rs"
run a-field-verify 1 ed25519-strict "printf 'pub fn v(s: &S) -> bool { s.0.verify(b\"m\", &s.1).is_ok() }\n' >> crates/other/src/lib.rs"
run a-verify-batch 1 ed25519-strict "printf 'pub fn b() { ed25519_dalek::verify_batch(&[], &[], &[]); }\n' >> crates/other/src/lib.rs"
run b-no-lint-inherit 1 unsafe "printf '[package]\nname = \"other\"\n' > crates/other/Cargo.toml"
run b-no-workspace-forbid 1 unsafe "printf '[workspace]\nmembers = [\"crates/*\"]\n' > Cargo.toml"
run b-core-no-attribute 1 unsafe "printf 'pub fn f() {}\n' > crates/dos-pep/src/lib.rs"
run c-systemtime 1 core-purity "printf 'pub fn n() { let _ = std::time::SystemTime::now(); }\n' >> crates/dos-core/src/lib.rs"
run c-instant 1 core-purity "printf 'pub fn n() { let _ = std::time::Instant::now(); }\n' >> crates/dos-pep/src/lib.rs"
run c-fs 1 core-purity "printf 'pub fn r() { let _ = std::fs::read(\"x\"); }\n' >> crates/dos-core/src/lib.rs"
run c-net 1 core-purity "printf 'use std::net::TcpStream;\n' >> crates/dos-pep/src/lib.rs"
run c-process 1 core-purity "printf 'use std::{io, process};\n' >> crates/dos-core/src/lib.rs"
run c-env 1 core-purity "printf 'pub fn e() { let _ = std::env::var(\"X\"); }\n' >> crates/dos-pep/src/lib.rs"
run c-chrono-dep 1 core-purity "printf '[package]\nname = \"dos-core\"\n\n[dependencies]\nchrono = \"0.4\"\n\n[lints]\nworkspace = true\n' > crates/dos-core/Cargo.toml"
run d-dbg 1 debug-macros "printf 'pub fn d() { dbg!(1); }\n' >> crates/other/src/lib.rs"
run d-todo-macro 1 debug-macros "printf 'pub fn d() { todo!(); }\n' >> crates/other/src/lib.rs"
run d-unimplemented 1 debug-macros "printf 'pub fn d() { unimplemented!(); }\n' >> crates/other/src/lib.rs"
run d-todo-comment 1 todo-issue "printf '// TODO make this faster\n' >> crates/other/src/lib.rs"
run d-fixme-comment 1 todo-issue "printf '// FIXME\n' >> crates/other/src/lib.rs"
run d-todo-in-nested-src 1 todo-issue "mkdir -p crates/other/src/sub && printf '// TODO fix\n' > crates/other/src/sub/m.rs"
# Allowed look-alikes: must still exit 0.
run ok-todo-in-tests-dir 0 "" "printf 'const S: &str = \"// TODO: fix\";\n' > crates/other/tests/probe.rs"
run ok-todo-with-issue 0 "" "printf '// TODO(#12): later\n// FIXME see https://example.com/org/repo/issues/9\n' >> crates/other/src/lib.rs"
run ok-fs-in-cfg-test 0 "" "printf '#[cfg(test)]\nmod tests {\n    fn r() { let _ = std::fs::read(\"x\"); dbg!(1); }\n}\n' >> crates/dos-core/src/lib.rs"
run ok-violation-in-comment-and-string 0 "" "printf '// std::fs and dbg!(1) and Instant::now\npub fn s() -> &'\''static str { \"std::env SystemTime\" }\n' >> crates/dos-core/src/lib.rs"
run ok-fs-outside-core 0 "" "printf 'pub fn r() { let _ = std::fs::read(\"x\"); }\n' >> crates/other/src/lib.rs"
run ok-verify-strict 0 "" "printf 'pub fn v(s: &S) -> bool { s.0.verify_strict(b\"m\", &s.1).is_ok() }\n' >> crates/other/src/lib.rs"
run ok-fs-in-tests-dir 0 "" "printf 'fn r() { let _ = std::fs::read(\"x\"); }\n' > crates/dos-core/src/lib2.rs.tmp && mkdir -p crates/dos-core/tests && mv crates/dos-core/src/lib2.rs.tmp crates/dos-core/tests/t.rs"

echo "passed $pass, failed $bad"
[ "$bad" -eq 0 ]
