# Status: E16, validity interval and delegation budget (capability format v2)

Branch `task/e16-aps`, design `design/e16-aps.md`, spec `spec/authority.md`. Owner approved
2026-12-02 (ESCALATION.md E16). The first implementer died mid-task; this run finished it from
the uncommitted worktree (tests were written before the code by the first run; the red phase
was not re-observed in this run, and the mutation table below is the evidence that each test
fails when its check is removed).

## What changed

- `cap.rs`: body `v` = 2 with `not_before_ms` and `remaining` (0..=255), both signed.
  `VERSION` = 2; revocation notices keep `REVOCATION_VERSION` = 1. Any other `v`, including
  every v1 body, is `bad_version`; a v1 body relabelled v2 is `bad_shape`.
- `chain.rs`: `not_before_narrows`, `depth_allows`, `depth_narrows`; attenuation refuses
  `not_before_lowered`, `depth_exhausted`, `depth_extended` after the existing checks; liveness
  refuses `not_yet_valid` after `expired`. `MAX_CHAIN_LEN` = 16 stays a hard backstop.
- `mint.rs`: `delegate` raises the start to the parent's, clamps `remaining` to parent - 1,
  refuses a not-yet-valid or exhausted parent and an empty interval.
- 17 new `authority` conformance vectors (generator `dos-core-adapter/src/areas/authority.rs`);
  adapter manifests updated (oracle `unsupported_ok`, Rust `required`). No existing vector edited.
- Lean (`formal/authority/Authority.lean`): new `attenuates_interval_depth`, `linksOk_steps`,
  `chain_steps_monotone`, `linksOk_notBefore`, `interval_narrows`, `verify_started`,
  `not_yet_valid_chain_invalid`, `linksOk_depth`, `depth_bounds_chain`, `depth_exhausted_refused`,
  four new witnesses. No existing theorem statement changed: `Narrower` is unchanged, the new
  checks are separate conjuncts of `attenuates` and `verify` (the model follows the stricter
  verifier); an earlier draft that extended `attenuates_monotone` and `Narrower` was reverted.
- Kani: `interval_narrowing_keeps_parent_alive`, `depth_strictly_decreases` (Kani cannot be
  installed locally; not run, CI runs them).
- Docs: `spec/authority.md` (new, with migration), `spec/MODEL.md`, `spec/INVARIANT_MAP.md`
  (U-EXPIRY, U-CHAIN), `design/authority.md`, `formal/README.md`, `docs/PROJECT.md`,
  `ESCALATION.md` (E16 implemented).

## Evidence

Format and lint (workspace):

```
cargo +1.96.0-x86_64-pc-windows-gnu fmt --all -- --check          exit 0
cargo +1.96.0-x86_64-pc-windows-gnu clippy -j 2 --workspace --all-targets --no-deps -- -D warnings
    Finished `dev` profile [unoptimized + debuginfo] target(s)     exit 0
```

Tests (`cargo test -j 2 -p dos-authority -p dos-pep -p dos-core-adapter`, exit 0):

```
aps 26 passed | attenuation 16 | chain 34 | owner_domain 18 | pdp 24 | props 8 | redteam 31
dos-core-adapter 10 passed | dos-pep: attacks 10, crash 5, props 6, redteam_pep 12, refusals 6
0 failed in every binary
```

Lean (`lean.exe formal/authority/Authority.lean`, Lean 4.36.0): exit 0, no output.
`#print axioms` on a scratch copy: every new theorem depends on `[propext, Quot.sound]` only;
`attenuates_monotone` and the witnesses on `[propext]`.

Lean mutation checks (scratch copies in `D:\dos-scratch-e16`, each fails to check):

| Mutant | Result |
|---|---|
| drop `notBefore` conjunct from `attenuates` | `attenuates_interval_depth` and `witness_not_before_lowered_rejected` fail |
| reverse the `notBefore` comparison | same two fail |
| `child + 1 <= parent` weakened to `child <= parent` | `attenuates_interval_depth`, `witness_depth_not_decremented_rejected` fail |
| `depthNarrows` replaced by `true` | the same plus `witness_depth_exhausted_rejected` fail |
| drop `notBefore <= now` from `verify` | `verify_started`, `not_yet_valid_chain_invalid`, `witness_not_yet_valid_rejected` fail |

Rust mutation checks (`cargo test -p dos-authority` with one edit each, file restored after,
hashes of `chain.rs` and `mint.rs` verified identical before and after):

| Mutant | Killed (exit 101) |
|---|---|
| `not_before_narrows` always true | yes |
| `depth_allows` always true | yes |
| `depth_narrows` allows child budget equal to parent's | yes |
| `not_yet_valid` liveness check removed | yes (6 tests in `aps.rs`: `not_before_boundary_is_inclusive`, `not_yet_valid_*`, `delegate_clamps_start_and_budget`) |
| liveness boundary `<` to `<=` | yes |
| `delegate` not-yet-valid refusal removed | yes |
| `delegate` start not raised to parent's | yes |
| `delegate` budget not clamped | yes |

## Not done / open

- Red-team and verifier rounds (CLAUDE.md steps 3 to 5) not run.
- Kani harnesses not run locally.
- Expected merge conflict with `task/e15-owned` (uncommitted there): both edit
  `dos-authority/src/chain.rs` (different hunks), `tests/common/mod.rs`,
  `formal/authority/Authority.lean`, `ESCALATION.md`, `docs/PROJECT.md`, `formal/README.md`.
  Semantic: E15 makes `verify_chain` take `TrustAnchors` instead of a `KeyStore`; this branch's
  `tests/aps.rs`, `tests/common` helpers and the adapter `authority.rs` call the KeyStore form
  and need the anchor form after E15 merges.
- Toolchain note: `cargo.exe` was missing from the `1.96.0-x86_64-pc-windows-gnu` toolchain;
  copied from the msvc 1.96.0 toolchain (local machine only).

## Red-team fix: version checked before member set (review/rt-e16, S3)

Finding: `spec/authority.md` says any `v` other than 2 is `bad_version` before any other
member is read; `Capability::from_value` checked unknown members first, so `v: 1`/`v: 3` plus
an extra member gave `bad_shape`. Repro copied as a new file
`crates/dos-authority/tests/redteam_e16_version_order.rs` (lint `allow` header and import
order added to match the other test files; assertions unchanged).

Before the fix:

```
test wrong_version_with_extra_member_is_bad_version ... FAILED
assertion `left == right` failed: v=1 with an extra member
  left: BadShape
 right: BadVersion
```

Fix (`crates/dos-authority/src/cap.rs`): read and check `v` first, then the member set. Missing
`v` stays `bad_shape` (`need`); a non-integer `v` stays `bad_version` (unchanged mapping).
Only inputs with a non-2 `v` and an unknown member change code (`bad_shape` to `bad_version`).

Vectors: no file in `conformance/vectors/authority/` changes. The only `bad_version` vector
(`v1-capability-refused.json`) has no unknown member; `v1-relabelled-v2-refused.json` has `v: 2`.
Kani harnesses (cap.rs: covers/right-set; chain.rs: narrowing/depth/scope/rights) and
`formal/authority/Authority.lean` (no version or shape terms) do not model decoding: unaffected.

`cargo fmt --all --check`:
```
fmt exit 0
```

`cargo clippy -p dos-authority --all-targets --no-deps -- -D warnings`:
```
cargo :     Checking dos-authority v0.1.0 (C:\Users\admin\dos-wt\e16-aps\crates\dos-authority)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 5.31s
clippy exit 0
```

`cargo test -p dos-authority`:
```
     Running unittests src\lib.rs (D:\dos-target-shared\rt-e16\debug\deps\dos_authority-e6920bd86364f13d.exe)
running 0 tests
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
     Running tests\aps.rs (D:\dos-target-shared\rt-e16\debug\deps\aps-3e8b9ae196aedb58.exe)
running 26 tests
test result: ok. 26 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.49s
     Running tests\attenuation.rs (D:\dos-target-shared\rt-e16\debug\deps\attenuation-d7fd916f706530ba.exe)
running 16 tests
test result: ok. 16 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.39s
     Running tests\chain.rs (D:\dos-target-shared\rt-e16\debug\deps\chain-11551b3975a9badc.exe)
running 34 tests
test result: ok. 34 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.98s
     Running tests\owner_domain.rs (D:\dos-target-shared\rt-e16\debug\deps\owner_domain-df2ca8444c8c1364.exe)
running 18 tests
test result: ok. 18 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 8.11s
     Running tests\pdp.rs (D:\dos-target-shared\rt-e16\debug\deps\pdp-03c36b017555e6d6.exe)
running 24 tests
test result: ok. 24 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 5.99s
     Running tests\props.rs (D:\dos-target-shared\rt-e16\debug\deps\props-d9f3f8ca13850965.exe)
running 8 tests
test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 24.64s
     Running tests\redteam.rs (D:\dos-target-shared\rt-e16\debug\deps\redteam-44e4f1555022ca6a.exe)
running 31 tests
test result: ok. 31 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.86s
     Running tests\redteam_e16_version_order.rs 
running 1 test
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.17s
   Doc-tests dos_authority
running 0 tests
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
test exit 0
```

`cargo test -p dos-core-adapter` (vector generator vs files):
```
     Running unittests src\main.rs (D:\dos-target-shared\rt-e16\debug\deps\dos_core_adapter-fefb3b8a2be026a4.exe)
running 10 tests
test areas::authority::vectors::malformed_input_is_invalid ... ok
test areas::authority::vectors::generated_vectors_match_files_and_handler ... ok
test result: ok. 10 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.34s
adapter exit 0
```
