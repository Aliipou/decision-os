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
