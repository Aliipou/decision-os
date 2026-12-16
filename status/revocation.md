# Status: workstream A, revocation (`ws/revocation`)

Branch `ws/revocation`, stacked on `task/trusted-path-1` (PR #17: kernel minter, PEP spend
path). It is not rebased on the newer `rust/integrate`. Committed locally and not pushed: the
lead runs an independent bug-hunter round first. Design: `design/revocation.md`.

## Implemented

- `dos-core`: `RevocationSource::any_disqualified` (with no feed it fails closed) and
  `revocation_epoch`, the `&T` forwarding impl, the `RevocationFreshness` trait, the
  `StalenessBound` wrapper and `fresh_enough`.
- `dos-authority`:
  - `SignedRevocation::verify_holder`: holder-only revocation against the authentic chain.
  - `attest`: k-of-n `Attestors` and `SignedDisqualification` (disqualify and reinstate).
  - `RevocationLog`: append-only, with epoch, replay and records.
  - `verify_chain_live`, `chain_principals`, `authenticate_chain` and
    `BuiltinPdp::decide_live`.
  - New refusal codes: `disqualified`, `target_not_in_chain`, `revoker_not_ancestor`,
    `attestation_insufficient`.
- `dos-kernel`:
  - `RevocationRegistry`: one lock; fsynced JCS-line file with a fail-closed replay; an
    audit entry per record; poisons itself on a write failure; `ingest` and `mark_synced`
    for replicas.
  - `Minter::mint_with_chain`: the capability authority is checked before signing, and the
    decision signs `capability_ids` and `principals`.
  - `Kernel::decide_bound`.
- `dos-pep`: reads the epoch before row 21. Row 21 checks the signed `principals`
  (`Code::Disqualified`). After the spend it reads the epoch again and checks again before
  the effect.

## Evidence

Commands use `cargo +1.97.0-x86_64-pc-windows-gnu` with `CARGO_TARGET_DIR=D:\dos-target-shared\revocation`.

- `cargo test -p dos-core -p dos-authority -p dos-kernel -p dos-pep --offline`: exit 0, 354 tests passed and 0 failed. Every
  existing test passes unchanged. The new tests are
  `dos-authority/tests/revocation.rs` (26: 20 unit, 6 proptest),
  `dos-kernel/tests/revocation.rs` (13) and `dos-pep/tests/revocation.rs` (9). The final
  counts are in the commit message.
- Lean: `lean formal/core-v2/Revocation.lean` exits 0. It has 15 theorems and witnesses and
  no sorry, admit or native_decide. `#print axioms` lists only propext, Classical.choice and
  Quot.sound, or none.
- TLA+ (`formal/revocation`, TLC 2):
  - `RevocationRace.cfg` (the safe model: TypeOK, NoReleaseAfterRevoke, NoMintAfterRevoke,
    SpendOnce): "No error has been found", 170 distinct states.
  - `RevocationRaceNoRecheck.cfg` (the mutant without the re-check): NoReleaseAfterRevoke
    is violated. The trace is revoke between Check and Spend, then release.
  - `RevocationRaceReach.cfg`: NeverReleases is violated, so the model does release
    effects.
- Mutants: see below. The script is `D:\dos-wt\rev-mutants.ps1` (outside the repo).

## Mutants

All 20 hand-written mutants are killed by the new tests (each test target was run with
`cargo test -p <crate> --test revocation`):

| # | Mutant | Killed by |
|---|---|---|
| M1 | holder authority prefix widened to the whole chain | `the_delegate_cannot_revoke_its_own_grant_or_anything_above`, `holder_of_an_ancestor_revokes_the_subtree`, `no_one_below_the_target_can_revoke` |
| M2 | PEP re-check after the spend dropped | `a_revocation_during_the_spend_refuses_the_effect` (+2) |
| M3 | epoch read error after the spend ignored | `an_epoch_read_failure_refuses_before_and_after_the_spend` |
| M4 | PEP does not check principals | `a_disqualified_principal_refuses` (+2) |
| M5 | `verify_chain_live` ignores disqualification | `disqualifying_an_issuer_kills_everything_below_it` (+1) |
| M6 | staleness boundary `<=` changed to `<` | `stale_revocation_state_refuses` |
| M7 | `StalenessBound::any_revoked` skips freshness | `stale_revocation_state_refuses` |
| M8 | attestation threshold not enforced | `fewer_than_k_distinct_known_attestors_is_refused` |
| M9 | repeated attestor accepted | `fewer_than_k_distinct_known_attestors_is_refused` |
| M10 | replay does not verify a reinstatement | `replay_refuses_a_reinstatement_from_another_attestor_set` |
| M11 | a repeat record is appended | `a_repeat_appends_nothing_and_nothing_undoes_a_revocation` (+1) |
| M12 | audit failure does not poison the registry | `a_failing_audit_sink_cannot_block_a_revocation` |
| M13 | minter ignores the capability decision | `a_revoked_capability_is_never_minted` (+5) |
| M14 | decision does not sign principals | `disqualification_beats_a_minted_but_unspent_decision` (+1) |
| M15 | `chain_principals` drops subjects | `disqualifying_an_issuer_kills_everything_below_it` |
| M16 | re-check condition inverted | 4 PEP tests |
| M17 | holder notice signature not enforced | `a_notice_claiming_a_holder_kid_but_signed_by_another_key_is_refused` |
| M18 | first epoch read failure ignored | `a_failed_first_epoch_read_refuses_before_anything_is_spent` |
| M19 | decision drops `capability_ids` | `revocation_beats_a_minted_but_unspent_decision`, `no_interleaving_runs_an_effect_after_the_revocation` (+2) |
| M20 | poisoned flag ignored on read | `a_failing_audit_sink_cannot_block_a_revocation` |

The first run had two survivors, and both led to changes. M1 in its first form was
equivalent, because the issuer lookup already goes through the target prefix, so it was
re-targeted at the prefix itself. M10 exposed a missing test (a reinstatement replayed under
a different attestor set), which was added. The TLA+ model has its own mutant: the config
with `Recheck = FALSE` fails as intended.

## Not done, and why

- Gateway wiring (E-A2): it waits for owner provisioning of capabilities.
- `revocation_epoch` is still a provided method (E-A1): making it required means editing
  existing test fixtures.
- No conformance vectors: there is no `authority` or `pep` vector area under
  `conformance/vectors`. The checks are covered by tests and Lean.
- No Kani harness for the new pure logic. `fresh_enough` is checked exhaustively by a
  proptest against an i128 oracle, and cargo-kani is not installed on this machine.
- No clippy run. The 1.97 toolchain has no clippy component, and a 1.96 rebuild does not fit
  on D: (about 1 GB free). The lead's gate should run it.
- An operator who cleanly cuts lines from the local revocation file is not detected locally
  (E-A3).
