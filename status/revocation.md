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
- Review round 1 (REJECT of 9baad81), all fixed:
  - RV-1, RV-2: per-subject determination sequence (`at_ms`, strictly increasing;
    `stale_determination`). No record already in the log is accepted again.
  - RV-3: one acceptance rule (`RevocationLog::accept`). `RevocationRegistry::ingest` and
    restart replay verify every record (holder chain, anchor key, k-of-n of the set valid at
    its position, sequence, rotation number) against the registry's anchor keys.
  - RV-4: `mark_synced` is clamped to the trusted local clock (`observe_now`), and a clamp
    is audited.
  - Extras: a minter high-water clock; a hash-chained log (`Entry` with `prev` and `hash`,
    and the head in every audit entry); signed attestor rotation (`SignedRotation`, a log
    record, so replay from the genesis set walks the history).
- `dos-pep`: reads the epoch before row 21. Row 21 checks the signed `principals`
  (`Code::Disqualified`). After the spend it reads the epoch again and checks again before
  the effect.

## Evidence

Review round 1 (2026-12-16), `CARGO_TARGET_DIR=D:\dos-target-shared\revocation`,
one crate at a time:

- `cargo +1.97.0-x86_64-pc-windows-gnu test -p dos-authority --offline`: exit 0. Targets:
  attenuation 16, chain 34, owner_domain 18, pdp 24, props 6, redteam 31, revocation 28,
  rv_rev_findings 2; 0 failed.
- `cargo +1.97.0-x86_64-pc-windows-gnu test -p dos-kernel --offline`: exit 0. Targets:
  kernel 9, minter 4, revocation 19, rv_rev_findings 2; 0 failed.
- `cargo +1.96.0-x86_64-pc-windows-gnu clippy -p dos-authority --all-targets --offline -- -D warnings`:
  exit 0. The same for `-p dos-kernel`: exit 0.
- `cargo +1.96.0-x86_64-pc-windows-gnu fmt --all -- --check`: exit 0.
- dos-pep and dos-core were not re-run in this round: the round changed only dos-authority
  and dos-kernel, and no other crate uses the changed API (grep).
- Lean: `lean formal/core-v2/Revocation.lean` exits 0 (there is no lakefile in `core-v2`;
  `formal/README.md` builds each file with `lean`). 29 theorem declarations, 22 of them with
  `#print axioms` (the rest are helper lemmas used by those). Every printed axiom set is a
  subset of propext, Classical.choice, Quot.sound. No sorry, admit, native_decide or axiom.
- TLA+ (TLC2 2026.11.15, `java -cp C:\Users\admin\tla-tools\tla2tools.jar tlc2.TLC -workers 1`):
  - `RevocationRace.cfg` (TypeOK, NoReleaseAfterRevoke, NoMintAfterRevoke, SpendOnce,
    LatestWins): exit 0, "No error has been found", 14450 distinct states, depth 20.
  - `RevocationRaceNoRecheck.cfg` (mutant, no re-check): exit 12, NoReleaseAfterRevoke is
    violated.
  - `RevocationRaceNoSeq.cfg` (mutant, `SeqGate = FALSE`): exit 12, LatestWins is violated
    (the replay of an older determination).
  - `RevocationRaceReach.cfg`: exit 12, NeverReleases is violated, so the model does release.

Round 0 evidence (9baad81): 354 tests across dos-core, dos-authority, dos-kernel, dos-pep,
exit 0; 20 hand-written mutants, all killed (below).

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
- An operator who cuts the tail of the local revocation file is detected only against the
  audit log or a replica, not from the file alone (E-A3).
- There is no mutant for the `hash` comparison in `replay`, because removing it is
  equivalent: `Entry::parse` recomputes the hash from the bytes, and `prev` and the
  acceptance time are checked first. The comparison is kept as defence in depth.
- cargo-mutants on the round-1 functions (`RevocationLog::{attest, accept, replay, rotate,
  ...}`, `Entry::parse`, `Sigs::verify`, `SignedRotation::verify`, `ingest`, `mark_synced`)
  was NOT completed. 39 mutants were selected; the first run was killed during the
  baseline, and before the retry `cargo-mutants.exe` vanished from `~\.cargo\bin` and
  `cargo.exe`/`rustc.exe` vanished from the 1.97.0-gnu toolchain (likely antivirus
  quarantine or another agent; not touched here). No caught/missed numbers exist for this
  round.
- `spec/INVARIANT_MAP.md` rows U-REVOKE-CASCADE and U-REVOKE-FRESH were edited and the
  statement of `revocation_future_only` changed: both wait for the owner (ESCALATION E-A7).
- No new bug-hunter or verifier round has run on the fixes yet.
