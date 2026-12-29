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
- Review round 2 (findings on 9b87254), all fixed locally. Reviewer tests committed
  unchanged (rustfmt only) in ea75b7b; fixes in 1b43f1c; Lean in 5ac6f2b.
  - RV2-1 (S2): `RevocationLog::attest_at` refuses a determination whose `at_ms` exceeds
    the trusted time plus `MAX_DETERMINATION_SKEW_MS` (5 minutes, E13.3), as
    `determination_in_future`. The sequence is not advanced. The registry audits the
    refusal (`revocation_refused`) and poisons itself if that audit fails. Entries are
    stamped with the trusted time, so the log time never creeps ahead of the clock.
    Recovery is an owner-signed sequence reset (owner decision, E-A6, 2026-12-17); it is
    follow-up work, not built.
  - RV2-2 (S3): the first determination needs `at_ms > 0`, as the Lean `step`.
  - RV2-3, RV2-4 (S2): `observe_now` ignores readings outside `0..=2^53-1` ms, as
    `Minter::clock`.
  - Suspicions: the registry's `revoke_holder` and `revoke_anchor` are judged at the
    trusted clock (the caller's `now` is raised to the high-water mark, and an
    out-of-range one is ignored). `revoke_anchor` also needs the signer to be trusted by
    the registry's own anchor keys. `mark_synced` clamps are coalesced (the first is
    audited, the run is counted and summarized), and a failed audit poisons. The Lean doc
    of `disqualified_no_allow_after_bound_seq` now says what it proves (a state result),
    and the real `Allow` statement is proved (`disqualified_no_allow_after_bound_gated`,
    `replayed_history_no_allow_after_bound`). `revocation_irrevocable` is named as trivial.
  - API changes: `RevocationLog::accept` takes `Option<i64>`, and with no clock it refuses
    holder and anchor records; new `attest_at`, `attest_current_at`,
    `RevocationRegistry::sync_clamps`, `AuthorityError::DeterminationInFuture`. Before any
    valid `observe_now`, `ingest` refuses holder and anchor records (it used time 0).

- Review round 3 (REJECT of 40f8f3c), fixed locally. Reviewer test
  `crates/dos-kernel/tests/rv3_clock.rs` committed unchanged (rustfmt only) in c082b5d;
  fixes and Lean in a77131a.
  - RV3-1 (S1): the registry never takes time from `at_ms`. A determination is bounded by
    the high-water clock, or by the host wall clock before any `observe_now`; with no clock
    at all it is refused (`store_unavailable`) and audited. The lead asked for strict
    refusal before `observe_now`; that would break existing tests, so it is E-A8.
  - RV3-2 (S2): the caller's `now` moves the clock only after its holder or anchor record
    verified and was accepted; a `now` more than 5 minutes ahead of the high-water mark plus
    monotonic elapsed time (wall clock before any reading) is refused (E13.3).
  - Lean: the clocked gate `stepB` is now tied to `Allow` (`runB`,
    `disqualified_no_allow_after_bound_clocked`, `runB_bounded`, `never_immune_no_allow`).
    It is tied to the Rust gate by reading only, not by a mechanical refinement.

- Review round 4 (RV4-1, S1), fixed locally. Red-team test
  `crates/dos-kernel/tests/rv4_ratchet.rs` committed unchanged in cca15c4 (sha256
  74b51f6f...3c96, identical to rt4A 2fcb6c5); the round-3 mutant-survivor test
  `revocation_r3.rs` in f83f315; fix, tests and Lean in b9480af.
  - Finding: `revoke_holder`/`revoke_anchor` raised the clock on any `Ok`, including
    `AlreadyInEffect`, and the E13.3 bound was relative to that mark. 120 replays of one
    valid revocation walked the clock about 10 h ahead; `attest` then took a far-future
    `at_ms`.
  - Fix, part 1: `raise` only after `Accepted::Appended`.
  - Fix, part 2 (absolute anchor): `judge_time` refuses a `now` past
    `min(high-water + monotonic elapsed, host wall clock) + 5 min`. No sequence of accepted
    calls, distinct or replayed, can move the clock past wall + 5 min (E-A8, E-B9). An
    unreadable wall clock refuses (`store_unavailable`), audited as `revocation_refused`;
    a failed audit poisons. A `cfg(test)`-only seam fixes the wall clock and elapsed time
    for the unit tests; production has no test path.
  - New tests: `tests/revocation_r4.rs` (120 distinct revocations cannot walk past wall +
    skew, with and without `observe_now`; an `AlreadyInEffect` replay does not move the
    mark; an appended one does) and six unit tests in `revocation.rs` (exact `>` boundary
    of the wall bound and of the relative bound, the lower bound wins, unreadable wall clock
    refuses and audits, poisons on a failed audit, refuses with no sink).
  - Lean (`formal/core-v2/Revocation.lean`): `raiseR`/`runR` model the clock rule;
    `raiseR_replay_noop`, `raiseR_le`, `runR_bounded` (the mark stays within `W + skew`
    for any tick sequence whose wall readings are at most `W`, which is the hypothesis
    `runB_bounded` needs) and `witness_relative_walks` (the relative-only rule walks).
    Tied to Rust by reading only. A cargo-mutants survivor (`<` to `<=` in `raise`) is
    killed by `tests/revocation_r4_mutants.rs` (e6aed3c).

## Evidence

Review round 4 (2026-12-22), toolchain 1.96.0-gnu, target `D:\dos-target-shared\revocation`:

- Before the fix (f83f315): `test -p dos-kernel --test rv4_ratchet` exit 101 ("determination
  10h ahead accepted after walking the clock: Ok(Appended(2))"); `--test revocation_r4`
  exit 101, 3 of 4 failed (the two walks and the replay test).
- After (b9480af): `cargo +1.96.0-x86_64-pc-windows-gnu test -p dos-kernel -p dos-authority
  --no-fail-fast` exit 0, 229 passed, 0 failed (sum of the 24 `test result` lines);
  `clippy -p dos-kernel -p dos-authority --all-targets -- -D warnings` exit 0;
  `fmt --all -- --check` exit 0; `lean +leanprover/lean4:v4.37.0 Revocation.lean` exit 0,
  no warnings, no `sorryAx` in any `#print axioms`.
- Revert check: `revocation.rs` from f83f315 with the tests of b9480af: `test -p dos-kernel
  --test rv4_ratchet --test revocation_r4 --no-fail-fast` exit 101 (rv4 1 of 1, r4 3 of 4
  failed); restored with `git checkout HEAD`, `git status` clean.
- cargo-mutants 27.1.0 (`D:\dos-tools\cargo-mutants\cm2.exe`, `--in-place`,
  `RUSTUP_TOOLCHAIN=1.96.0-x86_64-pc-windows-gnu`; the first attempt without it picked the
  MSVC toolchain and failed the baseline) on `judge_time`, `refuse_without_wall_clock`,
  `raise`, `monotonic_clock`, `revoke_holder`, `revoke_anchor`, `wall_clock`,
  `read_wall_clock`, `elapsed_ms`, `read_elapsed_ms`, tests `--lib` and the 7 revocation
  test targets: 35 mutants, 27 caught, 1 missed, 7 unviable, exit 2. The missed one
  (`replace < with <= in raise`) is killed by `revocation_r4_mutants.rs`: exit 101 with the
  mutant applied by hand, exit 0 on e6aed3c. The `>` to `>=` mutant in `judge_time` (the
  round-3 survivor) is caught.

Review round 3 (2026-12-22), toolchain 1.96.0-gnu (1.97.0-gnu is broken), target
`D:\dos-target-shared\revocation`:

- Before the fix (source of c082b5d, new tests in place): `test -p dos-kernel --no-fail-fast
  --test rv3_clock --test revocation_r2` exit 101; rv3_clock 2 of 2 failed, revocation_r2
  3 of 14 failed (the three new round-3 tests).
- After: `cargo +1.96.0-x86_64-pc-windows-gnu test -p dos-kernel --offline --no-fail-fast`
  exit 0 (kernel 9, minter 4, revocation 19, revocation_r2 14, rv2_clock 2, rv3_clock 2,
  rv_rev_findings 2). These counts are from the run just before a clippy-only change (an
  `if` collapsed in `raise`); the run after it, with `CARGO_BUILD_JOBS=1` because the
  previous attempt hit os error 1455, exited 0 but its counts were not captured.
- `test -p dos-authority --offline --no-fail-fast`: exit 0 (unchanged crate).
- `clippy --all-targets -- -D warnings`: dos-kernel exit 0, dos-authority exit 0.
  `fmt --all -- --check`: exit 0.
- Lean: `C:\Users\admin\.elan\toolchains\leanprover--lean4---v4.37.0\bin\lean.exe
  Revocation.lean` exit 0 (the `lean` shim tried to download 4.37.1 and hung, so the pinned
  binary was used). 43 theorems, 33 `#print axioms`, every set within propext,
  Classical.choice, Quot.sound; sorryAx 0; no sorry, admit, native_decide or axiom.
- TLA+: not re-run; the model did not change.
- cargo-mutants 27.1.0 (the copy at `D:\dos-tools\cargo-mutants\bin`), `--in-place`,
  1.96.0-gnu, on the round-3 kernel functions: the run stopped with exit 3000 after 25
  mutants (7 caught, 3 missed, 2 timeouts, 13 unviable) and left one mutant in the source,
  which was restored with `git checkout`. Missed: `judge_time` `>` to `>=` (the exact
  E13.3 boundary; it moves with elapsed monotonic time, so it is not tested exactly), and
  `raise` `<` to `>` and to `<=` (no test depended on the elapsed time). A new test
  `crates/dos-kernel/tests/revocation_r3.rs` targets the `raise` survivors, but it has NOT
  been run: the 1.96.0-gnu toolchain then lost `rustc.exe` too (1.97.0-gnu has neither
  `cargo.exe` nor `rustc.exe`; only the msvc toolchain is intact, and there is no MSVC
  linker). The functions after `raise` (`monotonic_clock`, `bound_clock`,
  `revoke_holder`, `revoke_anchor`, `attest`, `ingest`, `observe_now`, `attest_with`,
  `wall_clock`) were not reached.

Review round 2:

Review round 2 (2026-12-16), same target dir, one crate at a time:

- Before the fixes (reviewer tests plus the new tests, at ea75b7b): `test -p dos-authority
  --test rv2_seq_poison` exit 101 (RV2-1 and RV2-2 failed, control passed);
  `test -p dos-kernel --no-fail-fast --test rv2_clock --test revocation_r2` exit 101
  (rv2_clock 2 of 2 failed; revocation_r2 8 of 9 failed, the restart-replay regression
  guard passed).
- `cargo +1.97.0-x86_64-pc-windows-gnu test -p dos-authority --offline --no-fail-fast`:
  exit 0. attenuation 16, chain 34, owner_domain 18, pdp 24, props 6, redteam 31,
  revocation 28, revocation_r2 3, rv2_seq_poison 3, rv_rev_findings 2; 0 failed.
- `cargo +1.97.0-x86_64-pc-windows-gnu test -p dos-kernel --offline --no-fail-fast`:
  exit 0. kernel 9, minter 4, revocation 19, revocation_r2 9, rv2_clock 2,
  rv_rev_findings 2; 0 failed. After the mutant-killer tests were added,
  `cargo +1.96.0-x86_64-pc-windows-gnu test -p dos-kernel --offline --no-fail-fast`: exit 0,
  revocation_r2 11, the other targets unchanged (on 2026-12-17 the 1.97.0-gnu toolchain had
  lost `cargo.exe` and `rustc.exe` again, so the last runs used 1.96.0-gnu; dos-authority
  also passes on 1.96.0, exit 0, with the same counts).
- `cargo +1.96.0-x86_64-pc-windows-gnu clippy -p dos-authority --all-targets --offline -- -D warnings`:
  exit 0; the same for `-p dos-kernel`: exit 0.
- `cargo +1.96.0-x86_64-pc-windows-gnu fmt --all -- --check`: exit 0.
- `lean formal/core-v2/Revocation.lean` (Lean 4.37.0): exit 0. 37 theorem declarations,
  29 `#print axioms`, every set a subset of propext, Classical.choice, Quot.sound; no
  sorryAx in the output, no sorry, admit, native_decide or axiom in the file.
- TLA+: not re-run; the model did not change.
- cargo-mutants 27.1.0 (installed in a throwaway HOME to `D:\dos-tools\cargo-mutants`;
  the installed exe was then quarantined, so a copy was run), `--in-place`, 1.96.0-gnu, on
  the changed functions of `log.rs` and `kernel/src/revocation.rs` (`attest_at`,
  `trusted_time`, `raise_time`, `valid_time`, `accept`, `judge_time`, `trusted`,
  `revoke_holder`, `revoke_anchor`, `attest`, `ingest`, `observe_now`, `mark_synced`,
  `audit_refusal`, `audit_clamp_run`, `sync_clamps`): 53 mutants, 35 caught, 4 missed,
  14 unviable (exit 2). Missed: the `ingest` audit context arm, two `run > 1` guards in
  `mark_synced`, and `sync_clamps -> 0`. Two tests were added for them; the rerun on
  `ingest|mark_synced|sync_clamps` gave 14 mutants, 12 caught, 0 missed, 2 unviable (exit 0).
- dos-pep and dos-core: not re-run; no other crate uses the changed API (grep).

Review round 1:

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
- cargo-mutants on the round-1-only functions (`RevocationLog::{attest, accept, replay, rotate,
  ...}`, `Entry::parse`, `Sigs::verify`, `SignedRotation::verify`, `ingest`, `mark_synced`)
  was NOT completed. 39 mutants were selected; the first run was killed during the
  baseline, and before the retry `cargo-mutants.exe` vanished from `~\.cargo\bin` and
  `cargo.exe`/`rustc.exe` vanished from the 1.97.0-gnu toolchain (likely antivirus
  quarantine or another agent; not touched here). No caught/missed numbers exist for this
  round.
- The owner-signed sequence reset (E-A6, decided 2026-12-17) is not implemented: it needs a
  new record kind, an owner key in the log and registry, an audit entry and tests.
- E-A7 is approved (2026-12-17): the INVARIANT_MAP edits to U-REVOKE-CASCADE and
  U-REVOKE-FRESH and the stronger `revocation_future_only` stay.
- No new bug-hunter or verifier round has run on the fixes yet (round 4 included).
- Round 4: `observe_now` is not capped by the wall clock (it is the deployment's trusted
  clock by contract); a `now` past wall + 5 min is refused even when the mark is ahead of
  the wall clock. Consent's side of the shared rule (E-B9) is not touched here. See the
  RV4-1 entry in ESCALATION.md.
- cargo-mutants was not re-run as a whole after e6aed3c; the one survivor was checked by
  hand.

## Merge of rust/integrate (2026-12-29; #17 trusted path, #39, #42 durable clock, #48 F1)

Conflicts and how they were resolved (both behaviours kept):
- `crates/dos-kernel/src/lib.rs`: `decide_bound` (this branch) and `decide_in_context`
  (#17) became wrappers of one signing path `Kernel::decide_full(.., hints, bound)`, which
  signs `capability_ids`/`principals` (with `bound`) and `context_digest` (with hints).
  `decide` = `decide_full(.., &[], None)`; the bytes of every existing caller are unchanged.
- `crates/dos-kernel/src/minter.rs` (semantic, auto-merged): `mint_with_chain` now calls
  `decide_full(.., hints, Some(&bound))`, so a chain-minted decision is bound to the hints
  like a `mint` decision (else the trusted path, which executes with hints, would refuse it
  as `context_mismatch`; and a chain decision could be replayed under other hints).
- `crates/dos-pep/src/code.rs`: both `Disqualified` and `ContextMismatch` kept.
- `crates/dos-pep/src/lib.rs`: order is #42's fallible durable clock first (refusing with
  `req.now_unix_ms`), then the revocation epoch read (`epoch_before`, still before row 21),
  then the context digest, then `check::run(.., now, ctx)`. The post-spend epoch re-check
  now asks at `max(now, mark returned by the spend)` instead of `now`, so it never asks at
  a time below the raised-mark re-check #42 added.
- `formal/theorem-floors.txt`: #40/#48's Lean gate needs every `formal/**/*.lean` listed;
  `formal/core-v2/Revocation.lean 47` added (47 = `theorem`/`lemma` lines; CI's Lean count
  is authoritative).
- ESCALATION.md append-only (integrate prefix, then this branch; no id clash; merge note
  at the end). docs/PROJECT.md: #17's round-2 text, then this branch's bullet.

Added after the merge: `TrustedPath::with_revocations` (gateway; default still
`NoRevocationStore`) and tests `crates/dos-gateway/tests/tp_revocation.rs` (revoked token,
revocation landing after row 21, unavailable source, stale kernel epoch, durable-clock time
of every revocation question, and the post-spend re-check at the raised mark) and
`crates/dos-kernel/tests/chain_context.rs` (chain decisions sign the hints; PEP refuses
other hints and a revoked link).

Evidence: local `cargo test -p dos-kernel --no-fail-fast` ran before the local-build stop:
every target passed except `chain_context` (test double lacked `any_disqualified`, fixed);
the rerun `cargo test -p dos-kernel --test chain_context` passed 2/2, exit 0. dos-pep,
dos-gateway, dos-authority tests and clippy were not run locally (disk full, lead order):
they run in GitHub Actions on PR #38.
