# Status: workstream D (no superuser)

Branch `ws/nosuper` (worktree `D:\dos-wt\nosuper`), local only, not pushed. Base:
`task/trusted-path-1` (PR #17, 33b9476) with `task/td3-td8-td9` (PR #25, c11c93c) merged in
(a39c70e; ESCALATION.md conflict resolved by keeping both appended blocks). Design:
`design/nosuper.md`; spec: `spec/nosuper.md`.

## Implemented

| Item | Code | Tests |
|---|---|---|
| (1) k-of-n minting, no break-glass | `dos-core/src/quorum.rs`, `dos-pep/src/quorum.rs` (+ `check::run_with` split, 4 new codes, cosigners in the intent entry), `dos-kernel/src/quorum.rs` | `dos-kernel/tests/nosuper_quorum.rs` (10, one a 64-case property test through the real PEP), `dos-core` unit `quorum::tests::rules` |
| (2) no operator override | `dos-authority/src/sovereign.rs`, consent/ownership issuer rules in `attest.rs` | `dos-authority/tests/nosuper.rs` |
| (3) owner-installed policy | `dos-decision/src/install.rs` | `dos-decision/tests/nosuper_install.rs` (6) |
| (4) noninterference | closed `FactKind`; Lean `evaluate_rename`, `equal_facts_equal_outcome`, `attributes_noninterfering` | Lean |
| (5) aggregate caps, no earned authority | `dos-kernel/src/budget.rs`, charged by each cosigner | `aggregate_cap_across_sessions_denies_at_the_call_that_crosses_it`, `ten_thousand_successes_never_earn_authority` |
| (6) attested provenance | `dos-authority/src/attest.rs` | `dos-authority/tests/nosuper.rs` (10 total, one property test) |
| (7) no covert channel | `dos-kernel/src/isolation.rs` | `dos-kernel/tests/nosuper_isolation.rs` (4) |

## Evidence (commands run on Windows, toolchain 1.97.0-gnu unless noted)

- `cargo test -p dos-core -p dos-pep -p dos-kernel -p dos-authority -p dos-decision --no-fail-fast`:
  42 test binaries, all `ok`, 0 failed (existing suites unchanged and green: pep attacks 10,
  crash 5, props 6, redteam_pep 12, refusals 6; kernel 9, minter 4; authority 129 existing;
  decision 33 existing). New: core unit 1, quorum 9 (+1 added later, run alone: ok),
  isolation 4, authority nosuper 10, install 5.
- `cargo +1.96.0-x86_64-pc-windows-gnu clippy` (1.97-gnu has no clippy) on the five crates,
  `--all-targets -- -D warnings`: exit 0. `cargo fmt --check` on the five crates: exit 0.
- Lean: `lean formal/core-v2/CoreV2.lean` exit 0; no `sorry`/`admit`/`native_decide` (case
  sensitive, as in CI); every theorem's `#print axioms` is a subset of `propext`,
  `Classical.choice`, `Quot.sound` (162 theorems in the file, 40 new in the D block).
- Kani: harness `dos-core` `quorum::kani_proofs::k_keys_span_two_parties` added; Kani does not
  run on Windows, so it was NOT run locally (CI job `formal` runs `cargo kani -p dos-core`).
- `scripts/gate-fast.sh` and `check-rust-policy.sh` were not run (bash scripts; the PowerShell
  environment here cannot run them).

## Mutants (hand-written, each applied, the named test run, then reverted)

| # | Mutation | Result |
|---|---|---|
| M1 | PEP accepts `k-1` signatures | killed: `one_compromised_key_yields_no_mint_and_no_execution`, `pep_accepts_iff_k_distinct_members_signed` |
| M2 | duplicate signer not refused | killed: `one_compromised_key_...` |
| M3 | non-member skipped, not refused | killed: `one_compromised_key_...` |
| M4 | a party may hold `k` keys | killed: `no_break_glass_in_the_set_or_the_coordinator` |
| M5 | `k = 1` allowed | killed: `no_break_glass_...` |
| M6 | cosigner does not compare action to proposal | killed: `a_lying_coordinator_gets_no_signature` |
| M7 | cosigner clock skew unchecked | killed: `a_lying_coordinator_...` |
| M8 | cosigner does not charge caps | killed: `aggregate_cap_across_sessions_...` |
| M9 | cap limit off by 30 | killed: `aggregate_cap_...` |
| M10 | missing measure counted as 0 | killed: `aggregate_cap_...` |
| M11 | sovereign root not compared to owner | killed: `operator_root_over_an_owners_object_is_refused`, `pdp_with_sovereignty_...` |
| M12 | consent attestable by anyone | killed: `consent_only_from_the_person_never_from_the_operator` |
| M13 | infrastructure issuer allowed | killed: `consent_only_...`, `ownership_only_from_the_registry_...` |
| M14 | gate ignores model-asserted facts | killed: `model_asserted_or_unattested_facts_defer`, `model_values_never_flip_the_gate` |
| M15 | install replay check `<=` weakened to `<` | **survived** the first run; test `a_record_with_an_already_used_seq_is_refused` added to kill it, but NOT run: the machine's C: drive fell to ~150 MB and rustc then failed to load the sysroot (`only metadata stub found for rlib dependency core`) for every build |
| M16 | policy digest unchecked | killed: `owner_signed_install_binds_the_exact_text_and_no_replay` |
| M17 | owner kid unchecked | killed: `operator_pushed_policy_is_refused`, `operator_cannot_revoke_or_freeze_...` |
| M18 | unauthorised cross-session read allowed | killed: 4 isolation tests |
| M19 | writes recorded before the read check | killed: `a_refused_call_records_nothing` |
| M20 | coordinator counts an unverified returned signature | killed: `a_faulty_cosigner_is_not_counted` (test added for it) |

19 of 20 killed and confirmed; M15's killing test needs one run.

## Not done (why)

- Gateway wiring of the quorum, the flow guard, the fact gate and the policy registry: ESCALATION
  ND2, ND4, ND6 (needs owner decisions on key custody and setup; the libraries are complete).
- Persistent caps and flow ledgers (ND6).
- Dedicated signing domains (ND1, spec change).
- Residual root authority of whoever configures the trust stores (ND5, acknowledged).
- Revocation: workstream A, not touched.
