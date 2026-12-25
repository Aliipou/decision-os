# Gap ledger: Decision OS + Sluicegate (one stack)

Snapshot: 2026-12-15. Sluicegate is the kernel and Decision OS is the product. This file
lists every open gap in one table per source, so that nothing is dropped. No gap is descoped
here: a gap leaves this ledger only when its closing evidence exists on a merged branch.

## How to read it

Refs at the time of the snapshot: decision-os `main` 8ad9ead, `rust/integrate` 7c82417
(last commit 2026-11-29; no PR after #5 has been merged into it), sluicegate `main` c731f31
(2026-11-15).

**State** (the first word of the column is the category):

- `DONE-merged`: the code, test or vector is on `rust/integrate` or `main`, and I checked
  that the named test or file exists there (`git grep` on the ref). Work that is only on
  `rust/integrate` is **not on `main`** until PR #2 merges.
- `in PR #N`: the work is on an open, unmerged PR. Decision-os PRs unless marked `SG #N`
  (sluicegate) or `DM #N` (decision-os-min, the frozen Python oracle repo).
- `WIP`: the work is on a pushed branch with no PR (often a "WIP snapshot from stopped
  agents", which nobody has reviewed), or only in a local worktree.
- `not started`: no code, test or record exists. "(owner)" means only Ali can do it, either
  as a decision or as an action outside the repo.

**Wave**:

- `W1`: merge-chain unblockers. Nothing else can merge until these are done.
- `W2`: review and finish existing PRs and WIP branches. This covers red-team rounds,
  verifier rounds and CI fixes.
- `W3`: missing product and kernel work.
- `W4`: theory families (Formal Core v2, TD, TF, and the judge workstreams).

**Sources**:

| Key | Source |
|---|---|
| DOC | Claude Doc "Decision OS: full task list to a civilizational infrastructure" (rev 7, status of 14 Dec), sections A-O |
| TG | `design/theory-gap.md` on `design/theory-gap` (PR #9) |
| ESC | `ESCALATION.md` on `rust/integrate` and on every open PR branch (diffed per branch) |
| KG | `spec/KNOWN_GAPS.md` with the closure column from PR #21 (`task/d1-gaps`) |
| INV | `docs/BRANCH_INVENTORY.md` (PR #22) |
| TF0 | `docs/TF0_PROTOTYPE_MAP.md` (PR #20) |
| PROJ | `docs/PROJECT.md` on `rust/integrate` |
| TP | `design/trusted-path.md` (PR #8), section 7 owner decisions E17-E32 |
| CV2 | `spec/formal-core-v2.md` (PR #14) |
| SG | sluicegate repo, its open PRs, the private lab `sg-rust-verif-lab`, and its gap tests |
| JS | `theory-read/JUDGE-SYNTHESIS.md` (2026-12-15, eight judge reports, about 290 findings; local, not committed) |

Duplicates were merged into one row, and the row keeps every source ID: theory-gap D1-D14
are TD1-TD14, C1-C8 are T1-T8, F1-F12 are TF1-TF12, and Q1-Q8 and B1-B5 map to TQ rows.
Theory-gap code-critique items E1-E6 are named `TG-E1`..`TG-E6`, so that they do not clash
with ESCALATION E1-E6. The trusted-path decisions E17-E32 are named `TP-E17`..`TP-E32`,
because six branches also use the number E17 for different escalations (see `ESC-NUM`).

## 1. Merge chain and repository control (W1)

| ID | Gap | Source | State | Closing evidence | Depends on | Wave |
|---|---|---|---|---|---|---|
| SUPPLY | Supply-chain job red on every PR: wasmtime 49.x has no fix for RUSTSEC-2026-0633..0648, RUSTSEC-2026-0620 (dalek) open in the workspace lock, serde_json < 1.0.157 | DOC status, KG SG-16, ESC E9 | in PR #4 (oracle bump to wasmtime 50.0.4, needs Rust 1.97, owner must confirm the version change) and PR #6 (root lock ignore with expiry and guard) | `cargo deny` and `cargo audit` green on main and on rust/integrate after #4 and #6 | owner OK on #4 | W1 |
| B1 / E9 | Fix the wasmtime advisory in the frozen oracle | DOC B1, ESC E9 | in PR #4 (decided 2026-12-14 in PR #24: bump; the version later moved from 49.0.6 to 50.0.4) | oracle-sluicegate supply-chain job green on main; `oracle-v1` tag moved by the owner | owner confirms 50.0.4 | W1 |
| C2 | Merge main into rust/integrate (2 behind), get PR #2 green, run a verifier round, merge to main | DOC C2, INV step 0 | WIP: local merge `D:\dos-wt\c2` 1bbc353, not pushed | PR #2 all checks green; verifier APPROVE file; merge commit on main | #4, #6 | W1 |
| E17-rustsec | Windows race in the oracle's `file_lock` padding write (EACCES when two gateways start) | ESC E17 on PR #6 | in PR #30 (oracle-change/e17-lock-padding, approved by the owner) | `test_audit_chain_holds_across_processes` green on windows-latest in 10 reruns; `approve <tree>` line once #27 lands | #27 (oracle approval by tree) | W1 |
| E17-e13.2 | `full-gate` in `protected.yml` does not install `cryptography`, so the oracle adapter fails; the stub-crypto workaround in the adapter must go afterwards | ESC E17 on PR #11 | not started (owner: protected kit file) | `protected.yml` installs `cryptography>=42`; stub removed from `adapter.py`; full-gate green on #11, #28, #29 | owner | W1 |
| E17-e13.3 | `dos-gate.ps1` passes an unknown clippy lint on 1.96.0, so the gate fails on any crate | ESC E17 on PR #11 | not started (owner: gate script lives outside the repo) | gate run log with clippy exit 0 on a clean crate | owner | W1 |
| E17-e13.1 | The definition-of-done gate refuses spec and test-helper edits that implement owner decisions (U-AUDIT rewording, `Pep::new` clock) | ESC E17 on PR #11 | not started (owner) | owner exception rule written into the gate, or a named list of approved edits; gate green on #11 | owner | W1 |
| C9 / E18 / E17-c9 | `rt_fail_one_approval_releases_one_call` is flaky (fixed 300 ms sleep; Windows rename race) | DOC C9, ESC E18, ESC E17 on PR #26 | in PR #26 (test-only edit, needs owner OK); store-side fix WIP on `fix/approval-race` | 50 consecutive full-binary runs green on windows-latest; owner OK recorded | owner OK | W1 |
| ESC-NUM | E17 is used for six different escalations (PRs #6, #11, #16, #18, #19, #26) and E17-E32 are also used by the trusted-path design | ESC (all branches) | not started | one numbering in ESCALATION.md after the merges, with a crosswalk; a docs test that fails on a duplicate `## E<n>` heading | the merges | W1 |
| A1 | Check that `sg-rust-verif-lab` is private | DOC A1 | not started (owner). Observed: `gh api repos/Aliipou/sg-rust-verif-lab` reports `private: true` on 2026-12-15 | an incognito visit returns 404, ticked by the owner | none | W1 |
| A2 / E1 / E7 opt 1 | A non-admin GitHub account for agents, so that the admin bypass is never needed and the tag ruleset binds agents | DOC A2, ESC E1, E7 | not started (owner) | agent token gets 403 on `gh pr merge --admin`, on protection delete and on an `oracle-v*` tag push (logged attempt) | owner | W1 |
| A3 / E1 opt 3 | `guard.py` refuses admin merge, protection deletion and ruleset edits | DOC A3, ESC E1 | in PR #27 (round 3; 330 kit tests; the review found 23 bypasses, which were fixed; a command-text guard cannot be complete) | kit tests green; a fresh bug-hunter round with 0 open S1; owner merge | A2 is the root fix | W1 |
| A4 / E2 | `.github/workflows/` code-owned | DOC A4, ESC E2 | in PR #27 (CODEOWNERS line added; freezing workflows in the guard list is still an open owner question) | CODEOWNERS on main; owner decision on the frozen list recorded | owner | W1 |
| A5 / E3 / E4 | `oracle-change/*` exemption broken; untracked kit files not seen | DOC A5, ESC E3, E4 | DONE-merged (main, PR #5: `GITHUB_HEAD_REF` and `ls-files --others` are in `scripts/check-protected.sh`). PR #27 removes the branch exemption entirely | already met; #27 adds approval by tree | none | W1 |
| A6 / E7 opt 2-3 | Freeze check fails closed when the oracle tag is missing; guard refuses tag pushes | DOC A6, ESC E7 | in PR #27 | kit test: tag missing or moved gives exit 1 | none | W1 |
| B-REC | Owner decisions of 2026-12-14 (E5, E6, E8-E12, E15, E16, E33, consent, T1-T8) recorded | DOC status, ESC on PR #24 | in PR #24 (base main) | merged; `tests/docs/test_owner_decisions.py` green | none | W1 |
| C1 | Branch inventory and merge order | DOC C1 | in PR #22 | merged; refreshed after each merge wave | none | W1 |
| D1 | KNOWN_GAPS status column reconciled with closure evidence | DOC D1 | in PR #21 (20 closed on rust/integrate, 7 open, 1 accepted) | merged; statuses re-pointed to main after PR #2 merges | C2 | W1 |
| TEST-EDITS | Owner OK for edits to existing tests and spec on PRs #10 (U-EXPIRY, U-CHAIN), #13 (API rename), #11 (U-AUDIT, test helper), #26 | ESC on those branches, INV | not started (owner) | OK recorded in ESCALATION; gate exception (E17-e13.1) | owner | W1 |

## 2. Owner decisions still open (ESCALATION)

Decided items are listed only where the implementation is still open.

| ID | Gap | Source | State | Closing evidence | Depends on | Wave |
|---|---|---|---|---|---|---|
| E5 / B2 | Cross-implementation verification. Decided: same verdict and fingerprint, each side verifies its own signatures | ESC E5, DOC B2 | in PR #24 (decision). RUST_REWRITE Phase 2 text not changed | owner edit of RUST_REWRITE.md (protected) | B-REC | W2 |
| E6 / B3 | Consent by policy, sovereignty flags dropped, per-session ceilings out of scope | ESC E6, DOC B3 | in PR #24 (decision). `spec/MODEL.md` and `spec/INVARIANT_MAP.md` not edited (INVARIANT_MAP line 38 still says "needs Ali") | spec edits approved by the code owner; CS-2 closed by an out-of-scope statement | B-REC | W2 |
| E6-vs-TP-E31 | Contradiction: E6.3 (decided) puts cumulative ceilings out of scope; TP-E31 recommends per-owner cumulative ceilings | ESC E6, TP E31 | not started (owner) | one recorded answer, and TP-E31 amended to match | owner | W2 |
| E8 | Executor drops non-strict client JSON (fail closed) | ESC E8 | DONE-merged (rust/integrate: `crates/dos-exec/tests/proxy.rs` duplicate-key and NaN cases) | met | none | W2 |
| E11 | Red-team findings RT-INSTALL-1..7 and RT-DEC-01..04 fixed as fail-closed divergences | ESC E11 | DONE-merged (rust/integrate: merge 5e13d1f, `redteam_install.rs`, RT-DEC fixes in `fix/decision`) | met | none | W2 |
| E12 | Six old install vectors encode the fixed behaviour | ESC E12 | DONE-merged (rust/integrate: supersession, 50c5f47, `status/supersede.md`). The owner has not confirmed the mechanism or sub-questions (a) and (b) (PR #24 leaves them open) | owner confirms supersession plus (a) and (b) in ESCALATION | owner | W2 |
| E10 / B5 / E-A1..A3 | External audit anchor, hard-link file identity, compat mode for migration only | ESC E10, DOC B5 | in PR #12 (round-2 red-team fixes R2-1 and R2-2 are on `wip/task-e10-audit-2026-12-15`). Remaining: no built-in TLS, only a mock transparency log, the remote store must refuse lower seqs | `h04`, `a02b`, `a03b`, `h07b`, `a04` green in CI; rt-e10 round 2 green; a real Rekor or WORM client test | #6 | W2 |
| E13 / B6 | U-AUDIT intent and outcome, fingerprint conformance area, bounded clock step | ESC E13, DOC B6 | in PR #11 (rt-e13 folded in). Residual: the first `now` is trusted; no real `MonotonicClock` implementation exists | `fingerprint` area 64 vectors green under both adapters; `clock_jump` tests; a real clock implementation in the trusted path | E17-e13.1..3 | W2 |
| E14 | Signed LIMIT lost against a live CONTAIN | ESC E14 | DONE-merged for the PEP (rust/integrate 9b92e58, `rt_fail_signed_limit_obligation_survives_live_contain`). The Lean gap is row F5 | met for code | none | W2 |
| E15 / B6 | `verify_chain` owned-only | ESC E15, DOC B6 | in PR #13 (decided). Kani harness not yet run in CI; no red-team or verifier round | compile_fail doctest, Lean `verifyOwned` theorems, Kani job green, verifier APPROVE | TEST-EDITS | W2 |
| E16 / B6 | Capability v2: `not_before_ms` and `remaining` depth | ESC E16, DOC B6 | in PR #10 (decided; needs a rebase on #13 and rt-e16 folded in, WIP on `review/rt-e16`) | 17 `authority` vectors; Lean `interval_narrows`, `depth_bounds_chain`; Kani harnesses run; verifier APPROVE | E15 merged first | W2 |
| E17-tighten | Legacy learned entries keyed `*` (any client) for a server and tool still grant every agent; whether the default profile becomes `strict` | ESC E17 on PR #19 | not started (owner); WIP of option (a) saved outside the repo; WIP snapshot `wip/task-decide-tighten-2026-12-15` | owner answer; superseding tests for the three pinned tests; vectors | owner | W2 |
| E17-broker | New signing domain `connector`; TLS licences (ISC, CDLA-Permissive-2.0); exact origins only | ESC E17 on PR #18 | not started (owner) | owner answer; `deny.toml` licence entries; domain cross-signature test | owner | W2 |
| E17-safety | Four divergences (readOnlyHint, self-protection, complete method gating, observe with an end); whether the pure functions and vectors change too | ESC E17 on PR #16 | not started (owner) | owner acceptance; `supersedes` vectors if the pure functions change | owner | W2 |
| E33 / B8 | Edit `wire.rs` and `e2e.rs` so that MCP defaults to the trusted path | ESC E33, DOC B8 | in PR #24 (decided). The flip is row C4 | see C4 | B-REC | W2 |
| E34 / TQ3 / TQ9 | Oracle as the reference for decision semantics; one kernel | ESC E34, DOC TQ3, TQ9 | in PR #23 (memo, undecided) | owner decision recorded; RUST_REWRITE ground rule 6 and Phase 4 edited by the owner | owner | W2 |
| E35 | No grant plus a missing proxy gives DENY (TD3.2 wins) | ESC E35 on PR #25 | in PR #25 (decided 2026-12-14 and implemented: `td3_no_grant_denied`, `td3_no_grant_sound`, `v_td3_no_grant_before_gap`) | PR #25 merged into #14, then into rust/integrate | #14 | W2 |
| E-SSE | Rust refuses an SSE stream with invalid UTF-8 that the oracle relays | ESC on PR #28 | in PR #28 (recommendation: keep the refusal; owner acceptance open) | owner acceptance; vector `chat-stream-invalid-utf8-refused` green | owner | W2 |
| E-EXEC | 21 executor vectors where the oracle PEP differs (8 run in the oracle, refused in Rust) | ESC on PR #29 | in PR #29 (owner acceptance open) | owner acceptance; 37 `executor` vectors green under both adapters | #28, E17-e13.2 | W2 |
| B7 / TP-E17 | Proceed with trusted-path PRs 2-13 before Phase 7 | TP E17, DOC B7 | not started (owner; agents took it as provisional on 2026-12-04) | decision in ESCALATION | owner | W2 |
| TP-E18 | Owner key custody (passphrase-wrapped file now, hardware token later) | TP E18 | not started (owner) | decision; `owner init` test in a throwaway HOME | owner | W3 |
| TP-E19 | New signing domain `constitution` | TP E19 | not started (owner) | decision; domain cross-signature test | owner | W3 |
| TP-E20 | Consent as signed records, required by policy, checked by the kernel | TP E20 | not started (owner; aligned with the E6.1 decision) | decision; row TF5 | owner | W3 |
| TP-E21 | Learned "always allow" entries not honoured until re-signed | TP E21 | not started (owner) | decision; `consent import` test | E17-tighten | W3 |
| TP-E22 | Observe mode removed from release builds; shadow mode instead | TP E22 | not started (owner). PR #16 adds observe with an end date | decision; release-build refusal test | owner | W3 |
| TP-E23 | `verify_chain` owned-only at PR 13 | TP E23 | umbrella: duplicate of E15 (decided; PR #13), not counted | see E15 | E15 | W2 |
| TP-E24 / U-SOVEREIGN | New invariant U-SOVEREIGN and its refusal code | TP E24, DOC B7 | not started (owner) | decision; INVARIANT_MAP row; Lean statement; test | owner | W4 |
| TP-E25 | U-AUDIT reading on the live path | TP E25 | in PR #11 (follows E13.1) | see E13 | E13 | W2 |
| TP-E26 | Unclear ownership is DEFER; an install with no owner defers every call | TP E26 | not started (owner) | decision; test that `owner init` is required | owner | W3 |
| TP-E27 | Default lifetimes (root 30 d, leaf 24 h, token 30 s, consent 90 d, kernel key 7 d) | TP E27 | not started (owner) | decision; constants plus tests | owner | W3 |
| TP-E28 | Scope of "every machine action" (client built-in tools bypass the gateway) | TP E28 | not started (owner) | README claim narrowed now; hook integration later (row H6) | owner | W3 |
| TP-E29 | Latency budget p50 10 ms, p99 50 ms | TP E29 | not started (owner) | decision; row H3 numbers | owner | W3 |
| TP-E30 | Stop and resume semantics | TP E30 | not started (owner) | decision; stop tests (TP PR 10) | owner | W3 |
| TP-E31 | Coalition bound: `remaining` counter plus per-owner ceilings | TP E31 | not started (owner; see E6-vs-TP-E31) | decision | owner | W3 |
| TP-E32 | Target process model: mode B (separate OS account) | TP E32 | not started (owner) | decision; row TQ8 | owner | W3 |
| B9 | A delegator of the actor may not consent for it | DOC B9 | in PR #24 (decided). Not enforced anywhere | a test where a delegator's consent is refused (with TF5) | TF5 | W3 |
| E36-E42 | Lead's provisional decisions from the judge synthesis: veto list, no trade-off and no defence, DEFER resolver, compass scope, closed-world scope, I8 reframed, amendment rule | JS | not started (owner). Not in ESCALATION.md; the synthesis is uncommitted | recorded as E36-E42 in ESCALATION.md; owner accepts or overrides each | owner | W4 |

## 3. Known gaps (spec/KNOWN_GAPS.md)

| ID | Gap | Source | State | Closing evidence | Depends on | Wave |
|---|---|---|---|---|---|---|
| SG-1 | Revocations taken from the request | KG, DOC D2 | DONE-merged (rust/integrate: `chain.rs` `sg1_revoked_leaf_middle_and_root_each_refuse`, `attacks.rs` `epoch_comes_from_trusted_source`) | on main after C2 | C2 | W1 |
| SG-2 | `proof_hash` not recomputed | KG, DOC D2 | DONE-merged (rust/integrate: `sg2_ids_are_computed_from_the_body`) | on main after C2 | C2 | W1 |
| SG-3 | Unkeyed binding hash | KG, DOC D2 | DONE-merged (rust/integrate: `decision_for_one_action_cannot_authorize_another`) | on main after C2 | C2 | W1 |
| SG-4 | No replay defence | KG, DOC D2 | DONE-merged (rust/integrate: `replay_through_a_second_pep_sharing_the_store`, `spend_race`) | on main after C2 | C2 | W1 |
| SG-5 | Intermediate expiry not checked | KG, DOC D2 | DONE-merged (rust/integrate: `sg5_expired_middle_link_refused`). Caveat: no test has an expired middle link under a live leaf; closure relies on `child_expiry_beyond_parent_refused` | on main after C2 | C2 | W1 |
| SG-6 | Parent DELEGATE right not required | KG, DOC D2 | DONE-merged (rust/integrate: `sg6_parent_without_delegate_right_refused`) | on main after C2 | C2 | W1 |
| SG-7 | Depth bound off by one | KG, DOC D2 | DONE-merged (rust/integrate: `sg7_chain_at_bound_passes_and_bound_plus_one_refused`) | on main after C2 | C2 | W1 |
| SG-8 | Non-strict Ed25519 verify | KG, DOC D2 | DONE-merged (rust/integrate: `every_sign_vector_passes`, small-order vectors, source policy gate) | on main after C2 | C2 | W1 |
| SG-9 | No domain separation | KG, DOC D3 | DONE-merged (rust/integrate: sign vectors with gap SG-9) | on main after C2 | C2 | W1 |
| SG-10 | Verification by re-signing | KG, DOC D3 | DONE-merged (rust/integrate: `verify-wrong-kid`, `decision_resigned_by_untrusted_key_is_refused`) | on main after C2 | C2 | W1 |
| SG-11 | Kani harnesses not run | KG, DOC D5 | DONE-merged (rust/integrate: `formal.yml` runs `cargo kani` on dos-core and dos-authority) | on main after C2 | C2 | W1 |
| SG-12 | Fuzz targets do not compile or run | KG, DOC D5 | DONE-merged (rust/integrate: `rust-strict.yml` fuzz smoke, 60 s per target) | on main after C2 | C2 | W1 |
| SG-13 | Extension exceptions logged instead of denied | KG, DOC D4 | DONE-merged (rust/integrate: `engine_error_refuses`). Caveat: no test injects a panicking evaluator into the PEP | a PEP-level panicking-evaluator test (add it in W2) | C2 | W2 |
| SG-14 | Two canonical forms | KG, DOC D3 | DONE-merged (rust/integrate: `jcs_vectors`, `spec/canon.md`) | on main after C2 | C2 | W1 |
| SG-15 / D7 | Trusted core over budget (dos-core plus dos-pep is 1,514 lines, budget 1,500); no CI line count | KG, DOC D7, PROJ 4.2, ESC E34 note | not started | a CI script that counts TCB lines against one stated budget and fails above it; the budget definition settled with TQ9 | TQ9 | W3 |
| SG-16 | Workspace ships a dependency with an open advisory | KG | in PR #6 (time-boxed ignore, not a fix) | `cargo deny` and `cargo audit` green with no ignore once upstream fixes ship, or the ignore expires and the guard forces a decision | SUPPLY | W1 |
| DM-1 | Refusal paths with no audit entry | KG, DOC D4 | DONE-merged (rust/integrate: `every_refusal_path_refuses_with_its_code_and_audits`, `audit_down_means_no_effect_and_token_stays_unspent`) | per-path vectors are CS-1 | C2 | W1 |
| DM-2 | Fingerprint is `json.dumps`, not JCS | KG, DOC D3 | DONE-merged (rust/integrate: `jcs_vectors` with gap DM-2) | on main after C2 | C2 | W1 |
| DM-3 | Non-canonical audit line | KG, DOC D3 | DONE-merged (rust/integrate: audit vector `non-canonical-line`) | on main after C2 | C2 | W1 |
| DM-4 | No `v` or `kid` in decisions | KG, DOC D3 | DONE-merged (rust/integrate: sign vectors `verify-ok-with-kid`; BadVersion and BadKid rows) | on main after C2 | C2 | W1 |
| DM-5 | No audit anchor by default | KG, DOC D4 | DONE-merged (rust/integrate: `tail_truncation_needs_anchor`, `h10_cli_without_anchor_flag_accepts_truncated_log`). Rollback of the log and the anchor together stays open as E-A1 (PR #12) | on main after C2; E10 | C2 | W1 |
| DM-6 | Unsigned token view | KG, DOC D4 | DONE-merged (rust/integrate: TokenMismatch and MissingToken rows, `spec/MODEL.md`) | on main after C2 | C2 | W1 |
| OR-1 | Oracles not hermetic (no lock files, `@stable`, `*-latest`) | KG, DOC D5 | not started | lock files and toolchain pins under `conformance/oracle-locks/`; a CI step that fails on drift | none | W3 |
| OR-2 | Gates pass on zero tests | KG, DOC D5 | not started (only `conformance/run.sh` refuses zero adapters) | every `cargo test`, kani and fuzz step asserts a non-zero count, with a negative test | none | W3 |
| OR-3 | Live HTTP `/v1/decide` probe dropped | KG, DOC D6 | not started | dos-cli service test: ALLOW and DENY plus an audit probe | trusted path (C4) | W3 |
| OR-4 | Imported build outputs in history | KG | accepted: no action (`.gitignore` covers new commits) | n/a | none | n/a |
| CS-1 | AE-10 does not reach the DM-1 paths | KG, DOC D6 | in PR #29 (37 `executor` vectors run against the oracle PEP) | executor area green under both adapters | #28, E-EXEC | W2 |
| CS-2 | Probe B1 (cumulative ceiling) unmeasured | KG, DOC D6 | not started. Decided out of scope (E6.3), but the spec does not say so | spec statement plus the manifest marking B1 out of scope | E6 | W2 |
| DOC-1 | Invariant numbering differs | KG | DONE-merged (rust/integrate: `spec/INVARIANT_MAP.md` "Crosswalk of old numbers") | met | none | n/a |
| DOC-2 | AE-1..AE-3 and AE-6..AE-9 undefined | KG | DONE-merged (main: defined in `oracle/contracts-spec/conformance/PROFILE.md`) | met | none | n/a |

## 4. Task list: one branch, one path (DOC C, D)

| ID | Gap | Source | State | Closing evidence | Depends on | Wave |
|---|---|---|---|---|---|---|
| C3 | Merge in order: 9 Dec fixes, owner-domain leftovers, trusted-path-1, broker, formal-core-v2, red-team branches | DOC C3, INV | not started (order in INV) | each PR merged on APPROVE with green gates | C2 | W2 |
| C4 / TQ1 / TG Q1 | Trusted path as the MCP default: no tool call reaches an upstream without a kernel-signed decision | DOC C4, TQ1, TG Q1 | in PR #17 (minter, persistent spent store, model proxy; default still `legacy`; rt-tp1 round 1 fixed) | flip in the same PR as E33; e2e test that every call has a decision digest in the log; one test per route | E33, #17 merged | W2 |
| C5 | Broker wired into the gateway with an e2e test, HTTPS, and audit of refusal code, effect kind and resource id | DOC C5 | in PR #18 (fs via cap-std and exact-origin HTTP, run only through the PEP; https refused). Gateway seam WIP on `task/broker-seam-wip` | e2e test through `mcp-proxy`; TLS test (after E17-broker); audit fields asserted | E17-broker | W2 |
| C6 | Owner anchor and capability chains on the live path; a revocation backend; consent records | DOC C6, TP PRs 2, 5, 6, 9 | not started | `owner init`, grant and renew tests (TP PR 5, 6); `SqliteRevocations` seen by a second process (TP PR 2); consent record tests (TP PR 9) | C4, TP-E18, TP-E20 | W3 |
| C7 | Remove the public route around the minter (`Kernel::decide`) | DOC C7 | not started | compile_fail test: no public path mints without the policy; the API diff | C4 | W3 |
| C8 | model-proxy: TLS upstream, concurrent requests, streaming without unsafe buffering, live-upstream test | DOC C8 | not started (the model proxy exists in PR #17 without these) | TLS test; concurrency test; streaming test with bounded memory; recorded live-upstream run | C4 | W3 |
| D2 | Authority and replay: SG-1..SG-8 | DOC D2 | umbrella, not counted: DONE-merged on rust/integrate (see section 3) | on main after C2 | C2 | W1 |
| D3 | Formats: SG-9, SG-10, SG-14, DM-2..DM-4 | DOC D3 | umbrella, not counted: DONE-merged on rust/integrate | on main after C2 | C2 | W1 |
| D4 | Audit and failure: SG-13, DM-1, DM-5, DM-6 | DOC D4 | umbrella, not counted: DONE-merged on rust/integrate (SG-13 caveat) | on main after C2 | C2 | W1 |
| D5 | Tooling: SG-11, SG-12, SG-15, SG-16, OR-1, OR-2 | DOC D5 | umbrella, not counted: SG-11 and SG-12 DONE-merged; SG-15, SG-16, OR-1 and OR-2 open (see their rows) | see rows | see rows | W3 |
| D6 | Conformance: CS-1, CS-2, OR-3, plus the executor, mcp, fingerprint, authority, attenuation and guardrails areas | DOC D6, PROJ 5 | partial: executor in PR #29, fingerprint in PR #11, authority in PR #10; mcp, attenuation and guardrails not started | one area per surface in the manifests, green under the Rust adapter and, where one exists, the oracle adapter | #10, #11, #29 | W3 |

## 5. Task list: attack, test, proofs (DOC E, F)

| ID | Gap | Source | State | Closing evidence | Depends on | Wave |
|---|---|---|---|---|---|---|
| E1t | Red-team rounds on store, exec, llm, ui, cli, broker and the trusted path | DOC E1t, PROJ 4.2 | partial: broker in PR #18 (rounds 1 and 2); trusted path in PR #17 (round 1); store, exec, llm, ui and cli not started | a `findings/<crate>.md` per crate, with repro tests kept as permanent tests | none | W3 |
| E2t | A verifier round for every crate | DOC E2t, PROJ 4.2 | not started (bug-hunter reviews ran on some PRs; no verifier APPROVE file exists for any crate) | a verifier APPROVE report per crate | E1t | W3 |
| E3t | More tests for dos-llm (9 tests for 1,908 lines) and dos-decision (0.18 test ratio) | DOC E3t, TG-E1 | not started | test counts in PROJECT.md; mutants killed (cargo-mutants report) | none | W3 |
| E4t.a | Fuzz targets build and run in CI | DOC E4t | DONE-merged (rust/integrate: `rust-strict.yml` fuzz smoke) | met | none | n/a |
| E4t.b | dos-pep fuzz targets and Kani harnesses | DOC E4t | in PR #7 (WIP snapshot on `wip/task-pep-formal-2026-12-15`) | Kani job green on dos-pep; fuzz smoke covers dos-pep targets | #6 | W2 |
| E5t.a | Run the dos-authority Kani harnesses | DOC E5t | DONE-merged (rust/integrate: the `formal.yml` kani job) | met | none | n/a |
| E5t.b | Keep the Kani output | DOC E5t | not started (output is not archived in the repo) | uploaded CI artifact or `status/kani-<date>.txt` with the run id | none | W3 |
| E6t.a | Cross-process double spend at the store | DOC E6t | DONE-merged (rust/integrate: `dos-store/tests/multiprocess.rs`, `durability.rs`) | met | none | n/a |
| E6t.b | Crash between spend and audit through the live gateway (real process kill), and cross-process double spend through the PEP and kernel | DOC E6t | not started (dos-pep `crash.rs` uses in-process fakes) | kill -9 test on the installed binary; the log shows intent with an unknown outcome and the token stays spent | C4 | W3 |
| E7t | Linux and macOS runs of the symlink and filesystem tests | DOC E7t | in PR #16 (its Unix-only permission test has never run); rust-strict runs 3 OS on rust/integrate | green 3-OS run of #16 and #18 with the Unix-only tests listed in the log | #16 | W2 |
| E8t | One independent human security review | DOC E8t | not started (owner; calendar time) | review report with no open critical issue | most of W3 | W3 |
| F1 | Threat model and end-to-end theorem: no attacker program causes an effect that no valid owner grant covers; statement frozen first | DOC F1 | not started | frozen statement file plus owner sign-off; the theorem in Lean | TQ4, TQ5 | W3 |
| F2 | Differential test of each Lean model against its Rust function | DOC F2 | not started in decision-os (sluicegate lab has `model_conformance.rs` for `validate_chain`) | a differential test per Lean model in CI | none | W3 |
| F3 | Refinement for covers and attenuation in dos-authority (Aeneas first, Verus if that fails) | DOC F3 | not started (sluicegate lab: Aeneas extraction only, no theorem) | Lean refinement theorem over the extracted code, checked in CI | TQ9 | W3 |
| F4 | Refinement for the chain walk, then the verdict lattice, then one-time spend | DOC F4 | not started | refinement theorems in CI | F3 | W3 |
| F5 / E14 Lean | Per-input obligations in the composition model | DOC F5, ESC E14 | in PR #7 (WIP snapshot on `wip/task-pep-formal-2026-12-15`) | a Lean theorem stating the per-input LIMIT obligation; a mutant that drops it fails | #6 | W2 |
| F6 | Model concurrency, revocation races and multi-agent delegation | DOC F6, JS WS-A | not started | TLA+ or Lean model with a revocation-race property, checked in CI | none | W3 |
| F7 | Canonical encoding and binding; Tamarin protocol analysis; stated crypto assumptions | DOC F7 | not started in decision-os; sluicegate T10 Tamarin pilot in SG #21 | Tamarin model of the decision, consent and audit domains, run in CI | SG #21 | W3 |
| F8 | Robust safety preservation for the composed system | DOC F8 | not started | proof (Iris or a Lean model) of robust safety for the composed system | F3, F4 | W3 |
| F9.a | Lean and Kani in CI with an axiom guard | DOC F9 | DONE-merged (rust/integrate: `formal.yml` checks standard axioms only) | met | none | n/a |
| F9.b | Retire or archive the old Iris, Verus and RefinedRust work on `dag.rs` | DOC F9 | not started | archive tag plus README pointer; nothing claimed from it | TQ9 | W3 |

## 6. Task list: product, adoption, research, governance (DOC H-K)

| ID | Gap | Source | State | Closing evidence | Depends on | Wave |
|---|---|---|---|---|---|---|
| H1 | dos-py binding with the old Python API | DOC H1 | not started | pytest run of the old API suite against the binding | C4 | W3 |
| H2 | Signed binaries for three systems, reproducible build, SBOM | DOC H2, JS J1-24 | not started | release workflow; two independent builds give the same hash; SBOM file; signature verification test | none | W3 |
| H3 | End-to-end latency and throughput benchmark committed to the repo | DOC H3, PROJ 4.1, TP-E29 | not started (crypto-only numbers; the benchmark program is not committed) | harness in the repo, run in CI, p50 and p99 in PROJECT.md | C4 | W3 |
| H4 | Install to first refused call in under five minutes on a clean machine | DOC H4 | not started | recorded run on a clean VM, with timing, for each OS | C4 | W3 |
| H5 | Operations: key generation, rotation, recovery, backup, upgrade, incident guide | DOC H5 | not started | docs plus tests for rotation and recovery in a throwaway HOME | TP-E18 | W3 |
| H6 | Nothing bypasses the gate: sandbox and egress rules for the governed agent | DOC H6, TG B4, TP-E28 | partial: self-protection only in PR #16; sandbox and egress not started | an agent process with no ambient network or filesystem access in CI (Linux first); a bypass attempt fails | TQ8 | W3 |
| H7 | One README and one docs tree; old repos archived with a pointer | DOC H7 | not started | README on main; archive notices on sluicegate, decision-os-min, FDK and the theory repos | TQ9 | W3 |
| I1 | Interview ten teams running agents with real side effects | DOC I1 | not started (owner) | written notes and the one shared problem | none | W3 |
| I2 | One external user in front of a real agent | DOC I2 | not started (owner) | user report | H4 | W3 |
| I3 | Three users for four weeks, with refused calls and complaints recorded | DOC I3 | not started (owner) | logs plus a complaint list | I2 | W3 |
| I4 | Stop rule: no outside adoption in six months means change the problem or the product | DOC I4 | not started (owner) | written rule with a date | none | W3 |
| J1 | Paper on the composition rule and the refinement proof | DOC J1 | not started (owner) | submission receipt | F3, F4 | W3 |
| J2 | PhD application on this topic | DOC J2 | not started (owner) | application sent | none | W3 |
| J3 | Publish the wire format, profile and conformance suite separately | DOC J3 | not started | separate repo or package with versioned vectors | D6 | W3 |
| J4 | Take the profile to the AuthZEN working group and the MCP community | DOC J4 | not started (owner) | meeting notes or a submitted draft | J3 | W3 |
| J5 | A second, independent implementation passes the vectors | DOC J5 | not started (owner; other people) | conformance report from the other implementation | J3 | W3 |
| K1 | One page: what is guaranteed, under which assumptions, and what is not; updated every release | DOC K1, TG 6c, JS WS-H | not started | `docs/CLAIMS.md` with a link to evidence per claim; a claim-check CI (like sluicegate `ci_doc_honesty.py` in SG #28) | none | W3 |
| K2 | Security policy and a private vulnerability channel | DOC K2 | not started (owner) | SECURITY.md on main; private advisories enabled | none | W3 |
| K3 | A second maintainer with real review rights | DOC K3 | not started (owner) | collaborator with review rights; one PR approved by them | A2 | W3 |
| K4 | Rules for how invariants and the spec may change, and who changes them | DOC K4, TD12 | not started (owner) | governance doc on main | TD12 | W3 |
| VISION | Definition of done for the vision: F1 proved down to Rust; an independent review clean; several organisations depend on it; a second implementation; survives three months without the owner | DOC "Definition of done" | not started | each listed condition with evidence | F1, E8t, I3, J5, K3 | W4 |
| DOC-G5 | The task doc says agents cannot shorten "G5", but section G has no tasks | DOC section O note | not started | task doc corrected, or G5 defined | owner | n/a |

## 7. Formal core repairs (DOC L = theory-gap D1-D14)

The done condition for every row is the one in the task doc: the rule is rewritten, it has a
Lean statement, and a test fails under the old rule. No TD row has a failing Rust test yet,
so none is done.

| ID | Gap | Source | State | Closing evidence | Depends on | Wave |
|---|---|---|---|---|---|---|
| TD1 / D1 | Missing facts never permit: closed world over grants, open world over violations | DOC TD1, TG D1 | in PR #14 (R2, R3, Lean `allow_has_positive_support`, `no_allow_from_empty_facts`); check script WIP on `task/td1-td2` | plus a Rust test that fails under NAF semantics (for example on `evaluate_closed` from PR #19) | #14 | W4 |
| TD2 / D2 | One definition each for permissible and self-modification | DOC TD2, TG D2 | in PR #14 (R5); WIP `task/td1-td2` | Lean uniqueness lemma plus a test | #14 | W4 |
| TD3 / D3 / TG 5 | Every decisive predicate has a checkable proxy or is removed; non-computable predicates give DEFER | DOC TD3, TG D3, TG section 5 | in PR #25 (`spec/core-v2-decisive.md`; 122 theorems; 23 of 23 mutants killed; E35 decided) | merged; Rust proxy tests | #14, E35 | W4 |
| TD4 / D4 | Obligations: keep contracts, restore, compensate, keep records, settle on exit | DOC TD4, TG D4 | in PR #14 (spec 4.11 only, not in Lean) | Lean statements; a commitments-ledger test | #14 | W4 |
| TD5 / D5 | Time: expiry, revocation at any moment, purpose end, order, succession | DOC TD5, TG D5 | in PR #14 (Lean `Active`, `purpose_achieved_never_grants`); succession is spec only | Lean succession rule; Rust tests (E16 covers intervals) | #14, E16 | W4 |
| TD6 / D6 | Joint owners, commons, organisations, acquisition, transfer, inheritance | DOC TD6, TG D6 | in PR #14 (titles and look-through as facts; lifecycle spec only) | Lean lifecycle rules; ownership registry tests (TF2) | #14 | W4 |
| TD7 / D7 | Earthly remedy layer: standing, restitution, liability, proof standard, proportionality | DOC TD7, TG D7 | in PR #14 (spec 4.11; `allow_routes_liability` only) | Lean rules; remedy-ledger tests (TF7) | owner (T2), #14 | W4 |
| TD8 / D8 / T8 | No trading one person's rights against another's; ranking only among permissible options | DOC TD8, TG D8 | in PR #25 (TD8.3 consent bound to the request fingerprint, `reqFp_inj`) | merged; a Rust test where the Compass cannot pick a violating option | #14 | W4 |
| TD9 / D9 | Nothing permissible means refuse, halt, escalate | DOC TD9, TG D9 | in PR #25 (typed halting); typed DEFER in Rust WIP on `task/constitution` | merged; gateway test for typed DEFER reasons | #14 | W4 |
| TD10 / D10 | Anti-coalition rule linked to participants (`participates(A,C)`) | DOC TD10, TG D10 | in PR #14 (spec 4.12 only; F12 not in Lean) | Lean rule plus vectors | #14 | W4 |
| TD11 / D11 | Machine rights scoped within owner scope; never block shutdown | DOC TD11, TG D11 | in PR #14 (spec 4.12 only) | Lean theorem: machine rights are within owner scope, and stop always works; a stop test (TP-E30) | #14 | W4 |
| TD12 / D12 | Rule change with frozen axioms and no self-approving verifier | DOC TD12, TG D12, JS E42 | in PR #14 (Lean `layer0_frozen`, `change_needs_layer_signer`); owner rule not decided | owner decision (E42); pinned axiom inventory in CI; negative vector: a change that adds an axiom is refused | owner | W4 |
| TD13 / D13 | Plural verifiers and an appeal path | DOC TD13, TG D13 | in PR #14 (spec 4.8 only) | Lean rule plus an appeal-record format and test | #14 | W4 |
| TD14 / D14 / TG Q7 | Who owns audit logs: encrypted to the owner, integrity still checkable, arbiter-only disclosure | DOC TD14, TG D14, TG Q7, JS WS-E | in PR #14 (spec 4.13 only); dos-audit writes plaintext | an owner-encrypted audit format plus a test that a third party gets no plaintext and verification still passes | owner | W4 |
| T1-T8 / C1-C8 | Contradictions in the theory (deception, confiscation, defensive force, servitude, majorities, silence, binding contracts, maximisation) | DOC L table, TG section 3 | in PR #24 (all decided on 2026-12-14 with the defaults); assumed by `spec/formal-core-v2.md` section 2 | PR #24 merged; each decision cited by a Core v2 rule and a vector | B-REC | W4 |

## 8. Rule families (DOC M = theory-gap F1-F12)

A family is done only when all five exist: a spec clause, a Datalog rule, a Lean statement,
conformance vectors, and enforcement on the live path. No family has live enforcement yet.

| ID | Gap | Source | State | Closing evidence | Depends on | Wave |
|---|---|---|---|---|---|---|
| TF0 | Map every family to existing prototypes (port, rewrite or drop; caller-flag dependency) | DOC TF0 | in PR #20 | merged | none | W2 |
| TF1 / F1 | Closed-world authority; every ALLOW carries its derivation | DOC TF1, TG F1, TG B1 | in PR #19 (`evaluate_closed` on the live gateway), PR #14 (Lean); derivation WIP on `spike/derivation` (`dos-derive`, no PR) | the five artefacts; a signed derivation on every ALLOW in the log | C4, TQ5 | W4 |
| TF2 / F2 | Ownership lifecycle: signed append-only registry, organisation look-through, succession, "ownership unclear" | DOC TF2, TG F2, JS WS-F | WIP `task/ownership` (`dos-ownership` crate snapshot, unreviewed); spec in PR #14 | the five artefacts; registry tests; "ownership unclear" gives DEFER on the live path | TP-E26 | W4 |
| TF3 / F3 | Joint ownership and commons: unanimity by default, k of n only where the owners agreed | DOC TF3, TG F3 | in PR #14 (Lean `ConsentsOK`, `coowner_never_grants`) | live enforcement, vectors and a Rust test | TF2, TF5 | W4 |
| TF4 / F4 | Delegation as a contract: scope, purpose, limits, duties, expiry, live revocation, no unlimited delegation | DOC TF4, TG F4 | in PR #10 (interval and depth) and PR #14 (Lean `Grant`, `Active`); purpose and duties not in the format | capability format with purpose and duties; live revocation (C6) | E16, C6 | W4 |
| TF5 / F5 | Consent as evidence: signed, bound to the action and to the exact text the human saw | DOC TF5, TG F5, TP-E20, JS WS-B | not started in Rust (Lean `ValidConsent` in PR #14; sluicegate `tcb/consent.rs` exists, but its `requires_consent` is caller-set) | consent records under `Domain::Consent`; a test that approval A cannot release call B; a rendering bound to the fingerprint | C6, TP-E20 | W4 |
| TF6 / F6 / TQ2 / TG Q2 | Third parties: signed connector manifests declare affected owners, and unknown means DEFER; judge owners and effects, not tool names | DOC TF6, TQ2, TG F6, TG Q2, JS WS-C | in PR #18 (signed connector manifests for fs and HTTP only); tool-name classification is still the live path | manifests for every connector; unknown effect gives DEFER on the live path; vectors | C5, E17-broker | W4 |
| TF7 / F7 | Remedies and liability: incident ledger, irreversibility classes, rollback hooks | DOC TF7, TG F7 | not started (spec 4.11 in PR #14) | ledger format plus tests; irreversible effects need prior consent (vector) | T2, TD7 | W4 |
| TF8 / F8 | Provenance: tag every instruction; untrusted text can never widen authority | DOC TF8, TG F8, JS WS-D | not started (Lean `Trusted` tag in PR #14) | provenance tags on the live path; a test where tool output cannot widen scope | C4 | W4 |
| TF9 / F9 | Owner sovereignty: warn the owner on owner-only resources, never restrict the owner | DOC TF9, TG F9 | not started (PR #14: learned denies give `rule_conflict` only) | a rule plus a test that the owner's own resource follows the owner's policy | TF6, U-SOVEREIGN | W4 |
| TF10 / F10 | Constitution and governance: layered, signed, versioned policy with a policy verifier | DOC TF10, TG F10, TP PR 18 | WIP `task/constitution` (37ae394; gate blocked only by the C9 flake; no PR) | PR opened; weakening update without acknowledgement refused; machine-signed update refused | C9, TP-E19 | W4 |
| TF11 / F11 | Dilemmas and commitments: typed DEFER reasons, halt and escalate, commitments ledger | DOC TF11, TG F11 | WIP `task/constitution` (typed DEFER); PR #25 (TD9 Lean); no commitments ledger | ledger plus conflict and bound tests | TD9 | W4 |
| TF12 / F12 | Agent to agent: signed handshake of owner and scope; per-agent isolation | DOC TF12, TG F12 | not started (spec only in PR #14) | handshake spec plus vectors (equal core hash proceeds, mismatch refuses) | TF1 | W4 |
| THEORY-XWALK | The roughly 170 principles (TG) and about 290 judge findings (JS) have no per-principle crosswalk to a family row, so a principle can be dropped silently | TG section 1, JS | not started | a committed table: principle id, family or TD row, status; a docs test that every id appears | JS committed | W4 |

## 9. Architecture changes (DOC N = theory-gap Q and B, code critique E1-E6)

| ID | Gap | Source | State | Closing evidence | Depends on | Wave |
|---|---|---|---|---|---|---|
| TQ3 / TG Q3 | Stop using the Python oracle as the reference for decision semantics | DOC TQ3, TG Q3 | in PR #23 (memo, E34 undecided) | owner decision; `policy` area downgraded once a spec-generated `decision` area exists | owner | W2 |
| TQ4 / TG Q4 | Formal Core v2 as stratified Datalog with a Lean model; vectors generated from it | DOC TQ4, TG Q4 | in PR #14 (draft; 38 theorems, plus #25 to 122); no vectors generated yet | a vector generator from the spec in CI; Rust differential test against it | E34 | W2 |
| TQ5 / TG B1 / TG Q5 | Prove a small derivation checker, not the whole engine | DOC TQ5, TG B1, Q5 | WIP `spike/derivation` (`dos-derive`, 2,044 lines with tests; no PR) | PR opened; checker under a line budget; refinement proof (Aeneas or RefinedRust) | TQ4 | W2 |
| TQ6 / TG B2 | Biscuit spike: adopt only if it covers TF1, TF4 and TF5 without forking | DOC TQ6, TG B2 | WIP `spike/biscuit` (`spikes/biscuit-fit`, unreviewed snapshot) | written verdict with the fit tests; decision recorded | none | W2 |
| TQ7 / TG B3 | Execute typed effects in the broker; sandbox other MCP servers | DOC TQ7, TG B3 | in PR #18 (fs and HTTP); sandboxing other servers not started | sandboxed MCP server test; the broker is the only effect path | C5, TQ8 | W3 |
| TQ8 / TG B5 / TG Q6 | Kernel, keys and logs under a separate OS account; until then claim "cooperative agent" only | DOC TQ8, TG B5, Q6, TP-E32 | not started (DM #8 T11 isolates the signer process in the frozen oracle only) | mode B service with ACL tests (agent user cannot read `kernel.key`); README claim wording | TP-E32 | W3 |
| TQ9 / TG Q8 | One kernel and one specification: sluicegate absorbs dos-authority, or the reverse | DOC TQ9, TG Q8 | in PR #23 (memo recommends option 2, conditional on the B1 and B2 spikes; undecided) | owner decision; the chosen kernel is the only one the product depends on | TQ5, TQ6 | W2 |
| TG-B4 | Object capabilities: agents hold only narrow, expiring, per-task capabilities | TG B4 | not started | agent holds no standing credential; per-task capabilities minted by the kernel (test) | C6, TQ8 | W3 |
| TG-E1 | Effort inverted: dos-authority, dos-pep and dos-store are not used by the shipped binary | TG 6b E1 | in PR #17 (the trusted path uses the PEP and the spent store). On rust/integrate, no product crate depends on dos-pep or dos-authority (checked) | `cargo tree` of dos-cli includes dos-pep and dos-authority, on main | C4 | W2 |
| TG-E2 | The live decision engine is mostly a port of Python's standard library (path, repr, fnmatch, TOML 1.0) | TG 6b E2 | not started | after TQ3 and TQ4, the live engine decides from Core v2 rules; the parity code is moved to the conformance adapter only | TQ3, TQ4 | W3 |
| TG-E3 | Path matcher is lexical (no symlink resolution) and reads the whole process environment (`std::env::vars()` in `dos-gateway/src/engine.rs:32`, checked) | TG 6b E3 | in PR #19 (HOME read once; undefined variable fails closed) and PR #18 (cap-std beneath-only for the fs connector); symlinks not resolved on the forwarding path | the fs effect runs only through the broker; an env-independent decision test | C5 | W3 |
| TG-E4 | dos-install (2,916 lines) mirrors the oracle's formatting byte for byte; highest data-corruption risk | TG 6b E4 | not started | smaller writer through each client's documented format with backup and round-trip verification; fuzzed round trip | TQ3 | W3 |
| TG-E5 | dos-llm (model-API gating) not in the shipped binary | TG 6b E5 | in PR #17 (`model-proxy` uses the trusted path) | dos-cli depends on dos-llm on main; e2e model-route test | C4 | W2 |
| TG-E6 | Conformance infrastructure tests the oracle, not the specification | TG 6b E6 | not started | spec-generated areas replace the oracle as reference for decision semantics | TQ3, TQ4 | W3 |
| TG-6c | Positioning: "a model may propose, never permit"; Decision OS is an authorization and execution layer, not a guardrail | TG 6c | in PR #25 for the model output (TD3: DENY under any model output); public statement not started | README and K1 statement; Lean theorem: model output never produces ALLOW | K1 | W3 |

## 10. Sluicegate (the kernel)

| ID | Gap | Source | State | Closing evidence | Depends on | Wave |
|---|---|---|---|---|---|---|
| SG-SUPPLY | Sluicegate supply chain red on every PR (wasmtime and serde_json advisories, RUSTSEC-2026-0620) | SG, INV finding 2 | in SG #29 (green) | SG #29 merged; supply chain green on sluicegate main | none | W1 |
| SGK-OPEN | Sluicegate `main` (c731f31) still carries SG-1..SG-14 in `authgate-kernel` (they are closed only in dos-authority). SG #28 pins SG-2, SG-5, SG-6 and SG-7 as passing `gap_*` tests | SG (`dag_gap_tests.rs` on SG #28), KG | not started on sluicegate main | after TQ9: either the fixes are ported to `authgate-kernel` with each `gap_*` test flipped, or the kernel is retired with a pointer | TQ9 | W3 |
| SGK-TIGHT | `validate_chain` expiry per link, the DELEGATE right of every parent, and the consent trust anchor (`RIGHT_CONSENT_GRANT`) implemented on the private lab | SG lab `ci/verification` | WIP (private `sg-rust-verif-lab` branch `ci/verification`; not in sluicegate) | ported as a sluicegate PR with Lean, Kani and differential evidence | TQ9 | W2 |
| SG #28 | Library tests in CI and entry-point claim check; local uncommitted `dag.rs`, `types.rs` and README edits on the D: clone | SG, INV 1c | in SG #28 (green except supply chain); local WIP not committed (duplicates `dag_gap_tests.rs`) | local WIP reviewed or dropped; merged after SG #29 | SG-SUPPLY | W1 |
| SG #25 | Ownership threat model: revocation, signed decisions, action derivation | SG, INV | in SG #25 (verifier said CHANGES: 5 items, tests on `review/verify-pr25`) | the 5 verifier tests green; verifier APPROVE | SG-SUPPLY | W2 |
| SG #26 | `can_act` respects claim scope | SG | in SG #26 | merged after #25 | SG #25 | W2 |
| SG-T1-T2 / SG #27 | Verification status fold; correct the Kani and open-gap overclaims in the README | SG T1, T2 | in SG #27 | merged after the T PRs; claim check (`ci_doc_honesty.py`) green | T PRs | W2 |
| SG-T3 / SG-8 | TCB `verify_strict` | SG T3 | in SG #18 (CI red: clippy and tests) | green CI; base of #22 | SG-SUPPLY | W2 |
| SG-T4 | Fiat-Crypto backend for curve25519-dalek | SG T4 | in SG #22 (stacked on #18) | merged after #18 | SG-T3 | W2 |
| SG-T5-T6 | Explicit `ed25519_euf_cma` axiom; signed chain implies abstract chain (model level) | SG T5, T6 | in SG #23 (stacked on #22) | merged; axiom guard lists the axiom | SG-T4 | W2 |
| SG-T7 | TLC at audit-log bound 3 | SG T7 | in SG #19 | merged | SG-SUPPLY | W2 |
| SG-T8 | TLA+ trace validation of the Rust gate (no refinement proof) | SG T8 | in SG #24 (stacked on #22) | merged | SG-T4 | W2 |
| SG-T9 | Verus pilot on a copy of the `dag.rs` logic | SG T9 | in SG #20 (models the old check set, before expiry, DELEGATE and the consent anchor) | merged; model updated to the new rules or labelled stale | SGK-TIGHT | W2 |
| SG-T10 | Tamarin pilot: delegation vs audit key reuse | SG T10 | in SG #21 | merged; feeds F7 | SG-SUPPLY | W2 |
| SG-T11 | Signing key isolated in a signer process | SG T11 | in DM #8 (frozen oracle repo) | owner decides: port to the Rust kernel (TQ8) or close | TQ8 | W3 |
| SG-R | Notes: robust safety shape (OCPL, Cerise) | SG | in SG #17 | merged | none | W2 |
| SG-IRIS-I1 | Iris model of the chain walk (machine-checked) | SG Iris track | WIP (private lab `iris/i1-model`, done there; not in sluicegate). Gap: the model is not the Rust source; it predates the new rules | ported or referenced from sluicegate with an honest scope note; model updated | SGK-TIGHT | W2 |
| SG-IRIS-I4 | RefinedRust proof of `validate_chain` | SG Iris track | WIP (lab `iris/i4-refinedrust`, `ci/refinedrust-real`); not proved | RefinedRust proof checks in CI | TQ9 | W3 |
| SG-IRIS-I6 | Outreach drafts for the Iris work | SG Iris track | not started | drafts written | SG-IRIS-I4 | W3 |
| SG-IRIS-OTHER | Iris track items I0, I2, I3 and I5: no definition found in any source read for this ledger | SG Iris track | not started (definitions not found) | owner restates them, then each gets a row | owner | W3 |
| SGK-KANI | Kani on the real `dag.rs` verified only on the second-account CI (alexanderthenth/sg-verification), not in sluicegate CI | SG lab | WIP (lab) | job in sluicegate CI (or decision-os `formal.yml` after TQ9) green | TQ9 | W3 |
| SGK-AENEAS | Aeneas refinement theorem for the chain walk | SG lab | not started (extraction only) | theorem checked in CI | F3 | W3 |
| SGK-MODELS | Rocq/Iris and Verus models predate the expiry, DELEGATE and consent-anchor rules | SG lab | not started | models updated or labelled as describing the old check set | SGK-TIGHT | W3 |
| SGK-GO | Go port did not build and dropped `trust_domain` fields | SG lab | WIP (fixed on lab `ci/verification`, go-port job green there; not in sluicegate) | ported PR, with the go-port job in sluicegate CI | TQ9 | W2 |
| SGK-PYREVOKE | Python revoke does not cascade | SG lab, decision-os-min | WIP (`fix/revoke-cascade` on decision-os-min, unmerged; the oracle is frozen) | owner decides: oracle change or close | owner | W3 |
| SG-HOUSE | Stale sluicegate PRs and branches: #5 (rebase), #12 and #3 (close), #9 and #10 (external contributor, owner reply), 24 stale branches | INV | not started | each PR closed or merged with a note; branches tagged and deleted | owner for #9 and #10 | W2 |
| DM-PRS | decision-os-min open PRs #4 (semantic_veto) and #10 (grant preimage test) on the frozen oracle | SG | not started | close with a note, or move the idea to the Rust stack | owner | W2 |

## 11. Judge workstreams (2026-12-15, JS)

These came after the task doc and the theory gap. They overlap with the TD and TF rows, but
add concrete requirements. They are listed so that none is lost; the JS file is not yet
committed.

| ID | Gap | Source | State | Closing evidence | Depends on | Wave |
|---|---|---|---|---|---|---|
| WS-A | Revocation: holder-only immediate revoke, epoch checked by PEP and minter, cascade on issuer disqualification, beats a minted-unspent token, fail closed when revocation state is stale | JS | not started (partly SG-1 on rust/integrate) | Lean: revoked means no ALLOW after the bound; TLA+ race model; minted-unspent race test | C6 | W3 |
| WS-B | Consent v2: deterministic approval text bound to the fingerprint, disclosure manifest, waivable or inalienable rights, capacity, model never principal, revocation future-only, duress channel | JS | not started | vectors, property tests, Lean consent lemmas | TF5 | W4 |
| WS-C | Veto, floor and effects: E36 veto reasons; reversibility class per effect; deterministic signed effect typing, unknown means DEFER | JS | not started (partly TF6) | decision vectors; Lean veto theorem; mutants | TF6, E36 | W4 |
| WS-D | No superuser: k-of-n minter key, no break-glass, operator cannot override owner objects, noninterference, aggregate caps across sessions, attested provenance | JS | not started | Lean or Kani noninterference; tests; threat-model entries | TQ8 | W4 |
| WS-E | Audit: write-ahead durable entry before effect release, payload hash-commit separated, owner-held replicas with selective disclosure, reversal appended never rewritten | JS | partial: DONE-merged part (intent before effect: dos-pep `crash.rs` on rust/integrate); the rest not started | crash and kill tests; vectors | TD14 | W3 |
| WS-F | Ownership registry: evidence-only title with provenance chain; disputed, joint and commons states; look-through to a living human; death lapses delegation; replicated and anchored | JS | not started (WIP `task/ownership`) | Lean registry model; tests; threat model | TF2 | W4 |
| WS-G | Amendment and federation: E42 gate (axiom inventory pin in CI), constitution-hash handshake, nested scopes only tighten, exit and portability, plural issuers | JS | not started | CI gate plus mutants; handshake vectors | TD12, TF12 | W4 |
| WS-H | Docs: assumptions register, deviations register D1-D5, claims wording ("contained", relative consistency, no "complete") | JS | not started | docs tests plus a claim check | K1 | W3 |

## 12. Branch and worktree hygiene

| ID | Gap | Source | State | Closing evidence | Depends on | Wave |
|---|---|---|---|---|---|---|
| HY-CLOSE | 15 decision-os branches fully contained in rust/integrate, plus merged ones, still exist | INV | not started | branches deleted after C2 | C2 | W2 |
| HY-WIP | WIP snapshots pushed on 2026-12-15 with no review: `review/p0-*`, `review/rt-conf`, `review/rt-sign`, `review/rt-verdict`, `review/rt-e10`, `review/rt-e16`, `task/pep`, `task/ownership`, `task/td1-td2`, `spike/biscuit`, `fix/approval-race`, `wip/*` | INV, branch list | WIP | each one folded into its PR, opened as a PR, or closed with a reason | none | W2 |
| HY-RT | Red-team branches not yet folded into their task PR: `review/rt-tp1` into #17, `review/rt-broker` into #18, `review/rt-safety` into #16, `review/rt-tighten` into #19 | INV step 6 | WIP | each repro test green inside its task PR | none | W2 |
| HY-STACK | PR #9 (this analysis) and PR #8 (trusted-path design) are drafts; PR #15 (definition of done) touches protected kit files | INV | in PR #8, #9, #15 | owner accepts and un-drafts; owner merges #15 | owner | W2 |

## Counts

Counted from the tables above (one row per gap ID).

<!-- counts are filled by the generator command below -->
