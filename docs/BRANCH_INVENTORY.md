# Branch and PR inventory

Snapshot: 2026-12-14, about 12:20 UTC. Sources: GitHub GraphQL `ref.compare` (ahead/behind against
`main`), `statusCheckRollup` on each branch head (CI), `gh pr list`, and `git worktree list` /
`git status` in the local clones. Read-only: nothing was merged, rebased, committed or deleted to
produce this.

`main` heads at the time: decision-os `8ad9ead` (PR #5 merged 12:16 UTC today), sluicegate `c731f31`
(2026-11-15). Ahead/behind are commits relative to `main`. CI is the combined check state of the
branch head; "-" means no checks ran on that commit.

Recommendation words: **merge** (ready once review and gates pass, at its place in the order),
**rebase** (needs main or its base merged in, or needs a red-team commit plus its uncommitted fix
folded in, before it can merge), **close** (fully contained elsewhere, superseded, or stale; delete
the branch, or tag it first where noted).

## Cross-cutting findings

1. **Every decision-os task PR is stacked on `rust/integrate` (PR #2)**, which is 133 commits ahead
   of main and 2 behind (it lacks the PR #5 merge). PRs #6-#19 target `rust/integrate`, not main.
   Main only gets the work when #2 merges, so #2 is the last step of the order below.
2. **The one red check common to nearly every PR is "Supply chain - cargo-deny + audit".** It also
   fails on decision-os `main` itself (wasmtime advisories in the frozen oracle, E9). PR #4 fixes it
   on main; #6 (RUSTSEC-2026-0620 time-boxed ignore) fixes it on the stack. Every sluicegate PR to
   main fails the same check on recent runs, while sluicegate main last passed on 2026-11-15, so a
   new advisory landed after that. It needs its own fix PR in sluicegate.
3. **Seven red-team branches each carry one commit of failing tests** against a task PR. The task
   worktrees hold uncommitted fixes for several of them (see local worktrees). A task PR should not
   merge until its red-team commit is in it and green.
4. **15 old decision-os branches are fully contained in `rust/integrate` (ahead 0 against it)**, and
   7 sluicegate branches have 0 commits ahead of main or belong to closed or merged PRs. They are
   safe to delete.

## Recommended merge order

decision-os unless marked SG (sluicegate).

| Step | Item | Action |
|---|---|---|
| 0 | #4 `oracle-change/wasmtime-49.0.6` -> main | Merge (rebased today, ahead 3 / behind 0, only BLOCKED on review). Clears main's supply-chain check. Then merge main into `rust/integrate` (it is 2 behind). |
| 1a | `fix/fail-closed-lossy` (9 Dec, no PR) | Open PR -> `rust/integrate`, merge. 1 commit on integrate: fail closed on lossy stream text and an epoch-stuck verify-now time. |
| 1b | `infra/effect-mediation-ready` (9 Dec, no PR) | Stacked on 1a (+1 commit, PEP effect-mediation refusals). Open PR after 1a, merge. The D: clone has 11 uncommitted files on it; settle those first. |
| 1c | SG #28 `ci/tests-and-honesty` (9 Dec) | Merge after a sluicegate supply-chain fix (finding 2). The D: clone has 3 uncommitted TCB files on this branch (`dag.rs`, `types.rs`, README); settle those first. |
| 1d | #6 `fix/rustsec-2026-0620` | Merge into `rust/integrate`. Greens the supply-chain check for every stacked PR. |
| 2a | #13 `task/e15-owned` (owner-domain, E15) | Merge first of the owner-domain leftovers. Its CI is red on infra (Python 3.12, kani runner, docker, windows); re-run after 1d. Owner OK needed on the test and spec edits. |
| 2b | #10 `task/e16-aps` (E16) | Rebase on 2a (they conflict in dos-authority), fold in `review/rt-e16` (cc37627), merge. |
| 2c | local `task/owner-domain` (a56b067) | Nothing left to merge: the commit is already in `rust/integrate`. Delete the local branch and worktree after 2a. |
| 3 | #17 `task/trusted-path-1` | Rebase: fold in `review/rt-tp1` (37d51c3) and commit the 10-file fix WIP in `dos-wt/trusted-path-impl`; windows test red. Then merge. |
| 4 | #18 `task/broker` | Rebase: fold in `review/rt-broker` (ff93b2a) and the 3-file WIP in `dos-wt/broker`. Then merge. `task/broker-seam-wip` (+1 WIP commit on integrate) follows as its own PR. |
| 5 | #14 `design/formal-core-v2` (draft) | Merge (only supply-chain red). `spike/derivation` (+1 on integrate, proof-carrying decisions) follows as a draft PR. |
| 6 | Red-team branches | Merge each into its task PR, then merge that PR: `review/rt-safety` -> #16, `review/rt-tighten` -> #19 (+12-file WIP in `dos-wt/decide-tighten`), `review/rt-e10` -> #12 (rebase, 2 behind). `review/rt-e13` is already in #11: close. |
| 7 | Rest of the stack | #11 E13, #12 E10, #7 pep-formal, #16 safety, #19 decide-tighten, #8 and #9 (design docs, draft), #15 definition-of-done (protected-paths: owner admin merge). |
| 8 | #2 `rust/integrate` -> main | Last step, after a verifier APPROVE on the whole stack. |
| 9 | #20 `docs/tf0-map` -> main | Opened today; rebase on main after step 0 and merge whenever it is reviewed (docs only, independent of the stack). |

Sluicegate, independent of the above except 1c: supply-chain fix, then #28, #25 (fix the
verifier's CHANGES findings first; tests in `review/verify-pr25`), #26, #27, then the T series in the
recorded order #18 -> #22 -> #23, #24; #19, #20, #21, #17.

## decision-os: remote branches

| Branch | PR | Last commit (UTC) | Ahead | Behind | CI | Rec. | Reason |
|---|---|---|---|---|---|---|---|
| rust/integrate | #2 draft -> main | 2026-11-29 01:05 | 133 | 2 | failure (supply chain) | merge (last) | Base of the whole stack; merge main in now, PR to main last. |
| oracle-change/wasmtime-49.0.6 | #4 -> main | 2026-12-14 12:16 | 3 | 0 | - (BLOCKED: review) | merge | First step; clears E9 on main. |
| fix/rustsec-2026-0620 | #6 -> integrate | 2026-12-02 10:44 | 134 | 2 | failure (supply chain) | merge | Expiring ignore plus guard; greens the stack. |
| task/pep-formal | #7 -> integrate | 2026-12-02 11:10 | 134 | 2 | failure (supply chain) | merge | E14 Lean obligation plus Kani and fuzz; after E13. |
| design/trusted-path | #8 draft -> integrate | 2026-12-04 12:11 | 134 | 2 | failure (supply chain) | merge | Design doc for E17-E32; un-draft once the owner accepts. |
| design/theory-gap | #9 draft -> integrate | 2026-12-04 18:06 | 137 | 2 | failure (py 3.12, docker, supply chain) | rebase | Design doc; red Python/docker jobs come from the base, re-run after 1d. |
| task/e16-aps | #10 -> integrate | 2026-12-05 22:04 | 135 | 2 | failure (supply chain) | rebase | Rebase on E15, fold in rt-e16. |
| task/e13-pep | #11 -> integrate | 2026-12-05 22:09 | 137 | 2 | failure (supply chain) | merge | rt-e13 already folded in; needs the protected.yml pip fix (E17). |
| task/e10-audit | #12 -> integrate | 2026-12-06 16:04 | 138 | 2 | failure (supply chain) | rebase | Fold in rt-e10 (round-2 `.pending` repros). |
| task/e15-owned | #13 -> integrate | 2026-12-04 18:15 | 134 | 2 | failure (py, kani, windows, docker) | merge | Owner-domain leftover; failures are infra or runner; re-run. |
| design/formal-core-v2 | #14 draft -> integrate | 2026-12-04 22:57 | 134 | 2 | failure (supply chain) | merge | Lead-verified Lean (38 theorems, 0 sorry). |
| chore/definition-of-done | #15 -> integrate | 2026-12-05 11:41 | 134 | 2 | failure (protected-paths, CLI pip) | merge | Touches protected kit; owner admin merge. |
| task/safety | #16 draft -> integrate | 2026-12-06 16:07 | 135 | 2 | failure (full-gate, ubuntu, macos) | rebase | Fold in rt-safety plus 3-file WIP; tests red. |
| task/trusted-path-1 | #17 draft -> integrate | 2026-12-06 16:02 | 142 | 2 | failure (windows, supply chain) | rebase | Fold in rt-tp1 plus 10-file WIP. |
| task/broker | #18 draft -> integrate | 2026-12-06 16:05 | 136 | 2 | failure (windows, supply chain) | rebase | Fold in rt-broker plus 3-file WIP. |
| task/decide-tighten | #19 draft -> integrate | 2026-12-06 15:56 | 134 | 2 | failure (supply chain) | rebase | Fold in rt-tighten plus 12-file WIP; E17 questions open. |
| docs/tf0-map | #20 -> main | 2026-12-14 (opened 12:17) | - | - | BEHIND | rebase | New today; rebase on main. |
| fix/fail-closed-lossy | none | 2026-12-09 15:28 | 134 | 2 | - | merge | 9 Dec fix, +1 on integrate; open a PR. |
| infra/effect-mediation-ready | none | 2026-12-09 15:33 | 135 | 2 | - | merge | +1 on fail-closed-lossy; open a PR after it. |
| review/rt-tp1 | none | 2026-12-06 16:09 | 143 | 2 | - | merge into #17 | Failing tests for #17 (+1). |
| review/rt-broker | none | 2026-12-06 16:13 | 137 | 2 | - | merge into #18 | Round 2 broker tests (+1). |
| review/rt-safety | none | 2026-12-06 16:11 | 136 | 2 | - | merge into #16 | Round 2 safety tests (+1). |
| review/rt-tighten | none | 2026-12-06 16:08 | 135 | 2 | - | merge into #19 | Tighten findings (+1). |
| review/rt-e10 | none | 2026-12-05 22:52 | 137 | 2 | - | rebase into #12 | +1, 2 behind #12. |
| review/rt-e16 | none | 2026-12-05 11:55 | 135 | 2 | - | rebase into #10 | +1, 1 behind #10. |
| review/rt-e13 | none | 2026-12-04 23:02 | 136 | 2 | - | close | 0 ahead of #11; already in it. |
| task/broker-seam-wip | none | 2026-12-05 11:46 | 134 | 2 | - | rebase | WIP EffectBroker seam (+1 on integrate); PR after #18. |
| spike/derivation | none | 2026-12-06 16:19 | 134 | 2 | - | rebase | Spike (+1 on integrate); draft PR after #14. |
| kit/protected-head-ref | #5 merged | 2026-12-02 10:42 | 0 | 1 | failure | close | Merged today; delete the branch. |
| phase0/monorepo | #1 merged | 2026-11-27 01:32 | 0 | 3 | failure | close | Merged. |
| rust/workspace | none | 2026-11-27 01:34 | 11 | 2 | - | close | Contained in integrate (0 ahead of it). |
| task/conformance-runner | none | 2026-11-27 01:24 | 5 | 8 | - | close | Contained in integrate. |
| task/sign | none | 2026-11-27 01:15 | 4 | 8 | - | close | Contained in integrate. |
| task/verdict | none | 2026-11-27 01:22 | 4 | 8 | - | close | Contained in integrate. |
| fix/decision | none | 2026-11-28 18:10 | 83 | 2 | - | close | Contained in integrate. |
| fix/install | none | 2026-11-28 18:13 | 83 | 2 | - | close | Contained in integrate. |
| review/rt-decision | none | 2026-11-28 17:49 | 81 | 2 | - | close | Contained in integrate. |
| review/rt-install | none | 2026-11-28 17:47 | 81 | 2 | - | close | Contained in integrate. |
| task/adapters | none | 2026-11-28 18:38 | 95 | 2 | - | close | Contained in integrate. |
| task/exec-wire | none | 2026-11-28 18:38 | 95 | 2 | - | close | Contained in integrate. |
| task/pep-impl | none | 2026-11-28 18:41 | 95 | 2 | - | close | Contained in integrate. |
| review/rt-pep | none | 2026-11-28 18:50 | 102 | 2 | - | close | Contained in integrate. |
| task/formal | none | 2026-11-28 18:57 | 103 | 2 | - | close | Contained in integrate. |
| task/supersede | none | 2026-11-28 18:54 | 105 | 2 | - | close | Contained in integrate. |
| task/strict | none | 2026-11-28 19:14 | 105 | 2 | - | close | Contained in integrate. |

Closed PR #3 (`fix/oracle-wasmtime`) was superseded by #4; its branch is already gone.

## sluicegate: remote branches and open PRs

| Branch | PR | Last commit (UTC) | Ahead | Behind | CI | Rec. | Reason |
|---|---|---|---|---|---|---|---|
| ci/tests-and-honesty | #28 | 2026-12-09 15:08 | 1 | 0 | failure (supply chain) | merge | 9 Dec fix; after the supply-chain fix. |
| fix/ownership-threat-model | #25 | 2026-12-01 05:24 | 20 | 0 | cancelled (informational Kani) | rebase | Verifier said CHANGES (5 items, `review/verify-pr25`); fix, then merge. |
| review/verify-pr25 | none | 2026-12-02 10:54 | 21 | 0 | - | merge into #25 | Verifier tests for #25 (+1). |
| fix/tcb-claim-scope | #26 | 2026-12-02 11:09 | 3 | 0 | failure (supply chain) | merge | Docs or claim scope; after #25. |
| docs/t1-t2-fold | #27 | 2026-12-02 11:10 | 2 | 0 | failure (supply chain) | merge | T1/T2 doc fold; after the T PRs. |
| r-notes | #17 | 2026-11-19 16:01 | 1 | 0 | failure (supply chain) | merge | Notes only. |
| t3-verify-strict | #18 | 2026-11-19 16:06 | 1 | 0 | failure (clippy + tests, supply chain) | rebase | Fix clippy/tests; base of #22. |
| t7-tlc-bound3 | #19 | 2026-11-19 22:10 | 1 | 0 | failure (supply chain) | merge | Independent of the T3 chain. |
| t9-verus | #20 | 2026-11-19 23:41 | 3 | 0 | failure (supply chain) | merge | Independent. |
| t10-tamarin | #21 | 2026-11-19 22:26 | 1 | 0 | failure (supply chain) | merge | Independent. |
| t4-fiat-backend | #22 -> t3 | 2026-11-19 23:26 | 5 | 0 | success | merge | After #18. |
| t5-t6-lean-axiom-v2 | #23 -> t4 | 2026-11-20 02:58 | 6 | 0 | success | merge | After #22. |
| t8-trace-validation-v2 | #24 -> t4 | 2026-11-20 02:58 | 6 | 0 | success | merge | After #22. |
| ci/boundary-guard | #5 | 2026-06-25 21:27 | 1 | 98 | failure (supply chain) | rebase | Useful guard, 98 behind; rebase or close. |
| chore/docs-layout | #12 | 2026-10-10 18:18 | 2 | 20 | success (CONFLICTING) | close | Conflicts; the docs layout was reworked since. Redo after #27 if wanted. |
| integration | #3 | 2026-06-10 16:50 | 8 | 98 | success (CONFLICTING) | close | June runtime plan, superseded by the Rust TCB work. |
| (fork khazelton) main | #9 | 2026-08-24 | - | - | CONFLICTING, CHANGES_REQUESTED | close | External DRE PR; owner decision, reply to the contributor. |
| (fork khazelton) dre-rework-advisory-only | #10 | 2026-08-24 | - | - | CONFLICTING | close | Same contributor; owner decision. |
| kani-exp/prefix | none | 2026-12-01 05:03 | 20 | 0 | failure | close | Kani experiment on the #25 base; tag, then delete. |
| kani-exp/probes | none | 2026-12-01 05:03 | 20 | 0 | failure | close | Same. |
| kani-exp/shim | none | 2026-12-01 06:00 | 21 | 0 | failure | close | Same. |
| kani-exp/unwind | none | 2026-12-01 05:29 | 21 | 0 | failure | close | Same. |
| protocol/domain-separation | none | 2026-09-19 10:55 | 27 | 85 | failure | close | 27 unique commits; owner to check against the current TCB; tag, then delete. |
| crypto-axiom-connection | none | 2026-09-15 23:14 | 8 | 85 | - | close | Stale research; tag, then delete. |
| tlc-remediation | none | 2026-08-02 16:15 | 10 | 85 | - | close | Superseded by #19 (TLC bound 3); tag, then delete. |
| proof-toolchain | none | 2026-08-02 14:11 | 6 | 85 | - | close | Stale; tag, then delete. |
| review-packet | none | 2026-07-29 19:30 | 1 | 85 | - | close | Stale. |
| nazariye-azadi | none | 2026-10-12 20:46 | 2 | 84 | - | close | Theory notes; move to the theory repo, then delete. |
| adversarial-lab | none | 2026-06-01 12:28 | 2 | 103 | - | close | June scaffolding. |
| spec-core | none | 2026-06-01 12:28 | 2 | 103 | - | close | June scaffolding. |
| tcb-core | none | 2026-06-01 12:28 | 2 | 103 | success | close | June scaffolding. |
| fix/axiom-guard | #13 merged | 2026-10-12 20:41 | 6 | 20 | success | close | Squash-merged. |
| chore/upgrade-wasmtime-anyhow | #11 closed | 2026-10-10 17:59 | 1 | 21 | success | close | PR closed. |
| fix/fail-closed | #15 merged | 2026-11-15 00:42 | 0 | 9 | success | close | Merged. |
| fix/spawn-claims | #16 merged | 2026-11-15 00:46 | 0 | 1 | success | close | Merged. |
| proofs/non-vacuous | #14 merged | 2026-11-15 00:32 | 0 | 14 | success | close | Merged. |
| with-legitimacy | #8 merged | 2026-08-23 16:49 | 0 | 35 | success | close | Merged. |
| research/freedom-fullscope | none | 2026-08-21 15:06 | 0 | 44 | success | close | 0 ahead. |

## Local worktrees with uncommitted or unpushed work

Nothing was committed, stashed or deleted. "dirty" = lines in `git status --porcelain`. Worktrees
that are clean and whose head is on a remote branch are left out: core-v2, derive-spike, dod,
e10-audit, e13-pep, e15-owned, e16-aps, kitfix, oracle-wasmtime, rustsec, rt-broker, rt-e13, rt-pep,
rt-safety, rt-tighten, rt-tp1, strict, trusted-path, the main clone, plus owner-domain, rt-e15,
rtfix, verify-ga, mutants, s2-td389, s3-d1 (no remote branch of the same name, but the head commit is
already on a remote).

| Worktree | Branch | Unpushed | Dirty | What | Action |
|---|---|---|---|---|---|
| C:\Users\admin\dos-wt\constitution | task/constitution | **1 commit** (37ae394, no remote branch) | 0 | Constitution layers, typed DEFER reasons | Push and open a PR into integrate (gate was blocked only by the approval flake). |
| C:\Users\admin\dos-wt\trusted-path-impl | task/trusted-path-1 | 0 | 10 | Fixes for rt-tp1 plus 3 new test files | Finish and commit into #17 (step 3). |
| C:\Users\admin\dos-wt\decide-tighten | task/decide-tighten | 0 | 12 | Fixes plus rt-tighten tests | Finish and commit into #19. |
| C:\Users\admin\dos-wt\broker | task/broker | 0 | 3 | http.rs hardening plus 2 tests | Finish and commit into #18. |
| C:\Users\admin\dos-wt\safety | task/safety | 0 | 3 | selfprotect.rs plus 2 red-team tests | Finish and commit into #16. |
| C:\Users\admin\dos-wt\approval-race | fix/approval-race (local only) | 0 | 4 | Approval race fix plus 2 tests | Finish, push, PR (fixes the flaky approval test). |
| C:\Users\admin\dos-wt\ownership | task/ownership (local only) | 0 | 3 | Untracked `crates/dos-ownership`, `design/ownership.md` | Owner-domain material: review, then commit or drop. |
| C:\Users\admin\dos-wt\pep | task/pep (local only) | 0 | 2 | Untracked early dos-pep crate and design | Superseded by task/pep-impl (in integrate): drop. |
| C:\Users\admin\dos-wt\biscuit-spike | spike/biscuit (local only) | 0 | 1 | Untracked `spikes/` | Commit as a spike or drop. |
| C:\Users\admin\dos-wt\rt-sign | review/rt-sign (local only) | 0 | 9 | Red-team tests, fuzz, findings | Check against what integrate already imported on 11-28, then drop. |
| C:\Users\admin\dos-wt\rt-verdict | review/rt-verdict (local only) | 0 | 3 | Red-team tests, findings | Same. |
| C:\Users\admin\dos-wt\rt-conf | review/rt-conf (local only) | 0 | 6 | Red-team tests, fuzz, findings | Same. |
| C:\Users\admin\dos-wt\rt-e10 | review/rt-e10 | 0 | 1 | Untracked `findings/e10-redteam.md` | Commit onto rt-e10. |
| C:\Users\admin\dos-wt\rt-e16 | review/rt-e16 | 0 | 1 | Untracked `findings/e16-redteam.md` | Commit onto rt-e16. |
| C:\Users\admin\dos-wt\decide-tighten-base | detached 7c82417 | 0 | 5 | Early decide_tighten tests (base) | Superseded by #19: drop. |
| C:\Users\admin\dos-wt\integrate | rust/integrate | 0 | 2 | Untracked oracle-locks plus an expiry script | Obsolete (E9 settled by bump): drop. |
| C:\Users\admin\dos-wt\conformance-runner, sign | task/* | 0 | 1 each | Cargo.lock only | Drop. |
| C:\Users\admin\dos-wt\pep-formal | task/pep-formal | 0 | 1 | Untracked `design/pep-formal.md` | Commit into #7 or drop. |
| C:\Users\admin\dos-wt\theory-gap | design/theory-gap | 0 | 1 | Stray untracked `proxy.rs` at root | Drop. |
| C:\Users\admin\dos-wt\p0-redteam, p0-verify, p0-verify2, p0-verify3 | review/p0-* (local only) | 0 | 1 each | Phase 0 reports and findings (round reports are on main) | Drop after a diff check. |
| D:\dos-wt\s1-kit | kit/s1-guard (local only) | 0 | 5 | Design A3-A6 plus tests (current session task) | In progress; leave alone. |
| D:\جافکری\decision-os | infra/effect-mediation-ready | 0 | 11 | dos-core-adapter executor/fingerprint areas, axiom_breakers test, docs | Commit onto step 1b before its PR. |
| D:\جافکری\sluicegate | ci/tests-and-honesty | 0 | 3 | README, `tcb/dag.rs`, `tcb/types.rs` | TCB edits: review before #28 merges. |

Not worktrees, but backups left on disk: `C:\Users\admin\dos-wt\approval-race-backup`,
`C:\Users\admin\dos-wt\_tighten-wip-backup` (not git repositories).

## Counts

- decision-os: 45 non-main branches, 17 open PRs (#2, #4, #6-#20). Recommendations: merge 15
  (4 of them red-team branches into their task PR), rebase 12, close 18.
- sluicegate: 36 non-main branches, 17 open PRs (#3, #5, #9, #10, #12, #17-#28; #9 and #10 from a
  fork). Recommendations: merge 11, rebase 3, close 24.
- Local: 1 worktree with an unpushed commit (`task/constitution`), 27 worktrees or clones with
  uncommitted changes.
