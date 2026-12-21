# Evidence registry

Every artifact that a status in `ASSURANCE_BASELINE.md` rests on. An entry records what the artifact says. Each entry also notes whether F0 could open it. **F0 re-ran nothing.** Each "Recorded result" is quoted from the CI API (`gh run view`) or from the named document.

## Format

```
### EV-nn  <short name>
- Where:     <repo> <path>@<commit>   or   <CI run URL>
- Tool:      <tool and version, if known>
- Command:   <exact command to reproduce>
- Result:    <recorded result, quoted>
- Access:    checked by F0 (gh API) | document only | UNREACHABLE | (local, unpushed)
- Used by:   E2E-nn, ...
```

Rules:
- New entries are appended, and an existing entry is never edited. A correction is a new entry that names the one it supersedes.
- An entry with Access `document only`, `UNREACHABLE` or `(local, unpushed)` can support at most PARTIALLY_VERIFIED.

## Entries

### EV-01  DOS rust-strict @7c824178 (KNOWN_GAPS closure run)
- Where: https://github.com/Aliipou/decision-os/actions/runs/46209544177 (branch rust/integrate, sha 7c824178)
- Tool: cargo test --workspace on 3 OS; cargo-deny; cargo-audit; fuzz smoke
- Command: `gh run view 46209544177 -R Aliipou/decision-os`
- Result: conclusion `success`. KNOWN_GAPS.md cites it as the closure evidence for SG-1..SG-14 and DM-1..DM-6.
- Access: checked by F0 (gh API: workflow rust-strict, success)
- Used by: E2E-15, 16, 19, 20, 22, 23, 27, 28, 32-37, 39-44, 46-55, 58, 66, 68-70, 74, 78

### EV-02  DOS formal @7c824178
- Where: https://github.com/Aliipou/decision-os/actions/runs/46209544204
- Tool: Kani (job `kani`)
- Command: `gh run view 46209544204 -R Aliipou/decision-os`
- Result: `success`
- Access: checked by F0
- Used by: EVIDENCE_MIGRATION row 3b

### EV-03  DOS formal @4b6f03a9 (current RI head)
- Where: https://github.com/Aliipou/decision-os/actions/runs/49837660708
- Tool: Lean 4.36.0 (`LEAN_VERSION` in formal.yml), Kani 0.68.0 (`KANI_VERSION`)
- Command: `gh run view 49837660708 -R Aliipou/decision-os`. Locally: `lake build` in each formal dir, and `cargo kani -p dos-core` / `-p dos-authority` (Linux).
- Result: jobs `lean success`, `kani success`. The lean job fails on `sorry`/`admit` and on any axiom outside propext, Quot.sound and Classical.choice. Scope: 190 theorem or lemma lines in formal/**/*.lean, 20 `kani::proof` harnesses (11 in dos-core verdict.rs, 9 in dos-authority) per `git grep` at 4b6f03a9.
- Access: checked by F0
- Used by: E2E-02, 05, 10, 15, 16, 30, 47, 52, 68, 89, 91, 92, 94

### EV-04  DOS rust-strict @4b6f03a9
- Where: https://github.com/Aliipou/decision-os/actions/runs/49837661040
- Tool: cargo test (3 OS), cargo-deny, cargo-audit, fuzz smoke, MSRV, cargo doc
- Command: `gh run view 49837661040 -R Aliipou/decision-os`
- Result: overall `failure`. `test (ubuntu-latest) success`, `test (windows-latest) failure`, `test (macos-latest) cancelled`. cargo-deny success, cargo-audit success, both fuzz smoke jobs success, source policy success. F0 did not identify the failing Windows test.
- Access: checked by F0
- Used by: E2E-17, 29, 31, 41, 56, 97

### EV-05  DOS "oracle sluicegate Formal verification" @4b6f03a9
- Where: https://github.com/Aliipou/decision-os/actions/runs/49837660854
- Tool: Lean (FreedomKernel, Authgate and its axiom guard), TLC (AuthGateV3 bounded)
- Command: `gh run view 49837660854 -R Aliipou/decision-os`
- Result: all 4 jobs `success`. Caveat KNOWN_GAPS OR-2: the TLC step "accepts any 'distinct states' line".
- Access: checked by F0
- Used by: E2E-75; EVIDENCE_MIGRATION rows 1b, 2

### EV-06  DOS conformance @4b6f03a9
- Where: https://github.com/Aliipou/decision-os/actions/runs/49837661162 (AE conformance), https://github.com/Aliipou/decision-os/actions/runs/49837661049 (conformance)
- Command: `gh run view <id> -R Aliipou/decision-os`
- Result: both `success`
- Access: checked by F0
- Used by: E2E-56, 104

### EV-07  sluicegate main CI
- Where: https://github.com/Aliipou/sluicegate/actions/runs/49628603623 (CI), .../49628603650 (Sandbox enforcement), .../49628603667 (TCB Test Suite), all @811abdd8. Also .../43660186609 (Formal verification) and .../43660186653 (CI), both @c731f31e.
- Command: `gh run view <id> -R Aliipou/sluicegate`
- Result: all `success`
- Access: checked by F0
- Used by: E2E-61, 82, 90

### EV-08  LAB status/APPROACHES.md
- Where: Aliipou/sg-rust-verif-lab `status/APPROACHES.md`@cac26bc (branch ci/verification)
- Tool: several (see the doc)
- Command: per row of the doc
- Result: a table of 10 approaches and what each establishes. Rows are marked "Model, not source" where that applies. The consent trust anchor (1a9b9ee) is covered by "320 lib tests, engine_conformance ..., 8 differential cases".
- Access: document only. No exit codes or run IDs for the local runs.
- Used by: E2E-13

### EV-09  LAB Rocq/Iris I1
- Where: Aliipou/sg-rust-verif-lab `status/I1.md`, `status/I1-print-assumptions.txt`, `formal/iris/`@f272ade (iris/i1-model) and @cac26bc
- Tool: Rocq 9.2.0, Iris dev 017e6f70, HeapLang pinned to the same commit, dune 3.23.1
- Command: `dune build` in `formal/iris`; `scripts/check-no-admitted.sh`; `scripts/check-assumptions.sh`
- Result: "`dune build` in formal/iris exits 0 from a clean copy". 20 `Print Assumptions` blocks, whose only assumptions are `sig_ok`, `sig_ok_pred` and `sig_ok_spec`. Model only: "Correspondence ... to the real Rust ... NOT proven".
- Access: document only. Local WSL run, no CI.
- Used by: E2E-05, 23, 24, 30, 88, 89, 90

### EV-10  LAB Kani on the real dag.rs
- Where: Aliipou/sg-rust-verif-lab `status/KANI_REAL_DAG.md`@cac26bc. It cites runs 44972106627 and 44972730638 on alexanderthenth/sg-verification.
- Tool: Kani 0.67 + CBMC (per the doc), 16 GB GitHub runner
- Command: `.github/workflows/verification.yml` jobs `kani full_leaf0`, `kani full_leaf1`, `kani mutant *`
- Result (as quoted): "388 checks, 0 failures, both covers SATISFIED ... all 6 mutants are killed". The symbolic-index harnesses "FAIL 3 assertions ... root cause was NOT established".
- Access: **UNREACHABLE**. `gh run list -R alexanderthenth/sg-verification` returns HTTP 404.
- Used by: E2E-30, 90

### EV-11  LAB's own verification runs
- Where: https://github.com/Aliipou/sg-rust-verif-lab/actions/runs/44975233130 (@cac26bc6), plus 6 earlier runs 44950689849..44973309947
- Command: `gh run view 44975233130 -R Aliipou/sg-rust-verif-lab`
- Result: `failure`. Jobs go-port and lean-models failed with 0 steps; the others were skipped. Annotation: "The job was not started because recent account payments have failed or your spending limit needs to be increased."
- Access: checked by F0
- Used by: E2E-91, 92

### EV-12  LAB Aeneas
- Where: Aliipou/sg-rust-verif-lab `status/AENEAS.md`, `status/aeneas/ChainAeneas.lean`@cac26bc
- Tool: Aeneas main, plus Charon at `charon-pin`, OCaml 5.3.0, rustc nightly-2026-09-17
- Command: `charon cargo --preset=aeneas`; `aeneas -backend lean`; `lake env lean ChainAeneas.lean`
- Result: extraction OK. "Lean ELABORATES ... (exit 0)" on the unreachable account. "NO theorem was stated or proved". The spec is `True := by sorry`.
- Access: document only
- Used by: E2E-86

### EV-13  LAB RefinedRust
- Where: `status/REFINEDRUST.md`@cac26bc; branch ci/refinedrust-real @967b152; run https://github.com/Aliipou/sg-rust-verif-lab/actions/runs/46866473123
- Command: `gh run view 46866473123 -R Aliipou/sg-rust-verif-lab`
- Result: the doc says "NO PROOF WAS PRODUCED OR CHECKED". Run 46866473123: `failure`, at the step "RefinedRust (frontend + Rocq)" (1m42s).
- Access: run checked by F0; the doc is document only
- Used by: E2E-88

### EV-14  LAB Flux
- Where: `status/FLUX.md`@cac26bc; branch verif/flux
- Tool: Flux main, nightly-2026-11-12, Z3
- Command: `cargo flux`
- Result: "4 functions processed: 4 checked; 0 trusted; 0 ignored, exit 0". Bounds only, on a skeleton.
- Access: document only (local WSL)
- Used by: EVIDENCE_MIGRATION row 11

### EV-15  LAB Prusti
- Where: `status/PRUSTI.md`@cac26bc
- Result: "Nothing positive ... no property verified" (2 errors, then TIMEOUT at 1200 s)
- Access: document only
- Used by: EVIDENCE_MIGRATION row 10

### EV-16  LAB Creusot
- Where: `status/CREUSOT.md`@cac26bc
- Tool: Creusot 0.16.0-dev, Alt-Ergo 2.6.4, CVC5 1.4.1, CVC4 1.8
- Result: "PARTIAL": `find` proved; `vc_validate` 9/14 goals.
- Access: document only
- Used by: EVIDENCE_MIGRATION row 9

### EV-17  Verus T9
- Where: Aliipou/sluicegate branch `t9-verus` `status/T9.md`, `formal/verus/src/main.rs`@fbf442c (PR #20). The conflicting record is Aliipou/sg-verus-lab `t9-verus` `status/T9.md`@54c305c.
- Tool: verus 0.2026.11.02.8bf68ee, rust 1.99.1 (WSL)
- Command: `cd formal/verus && verus --triggers-mode silent src/main.rs`
- Result: fbf442c says "9 verified, 0 errors", and each of 3 mutants gives "8 verified, 1 errors". 54c305c says "BLOCKED ... never run through verus".
- Access: document only. No CI. The records conflict.
- Used by: E2E-30, 87

### EV-18  TLC at bound 3 (T7)
- Where: Aliipou/sluicegate branch `t7-tlc-bound3` `status/T7.md` and `formal/tlc_run_bound3.log` (PR #19)
- Command: `grep "No error has been found" formal/tlc_run_bound3.log`
- Result: "65,266,353 states generated, 3,572,640 distinct, depth 11, 'No error has been found'"
- Access: document only (local run, about 45 min)
- Used by: EVIDENCE_MIGRATION row 2

### EV-19  TLA+ trace validation (T8)
- Where: Aliipou/sluicegate branch `t8-trace-validation-v2` `status/T8.md` (PR #24)
- Command: `TLA2TOOLS=<jar> LIMIT=0 sh formal/validate_traces.sh`
- Result: "238 traces ... accepted (238/238)" against the aligned model. The doc itself says "no refinement proof".
- Access: document only
- Used by: E2E-86

### EV-20  LAB differential and conformance tests
- Where: `authgate-kernel/tests/model_conformance.rs`, `engine_conformance.rs`, `tests/differential/`@cac26bc
- Command: `cargo test --release --no-default-features --test model_conformance`
- Result (APPROACHES.md rows 5, 9 and 10): "~180k (bundle, leaf) pairs" agree; "8/8" and "15/15" mutants detected; Python 12/12, Go 4/4. No exit code quoted.
- Access: document only
- Used by: EVIDENCE_MIGRATION row 12

### EV-21  DOS KNOWN_GAPS and INVARIANT_MAP
- Where: Aliipou/decision-os `spec/KNOWN_GAPS.md`, `spec/INVARIANT_MAP.md`, `docs/PROJECT.md`@rust/integrate 4b6f03a9
- Result: open gaps SG-15, SG-16, OR-1..OR-3, CS-1 and CS-2. PROJECT.md §6: "There is no refinement proof yet".
- Access: document only (read by `git show`)
- Used by: E2E-01, 53, 84, 85, 86, 96, 99, 100

### EV-22  PR #11 task/e13-pep
- Where: Aliipou/decision-os branch task/e13-pep @d7d3b9a, `status/e13-pep.md`
- Result: 64 fingerprint vectors and a bounded clock step. Unmerged.
- Access: document only
- Used by: E2E-39, 50, 80

### EV-23  PR #12 task/e10-audit
- Where: https://github.com/Aliipou/decision-os/actions/runs/47670843879 (@cc78671d); `status/e10-audit.md`
- Result: run `failure`. The status doc lists the anchor sinks and the hard-link refusal.
- Access: run checked by F0
- Used by: E2E-68, 70, 72

### EV-24  task/safety
- Where: https://github.com/Aliipou/decision-os/actions/runs/47671109535 (@3b267aa5, failure). Local `task/safety` @062834f is 16 commits ahead of origin.
- Access: run checked by F0; the head is (local, unpushed)
- Used by: none in the table; listed for completeness of KNOWN_GAPS SG-16

### EV-25  Local, unpushed workstreams (status docs only; nothing re-run)
- Where: Aliipou/decision-os local branches ws/revocation c082b5d, ws/consent 6f14a3b, ws/registry 8ca2214, ws/nosuper 06d8941, ws/veto b3b3a9c, ws/amend 0869c00, ws/audit-wal f35a73e (commit 2328c80: "write-ahead check, payload minimisation ..."), ws/docs 77a718f (`docs/ASSUMPTIONS.md`, `docs/AXIOM_TABLE.md`). Also sluicegate local branch `ws/a0-model` 3061f15 (`A0FiniteModel.lean`).
- Result: each `status/<ws>.md` describes the implementation and its tests. None is merged, reviewed by F0, or in CI.
- Access: (local, unpushed)
- Used by: E2E-01, 03, 04, 05, 13, 18, 26, 29, 34, 55, 62, 73, 79, 89

### EV-26  Pushed but unmerged DOS branches
- Where:
  - PR #13 task/e15-owned @8f94ff5;
  - PR #10 task/e16-aps @48a11fa;
  - PR #18 task/broker @a6627d5 (draft);
  - PR #17 task/trusted-path-1 @086533d (draft);
  - task/constitution @37ae394 (no PR);
  - PR #7 task/pep-formal @c5b5df5.
- Result: the status docs describe tests and, for some, Lean and Kani additions. They were not re-run by F0.
- Access: document only
- Used by: E2E-09, 10, 11, 17, 46, 57, 62

### EV-27  FDK
- Where: Aliipou/freedom-decision-kernel README@5de945ef; https://github.com/Aliipou/freedom-decision-kernel/actions/runs/32653050413
- Result: run `success`. The README says "Independence status: REOPENED ... Neither refuted nor proven".
- Access: checked by F0
- Used by: E2E-07, 12, 14

### EV-28  sluicegate crypto PRs
- Where: Aliipou/sluicegate PR #23 (t5-t6, explicit `ed25519_euf_cma` axiom), PR #18 (verify_strict), PR #21 (Tamarin pilot). All open.
- Result: titles only. F0 did not read their content.
- Access: PR list only
- Used by: E2E-22, 23

### EV-29  DOS "oracle sluicegate Seccomp enforcement" @4b6f03a9
- Where: https://github.com/Aliipou/decision-os/actions/runs/49837661062
- Result: `success` (frozen oracle only)
- Access: checked by F0
- Used by: E2E-60
