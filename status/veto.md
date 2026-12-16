# Status: workstream C (veto, floor, effect typing)

Branch `ws/veto` (worktree `D:\dos-wt\veto`), based on `origin/task/td3-td8-td9` (PR #25,
Formal Core v2) so the Lean model sits beside `CoreV2.lean`. Not pushed.
Spec `spec/floor.md`, design `design/veto.md`, decisions E36 and E38 in `ESCALATION.md`
(PROVISIONAL).

## What changed

- `dos-core`: signing domain `effect-table` (`Domain::EffectTable`), with a cross-domain test.
- `dos-decision::floor`: signed versioned effect table (`table.rs`), the floor decision with
  E36 veto reasons, reversibility hard stops and the unwaivable floor class (`mod.rs`),
  never-deduplicated hard-stop alerts (`alert.rs`), facilitation chains (`facilitation.rs`),
  E38 DEFER cases and resolution (`resolve.rs`), `with_core` (meet with the core decision).
- `formal/core-v2/VetoFloor.lean`: 37 theorems.
- Docs: `spec/floor.md`, `design/veto.md`, `spec/sign.md` (domain row), `formal/README.md`,
  `docs/PROJECT.md`, `ESCALATION.md` (E36, E38).

## Evidence (Windows, this machine)

| Check | Command | Result |
|---|---|---|
| floor tests | `cargo +1.97.0-x86_64-pc-windows-gnu test -p dos-decision --test floor` | 24 passed, 0 failed (50 decision vectors in one test, 2 proptests at 512 cases) |
| dos-decision all | `cargo +1.97.0-x86_64-pc-windows-gnu test -p dos-decision` | all suites ok |
| dos-core | `cargo +1.97.0-x86_64-pc-windows-gnu test -p dos-core` | all suites ok (incl. `effect_table_domain_has_its_own_tag_and_never_crosses`) |
| clippy | `cargo +1.96.0-x86_64-pc-windows-gnu clippy -p dos-decision -p dos-core --all-targets -- -D warnings` | clean (1.97 gnu has no clippy here) |
| fmt | `cargo +1.96.0-x86_64-pc-windows-gnu fmt -p dos-decision -p dos-core --check` | clean |
| Lean | `lean formal/core-v2/VetoFloor.lean` (Lean 4.37.0) | exit 0, no output |
| axioms | `#print axioms` on all 37 theorems (scratch copy) | only `propext`, `Classical.choice`, `Quot.sound` (5 use none) |
| no escape hatches | grep `sorry|admit|native_decide` in `VetoFloor.lean` | 0 |

## Mutants

Rust (each applied to the source, `cargo test -p dos-decision --test floor`, restored): 30 of 30
killed. R01 floor row skipped; R02 standing consent accepted for irreparable; R03 consent at now
counted as prior; R04 missing party accepted for irreparable; R05 `unregistered` counted as
identified; R06 evidence check dropped; R07 invalid contract vetoes; R08 pending standing vetoes;
R09 veto row skipped; R10 unresolved-party row skipped; R11 third-party consent skipped; R12
consent fingerprint unchecked; R13 operator may be arbiter; R14 appointment at open time counts;
R15 single-party case resolves; R16 unresolvable case resolves; R17 timeout allows; R18 a
stranger's reject counts; R19 window boundary inclusive (survived the first run; killed after
adding `narrow_window_boundary_is_exclusive_under_a_wider_one`); R20 no high-water clock; R21
ledger cap off by one; R22 allowed calls not recorded; R23 alerts deduplicated after the first;
R24 lookup case-folds and trims; R25 rollback check off; R26 subject binding dropped; R27 self
claim counts; R28 target actor unchecked; R29 unknown step tag accepted; R30 table verified in
the `decision` domain.

Lean (each on a scratch copy, `lean` must fail): 14 of 14 killed. L1 floor row removed; L2
irreparable accepts standing consent; L3 irreparable skips parties; L4 unresolved-party row
removed; L5 veto ignored; L6 vague claims count; L7 law without a right vetoes; L8 arbiter may be
a party; L9 single-party case resolves; L10 unresolvable case resolves; L11 timeout allows; L12
facilitation allows; L13 unknown effect allows; L14 any one side suffices.

## Not done, and why

- **Not wired into the live gateway/PEP path.** The floor needs a principal, an operator id, a
  party registry, consent records and a claims source; the local gateway has none of these yet
  (they come with workstreams B and F). Seam: the PEP `evaluators` slice; `with_core` is the
  meet. Until wired, the floor protects nothing at runtime.
- No conformance area (the runner validates areas against adapters); vectors are crate-local.
- No Kani harness (Kani not installable here); property tests and Lean cover the pure logic.
- Bash gate scripts (`scripts/gate-fast.sh`, `check-protected.sh`) not run: Bash is broken on
  this machine. Protected paths checked by hand with `git diff --stat`: no change under
  `oracle/`, `.claude/`, `docs/agents/`, `CLAUDE.md`, `RUST_REWRITE.md`, existing vectors or
  tests.
- Owner items: see E36 (conflict with `classify_tool` hints, irreparable-unknown is DENY, veto
  is DENY) and E38 (per-side resolution, operator never arbiter, timeout DENY).

## Open risks

- Calls the floor allowed but the core refused are recorded in the facilitation ledger (more
  DEFERs, never fewer).
- Evidenced claims by unidentified holders still DEFER; bonding claim submission is the claims
  service's job.
- The ledger is in memory: a restart forgets the session history (a durable ledger belongs with
  workstream E).
