# METHODS-EF findings (DOS-P01/A05, DOS-P02/A06, DOS-P03)

Branch verif/methods-ef, off origin/fix/pep-durable-clock a88da63 (PR #42). Tools: rustc /
cargo 1.96.0 (x86_64-pc-windows-gnu, TDM-GCC for bundled sqlite), loom 0.7.3, rusqlite 0.43
(bundled SQLite). Windows 10 19045. Commands and exit codes: reproduction.md; logs: evidence/.

## Existing evidence inspected first (not duplicated)

- PR #42 (dos-pep, dos-store): durable_clock*.rs, rt4_restart_replay.rs (one fixed RT-4
  sequence), durable_clock_race.rs (one deterministic mark jump), dos-store multiprocess.rs
  (single-token First race, 8 processes), purge.rs, clock.rs. None records histories, checks
  linearizability, injects crashes inside the stores, or model-checks the atomics.
- PR #39 / origin/fix/flake-01 (dos-audit crash recovery): NOT in this base. The matrix uses a
  warm-up entry so the "crash before the first anchor" case PR #39 fixes is not re-reported.
- PR #43 Apalache model formal/persistence/SpentStore.tla: models the pre-#42 `try_spend` (no
  durable mark) with purge as an assumption; this work tests the real #42 code instead.
- formal/pep/PepDurable.lean (F1): a spec, not run against code; not touched.

## Real bugs found

### F-EF-1 (S2, availability; fail closed): `Pep` over the real `FileSink` refuses every permitted call
- What: the PEP's intent entry (crates/dos-pep/src/audit.rs `intent`) carries a field `kid`
  (the decision's key id). `dos_audit::FileSink` reserves `kid` (entry.rs `RESERVED` = seq,
  prev_hash, entry_hash, sig, kid) for its own signing key id and refuses the append with
  `InvalidInput`. The PEP maps that to `audit_unavailable` and refuses. So the two shipped
  components cannot be composed: every valid, signed, unspent decision is refused. Refusals
  (`kind: refused`, no `kid`) are logged fine, which hides it.
- Safety: none violated (no effect runs, nothing is spent). Liveness: total.
- Why no test caught it: dos-pep tests use an in-memory `Audit` double; dos-audit tests append
  their own entries; nothing in the workspace wires `Pep` to `FileSink` today (the gateway
  opens a FileSink but does not drive dos_pep::Pep with it).
- Reproducer (fails today): `cargo test -p dos-lincheck --test pep_filesink_compat -- --ignored`
  -> `assertion left == right failed: a valid decision must be granted; left: Err("audit_unavailable") right: Ok(())`
  (evidence/f-ef-1.log). The test is `#[ignore]`d with the finding id so the workspace stays
  green until the owner picks the fix.
- Fix options (owner decision, an audit schema change, so ESCALATION not a silent edit):
  (a) rename the PEP's field to `decision_kid` (changes dos-pep audit entries and any vector or
  oracle that reads them); (b) have FileSink nest the caller's entry instead of merging fields.
  The crash matrix uses a test-only adapter doing (a), clearly marked.

No other bug: under all checks below the #42 stores and PEP behaved correctly.

## Results

| Method | What ran | Result |
|---|---|---|
| Linearizability, threads | WGL checker vs the sequential spec; 4 clients x 30 ops (spend / purge / high_water / restart), 4 tokens; File and Sqlite, fixed and varying expiry; 12 histories each (CI: 60) | all linearizable; at-most-once holds (linearizability_report.md) |
| Linearizability, processes | 4 OS processes + 1 restart per round, one killed inside a committed spend (failpoint abort), wall-clock invoke/return; 4 rounds per backend (CI: 12) | all linearizable, pending calls resolved |
| Checker self-test | correct model store (accept), non-atomic check-then-set store (reject), lost-mark-raise store (reject), 10 hand-made histories | 40/40 and 40/40 rejected; model accepted; hand-made all as expected |
| Loom | tests/loom_pep.rs: spend-once across two PEP instances with a concurrent purge; instance mark monotone; re-check at the raised mark | 3 passed (exhaustive, no preemption bound) |
| Crash / fault matrix | 68 rows: 52 abort + 16 error, every boundary, File and Sqlite | 68 PASS (crash_matrix.md) |
| Mutants (must fail) | m1 RT-4 purge-before-mark; m2 sqlite non-atomic spend; m3 load+store instance mark; m4 no re-check | all 4 KILLED |

Mutant kills (evidence/m1..m4.log):
- m1 (RT-4 purge-before-mark, file.rs): crash_matrix rows 31, 32, 40 FAIL:
  `P4 tok-2: record purged but mark Some(5000) <= expiry 10000`, then after restart
  `P2 tok-2: effect ran 2 times` (a real double effect through the real PEP).
- m2 (non-atomic sqlite spend): `sqlite seed 0: NOT LINEARIZABLE ... SpendAt { token: 1 ...}
  recorded first: true` (two Firsts for one token).
- m3 (load+store mark, lib.rs clock): loom `tok-b checked at 5000 < 6000`.
- m4 (re-check removed): loom `granted with the key lapsed at the mark 5500`.

## Proved / tested / assumed / unknown

- Proved: nothing in the theorem-prover sense. Loom is exhaustive model checking of the
  in-process interleavings of the modelled program (the PEP's atomics with a mutex-modelled
  store); it is a proof for that finite model only.
- Tested: linearizability of the real File/Sqlite stores on the recorded histories (bounded
  sample); crash safety P1-P4 at 34 distinct points x 2 backends (kill -9 model).
- Assumed: (1) kill -9 = abort: OS-buffered writes survive; power loss (unsynced pages lost)
  is NOT simulated (needs LazyFS / dm-log-writes; fsync ordering is only reviewed, not tested).
  (2) Cross-process histories trust the system clock not to step during a run.
  (3) The workloads' times are far below the wall ceiling, so the ceiling path is not in the spec.
- Unknown: behaviour on NFS / non-POSIX filesystems; Loom does not cover file or SQLite
  transaction semantics (O_EXCL, rename atomicity, fsync, WAL, cross-process locks); macOS and
  Linux runs exist only once the CI workflow runs (local runs are Windows).

## Masterpiece bar (10 points), for this layer's verification methods

1 SPEC: not met (the sequential spec is Rust, crates/dos-lincheck/src/spec.rs, not Lean). 2
REFINEMENT: not met. 3 SECOND METHOD: partly (Loom + linearizability + crash matrix are
independent test methods, not proofs). 4 NO HOLES: n/a (no proofs). 5 BITES: met for the four
mutants, run in CI (methods-ef.yml mutants job). 6 NON-VACUOUS: met (each run asserts spends,
expired refusals and purges occurred; every failpoint must be reached; self-tests reject).
7 GATED: met once methods-ef.yml is on the PR (path filter on the covered crates). 8
REPRODUCIBLE: met (pinned toolchain, one command per method, reproduction.md). 9 COMPOSED:
not met. 10 INDEPENDENTLY REVIEWED: not met (needs red-team + verifier).
