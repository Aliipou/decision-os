# refine-trace: trace validation of the spent stores against TLA+ (owner limit L3)

Branch `refine/trace-spentstore`, off `verif/methods-ef` (b59a767).
Workflow: `.github/workflows/refine-trace.yml`. Tools: TLC from tla2tools.jar 1.7.4
(SHA-256 `936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`), Java 21 in CI
(17.0.10 locally), Rust 1.96.0.

## What this proves, and what it does not

**Proved (machine-checked, per run): every observed run refines the spec.** For each
recorded run of the real `FileSpentStore`, `SqliteSpentStore` and the PEP effect in the
harness, TLC finds a behaviour of `formal/persistence/SpentStoreDurable.tla` that takes
exactly the recorded steps, with the recorded arguments and results, in the recorded order.
The only freedom it gets is the outcome of a unit that was never confirmed (a crash or an
I/O error): it became durable or it did not.

**Not proved: that every run refines the spec.** It is testing with a formal oracle, not
a refinement proof. A run that was not observed (another interleaving, another crash point,
another OS or file system) is not covered. Coverage is what is listed under evidence.

**Assumed (trusted, not checked):**
- The instrumentation is faithful: each `trace_ev!` sits where the durable step happens,
  under the store's exclusive lock (file: the lock file; sqlite: `BEGIN IMMEDIATE`), so the
  order of lines in the trace file is the order of the steps. The self-tests show that the
  wrong instrumentation of the kinds listed below is caught. They cannot show that every
  instrumentation mistake would be caught.
- Sqlite: `E` is written just before `COMMIT`. A `COMMIT` that fails after that is not
  traced as a failure. The injected fault `sqlite.*.before_commit` fires before `E`, so
  it is traced as an unconfirmed unit.
- File store: a spend unit announces `first` from `marker.exists()` before the `O_EXCL`
  create. If the create disagrees, the unit is undone (`U`) and re-announced, so the trace
  stays exact.
- Only `try_spend_at`, `purge_expired` and the mark writes are instrumented. The legacy
  `try_spend` (no time, no mark) is not, and none of the traced workloads call it. A
  run that mixed it in would not be covered.
- Appends from several processes to one trace file (`O_APPEND`, one `write` each) do not
  interleave within a line.
- The PEP is traced at its boundary only: its store calls go through the instrumented
  store, the harness effect closure traces `F` after the effect is durable, and the parent
  traces `X <pid>` when a process has ended. dos-pep itself has no instrumentation: the
  policy forbids env, process and fs access in dos-core and dos-pep.

**Unknown:** runs on Linux/macOS file systems until CI runs them (all local evidence is
from Windows 10 NTFS); the release build (tracing is debug-only, like the failpoints).

## Spec gap: why there is a new spec (SpentStoreDurable)

The existing METHODS-A spec `formal/persistence/SpentStore.tla` (PR #43, verif/methods-a
3f65b37) models the store **before** PR #42: it has no durable high-water mark, and it lets
purge run only when no request is between check and spend (`PurgeGuard`). The shipped
#42 code purges while requests are in flight and relies on the mark instead (invariant (c):
the mark is raised above every deleted expiry before the delete). Real traces therefore
cannot be behaviours of SpentStore.tla: a recorded mark step has no counterpart, and a
recorded purge during an in-flight request violates `PurgeGuard`. Checking against it would
reject every real trace.

`formal/persistence/SpentStoreDurable.tla` states the #42 protocol: durable units
(`Begin`/`End`/`Undo`, plus environment `Resolve` after a crash or error), `Mark`,
`Spend` (atomic with mark' = max(mark, now); refused at or after expiry), `Del` (only if
mark > expiry), `Crash` (in-memory grants lost) and `Effect`. Standalone TLC model
(`MC_SpentStoreDurable`, 2 processes, 1 token, times 0..3): `SpendOnce` holds (2141
distinct states, depth 15). With `CheckMarkOnDel = FALSE` (RT-4 order) `SpendOnce` is
violated, and the witness `NeverEffect` is violated, so the model is not vacuous.
SpentStore.tla is left unchanged. Whether to retire it or keep both is the owner's call.

`formal/persistence/SpentStoreTrace.tla` is the trace module: `Next` is constrained to
"the next recorded event, or the environment resolves an unconfirmed unit". TLC runs with
the invariant `NotDone == i < Len(Trace)`: a violation means TLC reached the end of the
trace (**accepted**); "No error has been found" means no behaviour matches it
(**rejected**). For a rejected trace, a binary search on `TraceLimit` reports the longest
matching prefix and the first impossible event.

## Evidence (local, Windows 10, 2026-12-23; logs in `evidence/`)

These logs are historical (recorded at 4fa808b, before the branch was carried onto
`rust/integrate`, which since changed the store: c74b288 idle sqlite purge, a88da63 PEP mark
recheck). They are not evidence for the current code. The CI job re-records every trace from
the checked-out store on each run and prints the commit and the `crates/dos-store` tree hash
in the job summary; its logs are the `refine-trace-logs` artifact. The idle sqlite purge
(c74b288) returns from a read without a durable step, so it emits no event (a stutter).

| Input | Traces | Steps | Verdict |
|---|---|---|---|
| lincheck thread workloads (4 clients x 30 ops, purge, restart), file + sqlite, fixed and varying expiry | 4 configs x 4 seeds (CI: x 8) | 1047 + 1026 + 1018 + 990 (60 first spends, 46 deletes) | 16/16 accepted |
| lincheck process workloads, 4 children, one aborted at `*.spend.after_commit`, then a restart child | 2 rounds x 2 backends (CI: 4 rounds) | 639 (file) + 556 (sqlite), 3 kills | 4/4 accepted |
| the 68-row crash matrix (child + restart and replays) | 68 | 15 to 52 per row | 68 accepted (`evidence/crash_matrix_traces.md`) |
| the standalone model | exhaustive | 2141 states | SpendOnce holds |

Self-tests (all must be **rejected**, and they are):
- a real deterministic trace (First, replay, purge past the expiry, replay at the old time)
  is ACCEPTED, and four corruptions of it are REJECTED: the purge's mark step missing
  (mis-instrumentation), delete before mark (RT-4 order), a second `first = 1`, a second
  effect;
- **real RT-4 mutant** (`verif/methods-ef/mutants/m1-rt4-purge-before-mark.patch`
  applied to the real FileSpentStore, `verif/refine-trace/run-mutant.sh`): the recorded
  trace of the mutated store is REJECTED at its first delete (event 15 of 22: `D` with
  mark 20 <= expiry 100). Crash-matrix rows 31, 32 and 40 are REJECTED at event 17 (the
  purge deletes tok-2 while the mark is 5000 <= expiry 10000).
- the spec model with `CheckMarkOnDel = FALSE` violates `SpendOnce`.

## Reproduce

```
export DOS_TLA2TOOLS=/path/to/tla2tools.jar   # 1.7.4, SHA-256 above
cargo test -p dos-lincheck --test trace_refinement           # parts C, A, B
DOS_TRACE_REQUIRE=1 cargo test -p dos-lincheck --test crash_matrix
bash verif/refine-trace/run-mutant.sh                         # RT-4 must be rejected
cd formal/persistence && java -cp "$DOS_TLA2TOOLS" tlc2.TLC -config MC_SpentStoreDurable.cfg MC_SpentStoreDurable
```
Knobs: `DOS_TRACE_ONLY=A|B|C`, `DOS_TRACE_RUNS`, `DOS_TRACE_PROC_ROUNDS`. Without
`DOS_TLA2TOOLS` the trace test prints SKIPPED, and the crash matrix says "not checked",
unless `DOS_TRACE_REQUIRE=1` (set in CI), which makes a missing TLC a failure.
