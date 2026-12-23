# Linearizability report (DOS-P01 / DOS-A05)

## What is checked

Object: a durable spent store with a high-water mark, as `dos_core::store::SpentStore` and
design/pep-durable-clock.md define it. Operations and the sequential spec
(crates/dos-lincheck/src/spec.rs, `State::step`):

- `try_spend_at(tok, exp, now)` -> `(spend, high_water)`: atomically raise the mark to
  `max(mark, now)`; if the mark is now `>= exp` nothing is created or extended and the result
  is a refusal at that mark; else the first spend of `tok` is `First`, any later one
  `AlreadySpent` (and a later expiry extends the record).
- `purge_expired(now)` -> `n`: delete records with expiry `< now`, raising the mark above
  every deleted expiry in the same atomic step; returns the count.
- `high_water()` -> the mark.
- An `Err` result is "effect unknown"; a call whose process was killed is "pending".

Properties: (1) every history is linearizable w.r.t. that spec, which implies a token is
`First` at most once, refusals (already spent / expired at the mark) are consistent with one
order, the mark never moves backwards in real time, and a purged token can never be spent
again (RT-4); (2) directly, with one expiry per token, `First` at most once per token.

## Checker

crates/dos-lincheck/src/checker.rs: Wing-Gong search with Lowe's memoisation (WGL, the
algorithm of Porcupine / Knossos): repeatedly linearize an operation invoked before the
earliest pending return, check its recorded return against the spec, backtrack; a visited
(linearized-set, state) pair is never re-explored. Pending calls may be linearized anywhere
after their invocation or never; `Unavailable` calls may be applied (with any return) within
their interval or dropped. Exact; a node budget (2e7) reports `Inconclusive` as a FAILURE,
never a pass. On a violation it prints the longest linearizable prefix, the spec state and
each blocked call with the value the spec required.

History recording: threads take invoke/return tickets from one SeqCst counter (sound
real-time order); processes log wall-clock nanoseconds (assumes no clock step during a run).

## Workload

crates/dos-lincheck/src/workload.rs: per client 60% spend, 12% purge, 22% high_water, 6%
restart (drop the handle, reopen: separate file handles / sqlite connections per client, so the
cross-handle locks are what is exercised). Time advances 25 ms per step with +-100 ms jitter
(rolled-back clocks, expiries passing mid-run, purges that delete). 4 tokens.

## Results (this machine, Windows 10, rustc 1.96.0)

Thread histories, 12 per configuration (`DOS_LIN_RUNS`, CI uses 60):

| backend | expiry | histories | ops | First | refused expired at mark | purged | Unavailable | verdict |
|---|---|---|---|---|---|---|---|---|
| file | fixed | 12 | 1342 | 41 | 718 | 37 | 0 | all linearizable, at-most-once ok |
| file | varying (extend path) | 12 | 1356 | 47 | 668 | 30 | 0 | all linearizable |
| sqlite | fixed | 12 | 1342 | 44 | 728 | 40 | 0 | all linearizable, at-most-once ok |
| sqlite | varying | 12 | 1356 | 45 | 690 | 28 | 0 | all linearizable |
| model double (control) | fixed / varying | 12 / 12 | 1342 / 1356 | 47 / 46 | 514 / 563 | 43 / 30 | 0 | all linearizable |

Process histories (tests/lin_procs.rs, 4 rounds per backend; each round 4 processes, client
0 killed by `abort` at the 2nd `*.spend.after_commit`, then a restart process):

| backend | ops | pending after kill | First | verdict |
|---|---|---|---|---|
| file | 480 | 4 | 10 | all linearizable, at-most-once ok |
| sqlite | 465 | 4 | 12 | all linearizable, at-most-once ok |

The tables above are from the first green run. The final regression run (fresh seeds are
the same; timing differs) is in evidence/lincheck_final.log: file 46/47 First, sqlite 41/45
First, processes file 9 / sqlite 11 First, 4 kills each, every history linearizable.

## Self-test: the checker rejects broken stores

| target | histories | rejected | notes |
|---|---|---|---|
| CheckThenSetStore (check and insert in two critical sections) | 40 | 40 | 40 had a double First; the checker rejected every one |
| MarkLaggingStore (mark read, then a stale write-back: a purge's raise is lost) | 40 | 40 | |
| 10 hand-made histories (double First, real-time order, RT-4 after purge, mark going back, refusal at an unraised mark, pending/Unavailable cases) | 10 | as expected | tests/linearizability.rs `self_test_hand_made_histories` |
| real sqlite with mutant m2 (check outside the IMMEDIATE transaction) | 1 (first seed) | 1 | `NOT LINEARIZABLE ... recorded first: true` (evidence/m2.log) |

A first-run failure was a harness bug, not a store bug: two tests shared one store directory;
fixed by keying the directory on the configuration (the checker correctly rejected the mixed
history, which is evidence of its sensitivity).

## Limits

Bounded sampling, not a proof: a store bug that needs a longer or rarer interleaving can be
missed. Pending/Unavailable relaxation is sound but weaker. Power loss is not modelled
(see crash_matrix.md). The wall-clock ceiling (`MAX_AHEAD_OF_WALL_MS`) is outside the spec.
