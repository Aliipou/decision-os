# Status: durable PEP clock (RT-4 fix)

Branch `fix/pep-durable-clock` (from `origin/rust/integrate`). Design:
`design/pep-durable-clock.md`.

## What changed

- `dos-core/src/store.rs`: `SpentStore` gets `high_water()` and `try_spend_at(token,
  expires_at, now) -> SpendAt { spend, high_water }`. Both have defaults (no durable mark),
  so existing implementations and tests compile unchanged.
- `dos-store`: `FileSpentStore` keeps `.dos-spent.clock` (`dos-clock-v1 <ms>\n`, temp +
  fsync + rename + dir fsync, under the store lock); `SqliteSpentStore` keeps table
  `clock` in the same database, read and written in the spend's or purge's `BEGIN
  IMMEDIATE` transaction; `MemorySpentStore` keeps an in-memory mark. `try_spend_at`
  raises the mark (refusing a raise above `wall + 5 min`), refuses a token whose expiry
  is at or below the mark without creating or extending its record, and spends otherwise.
  `purge_expired` uses `cutoff = min(now, wall + 5 min)` and raises the mark to the
  largest deleted expiry + 1 before deleting. `try_spend` is unchanged (lock-free).
- `dos-pep/src/lib.rs`: `now = max(request now, in-memory mark, durable mark)` (clamp);
  an unreadable mark refuses `spent_store_unavailable`; the spend is `try_spend_at`, and a
  returned mark at or past the expiry refuses `expired`. `check.rs` and `gate.rs` untouched.

## Evidence

Red-team test added unchanged (commit cherry-picked from `rt/pep-restart-replay`):
`sha256(crates/dos-pep/tests/rt4_restart_replay.rs) =
074e42402c631d581b888f8d5185a2f48308c053aa3e6be3c60ab0a53166b280`, same as on the
red-team branch.

Before the fix (`cargo +1.96.0-x86_64-pc-windows-gnu test -p dos-pep --test rt4_restart_replay`):

```
thread 'replay_after_purge_and_restart_is_refused' panicked at crates\dos-pep\tests\rt4_restart_replay.rs:55:5:
double spend: replay after purge+restart was granted
test result: FAILED. 0 passed; 1 failed
exit=101
```

After the fix: `test replay_after_purge_and_restart_is_refused ... ok`, exit 0.

New tests (`crates/dos-pep/tests/durable_clock.rs`, `crates/dos-store/tests/clock.rs`)
use the new API, so before the fix they do not compile; their behavioural core (purge,
restart, rolled-back `now`) is the RT-4 sequence, which fails before. Gate results: see the
PR description.

## Not done / residual risks

- A `SpentStore` that keeps the default methods has no durable mark (today's behaviour).
  Only the three in-tree stores override them.
- A refused call does not persist its `now`; only spends and purges move the durable mark.
- RV4-1's `high-water + elapsed` arm and E-B9's 400-day cap are not applied in the store
  (no per-process base); the wall bound caps the mark at `wall + 5 min` instead. The
  gateway clock should produce the request `now` once the PEP is wired.
- The file store's PEP spend now takes the store lock (one extra fsync+rename when the
  mark rises): slower than the lock-free plain spend.
- SQLite crash between mark and spend is not simulated (one transaction by construction).
