# Design: durable PEP clock (fix for RT-4)

## Goal

Close RT-4 (S1; S0 once a request-supplied `now` is wired): grant at `NOW`,
`purge_expired(EXPIRES + 1)`, restart (new `Pep`, reopened `FileSpentStore`), replay the
same decision and token at `NOW`: today it is granted again. Test:
`crates/dos-pep/tests/rt4_restart_replay.rs` (red-team branch `rt/pep-restart-replay`,
added unchanged, sha256 `074e4240...b280`).

Causes:

1. `Pep.high_water` starts at `i64::MIN` and lives only in memory (`dos-pep/src/lib.rs`).
2. `now` comes only from `Request::now_unix_ms`, and the expiry check (`check.rs`, rows
   18-19) trusts the clamped value, which after a restart is the caller's value.
3. `purge_expired(now)` deletes records using a caller-supplied `now` that nothing
   remembers, so a deleted record can be recreated by a later spend with an earlier `now`.

Out of scope: wiring a wall clock into the PEP (it stays clock-free), the gateway's
consent clock, `gate.rs` (being rewritten on `refine/pep`), the refusal table rows.

## Invariants

- **(a) durable mark.** Each durable spent store keeps a high-water mark `M` next to its
  records (file store: `<dir>/.dos-spent.clock`; sqlite: table `clock`, same database). It
  only rises. It is written durably (file: write temp, fsync, rename, fsync dir; sqlite:
  committed transaction, `synchronous=FULL`).
- **(b) clamp.** The PEP uses `now = max(request now, in-memory mark, durable M)` for every
  check. A request `now` below `M` is clamped up, not refused (see choice below).
- **(c) purge below the durable mark only.** A purge deletes a record only after `M` is
  durably above its expiry: it computes the records with `expiry < cutoff`, raises `M` to
  `max(M, largest deleted expiry + 1)`, commits that, and only then deletes. There is no
  reachable state (crash included) where a record is gone and `M <= its expiry`.
- **(d) one transaction.** `try_spend_at(token, expires_at, now)` raises `M` to
  `max(M, now)`, refuses when `M >= expires_at` (never creating or extending the record),
  and otherwise spends, all under one exclusive section: the store lock (file) or one
  `BEGIN IMMEDIATE` transaction (sqlite). A purge takes the same lock, so it cannot run
  between the mark check and the spend.

From (c) and (d): a spend after a purge sees `M > expiry` for every deleted record, so a
deleted token can never be spent `First` again, whatever `now` the caller sends, after any
number of restarts.

## Approaches

- **A. Reuse the gateway's `HighWaterClock::persistent`** (`dos-gateway/src/consent.rs`):
  one mark file, written before use, loaded at restart. The rule is right, but the clock
  lives in `dos-gateway` (the PEP and the store cannot depend on it), it reads its own wall
  clock (the PEP must stay clock-free), and its mark file is separate from the spent
  records: a purge and a mark write in two files with no shared lock leave the window RT-4
  exploits (purge deletes, a spender reads an old mark before the new one lands). It cannot
  meet (c) or (d).
- **B. Keep the mark inside the spent store**, with the same lock or transaction as the
  records, and give the store trait two methods (`high_water`, `try_spend_at`) with
  defaults, so the PEP reads the durable mark before checking and spends with the mark in
  one step.

**Choice: B.** It is the only one that makes the mark and the records one atomic unit.
It keeps E-B9's single rule ("a time already seen is never undone, across restarts; an
unreadable mark fails closed") as the same rule, enforced where the data is. The gateway
clock should later feed the PEP's request `now` (it already applies RV4-1's skew bound);
then both clocks obey the same rule and the store mark is the backstop.

### (b) clamp or refuse

Clamp. The in-memory mark already clamps (`attacks.rs::clock_moved_backwards_cannot_revive_expired_token`
expects `Expired`, not a new code), so the durable mark extends an existing, tested
semantic across restarts instead of adding a refusal code (which would change the refusal
table that `refine/pep` is rewriting). Clamping is fail-closed for every time check that
matters for safety: expiry, revocation and key validity are monotone in `now`. The only
check that clamping relaxes is "not yet valid" (`issued_at > now`), and only up to a time
the store has already durably accepted as real.

### Bounds on raising the mark (E-A8, RV4-1, E-B9)

A durable mark that goes too far ahead would refuse every token until the clock catches
up (a fail-closed outage, not a bypass). The store reads the host wall clock (E-A8: trusted
at startup) and never raises `M` above `wall + 5 min` (RV4-1's wall arm and skew):

- `try_spend_at` with `now > wall + 5 min` (and above `M`) refuses `Unavailable`; the PEP
  refuses `spent_store_unavailable`. An unreadable wall clock (before the epoch) refuses.
- `purge_expired(now)` uses `cutoff = min(now, wall + 5 min)`: records with a later expiry
  are kept (keeping is always safe). The existing tests call `purge_expired(i64::MAX)`;
  that still purges everything that has really expired.
- Since a purge raises `M` only to the largest expiry it deleted plus one (not to its
  `now`), a purge with a huge `now` does not push the mark into the future.

RV4-1's `high-water + elapsed` arm and E-B9's 400-day cap need a per-process base reading;
they belong to the gateway's clock, which produces the request `now`. With the wall bound
above, a store mark cannot exceed `wall + 5 min` in any case.

### Compatibility

- `SpentStore::try_spend` is unchanged (lock-free first spend, as the store tests
  require). It has no `now`, so it cannot check expiry; the PEP no longer calls it.
- New trait methods have defaults (`high_water` = `Ok(None)`, `try_spend_at` = `try_spend`
  plus the caller's `now`), so existing test stores compile unchanged. A third-party store
  that keeps the defaults keeps today's in-memory-only semantics; documented as a residual.
- `MemorySpentStore` (single process) also keeps a mark, so its purge cannot be undone by
  the same process either.
- `check.rs` is untouched; the change in `dos-pep` is `lib.rs::execute` (mark read before
  the checks, `try_spend_at` instead of `try_spend`, `Expired` if the store's mark has
  passed the expiry).

## Failure modes (each refuses)

| Failure | Result |
|---|---|
| Mark file or row unreadable, corrupt or non-canonical | `Unavailable` -> `spent_store_unavailable` |
| Mark write fails (disk full, rename fails) | `Unavailable`; nothing spent |
| Crash after the mark write, before the spend | mark raised, token unspent: one later grant, no double |
| Crash after the spend, mark write lost (older writer) | purge raises the mark itself before deleting |
| Leftover `.tmp-` mark file | ignored; removed by the next purge |
| Purge races a spend | serialized by the lock / transaction |
| Request `now` far in the future | `bad_time` (`> time_ceiling()`, wall + 5 min) before any mark moves (RV42-1) |
| Mark raised by another process between clock read and spend | checks re-run at the returned mark; a lapse refuses |
| Wall clock unreadable | refused |

## Test plan

Unchanged red-team test: `rt4_restart_replay.rs::replay_after_purge_and_restart_is_refused`
(fails before, passes after). New, in `crates/dos-pep/tests/durable_clock.rs` and
`crates/dos-store/tests/clock.rs`:

- restart with the clock rolled back (revoked-then-restart and expired-then-restart);
- purge with a huge `now`, then a rolled-back request: refused; an unexpired token still works;
- concurrent processes (re-exec of the test binary) spending one token across a restart:
  exactly one grant in total;
- crash between the spend and the mark write (both orders, simulated by file states) and a
  torn mark file (refuses);
- store level, both backends: mark durable across reopen, purge raises the mark before
  deleting, `try_spend_at` refuses at or after the mark, far-future `now` refused.
