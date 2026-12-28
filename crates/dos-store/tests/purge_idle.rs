//! A sqlite purge with nothing to delete must not take the write lock. Before this, a
//! purger looping on an idle store held `BEGIN IMMEDIATE` back to back and could starve
//! spenders past their busy timeout (CI: purge_racing_extensions_never_drops_the_extended_record,
//! sqlite, one spender got `Unavailable`). Deterministic: another connection holds the
//! write lock; an idle purge still answers at once.
mod common;
use common::*;
use dos_store::{Spend, SpentStore, SqliteSpentStore, StoreError, StoreOptions};
use std::time::{Duration, Instant};

#[test]
fn idle_sqlite_purge_does_not_wait_for_the_write_lock() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let db = tmp.path().join("spent.db");
    let opts = StoreOptions {
        lock_timeout: Duration::from_millis(300),
    };
    let store = SqliteSpentStore::open_with(&db, opts).map_err(se)?;
    assert_eq!(store.try_spend("live", 1_000_000), Ok(Spend::First));
    let holder = rusqlite::Connection::open(&db)?;
    holder.execute_batch("BEGIN IMMEDIATE")?;
    let t = Instant::now();
    let r = store.purge_expired(100);
    let took = t.elapsed();
    holder.execute_batch("ROLLBACK")?;
    assert_eq!(r, Ok(0), "idle purge waited for the write lock ({took:?})");
    assert!(took < Duration::from_millis(250), "{took:?}");
    Ok(())
}

#[test]
fn sqlite_purge_with_work_still_refuses_when_the_lock_is_held() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let db = tmp.path().join("spent.db");
    let opts = StoreOptions {
        lock_timeout: Duration::from_millis(200),
    };
    let store = SqliteSpentStore::open_with(&db, opts).map_err(se)?;
    assert_eq!(store.try_spend("old", 10), Ok(Spend::First));
    let holder = rusqlite::Connection::open(&db)?;
    holder.execute_batch("BEGIN IMMEDIATE")?;
    let r = store.purge_expired(100);
    holder.execute_batch("ROLLBACK")?;
    assert_eq!(r, Err(StoreError::Unavailable));
    // Once the lock is free the purge does its work and raises the mark.
    assert_eq!(store.purge_expired(100), Ok(1));
    assert_eq!(store.high_water(), Ok(Some(11)));
    Ok(())
}
