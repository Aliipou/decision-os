//! The durable high-water mark (design/pep-durable-clock.md): stored with the records,
//! raised with a spend in one atomic step, raised by a purge before it deletes, bounded
//! by the wall clock, and fail closed when unreadable.
mod common;
use common::*;
use dos_store::{
    FileSpentStore, MAX_AHEAD_OF_WALL_MS, Spend, SpendAt, SpentStore, SqliteSpentStore, StoreError,
};
use std::sync::atomic::{AtomicBool, Ordering};

fn wall_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(0))
}

fn at(spend: Spend, high_water: i64) -> Result<SpendAt, StoreError> {
    Ok(SpendAt { spend, high_water })
}

#[test]
fn mark_is_durable_across_reopen_and_never_goes_back() -> TestResult {
    for backend in BACKENDS {
        let tmp = tempfile::tempdir()?;
        {
            let s = open(backend, tmp.path()).map_err(se)?;
            assert_eq!(s.high_water(), Ok(None), "{backend:?}: fresh store");
            assert_eq!(
                s.try_spend_at("a", 10_000, 5_000),
                at(Spend::First, 5_000),
                "{backend:?}"
            );
        }
        let s = open(backend, tmp.path()).map_err(se)?;
        assert_eq!(s.high_water(), Ok(Some(5_000)), "{backend:?}: reopened");
        // A rolled-back `now` is raised to the mark.
        assert_eq!(
            s.try_spend_at("b", 10_000, 1_000),
            at(Spend::First, 5_000),
            "{backend:?}"
        );
        assert_eq!(
            s.try_spend_at("a", 10_000, 1_000),
            at(Spend::AlreadySpent, 5_000),
            "{backend:?}"
        );
        assert_eq!(s.high_water(), Ok(Some(5_000)), "{backend:?}");
    }
    Ok(())
}

#[test]
fn expired_under_the_mark_creates_nothing() -> TestResult {
    for backend in BACKENDS {
        let tmp = tempfile::tempdir()?;
        let s = open(backend, tmp.path()).map_err(se)?;
        assert_eq!(s.try_spend_at("a", 10_000, 5_000), at(Spend::First, 5_000));
        // expiry == mark: expired (the PEP refuses at now >= expiry).
        assert_eq!(
            s.try_spend_at("c", 5_000, 1),
            at(Spend::AlreadySpent, 5_000),
            "{backend:?}"
        );
        // Nothing was recorded for "c": the plain spend still finds it fresh.
        assert_eq!(s.try_spend("c", 6_000), Ok(Spend::First), "{backend:?}");
    }
    Ok(())
}

#[test]
fn purge_raises_the_mark_before_deleting() -> TestResult {
    // Later than the purge cutoff (wall + 5 min): kept.
    let keep = wall_ms() + 24 * 3600 * 1000;
    for backend in BACKENDS {
        let tmp = tempfile::tempdir()?;
        let s = open(backend, tmp.path()).map_err(se)?;
        assert_eq!(s.try_spend_at("a", 1_000, 10), at(Spend::First, 10));
        assert_eq!(s.try_spend_at("keep", keep, 10), at(Spend::First, 10));
        assert_eq!(purge(backend, tmp.path(), i64::MAX), Ok(1), "{backend:?}");
        let s = open(backend, tmp.path()).map_err(se)?;
        // Raised just past the deleted expiry, not to the purge's `now`.
        assert_eq!(s.high_water(), Ok(Some(1_001)), "{backend:?}");
        assert_eq!(
            s.try_spend_at("a", 1_000, 0),
            at(Spend::AlreadySpent, 1_001),
            "{backend:?}: purged token respent"
        );
        assert_eq!(
            s.try_spend_at("keep", keep, 0),
            at(Spend::AlreadySpent, 1_001),
            "{backend:?}"
        );
        // A purge that deletes nothing leaves the mark alone.
        assert_eq!(purge(backend, tmp.path(), 500), Ok(0), "{backend:?}");
        assert_eq!(s.high_water(), Ok(Some(1_001)), "{backend:?}");
    }
    Ok(())
}

#[test]
fn purge_cutoff_is_bounded_by_the_wall_clock() -> TestResult {
    let far = wall_ms() + 24 * 3600 * 1000;
    for backend in BACKENDS {
        let tmp = tempfile::tempdir()?;
        let s = open(backend, tmp.path()).map_err(se)?;
        assert_eq!(s.try_spend("future", far), Ok(Spend::First));
        assert_eq!(purge(backend, tmp.path(), i64::MAX), Ok(0), "{backend:?}");
        assert_eq!(s.high_water(), Ok(None), "{backend:?}");
        assert_eq!(s.try_spend("future", far), Ok(Spend::AlreadySpent));
    }
    Ok(())
}

#[test]
fn far_future_now_is_refused_and_does_not_move_the_mark() -> TestResult {
    let far = wall_ms() + MAX_AHEAD_OF_WALL_MS + 60_000;
    for backend in BACKENDS {
        let tmp = tempfile::tempdir()?;
        let s = open(backend, tmp.path()).map_err(se)?;
        assert_eq!(
            s.try_spend_at("x", i64::MAX, far),
            Err(StoreError::Unavailable),
            "{backend:?}"
        );
        assert_eq!(s.high_water(), Ok(None), "{backend:?}");
        // Inside the bound is accepted.
        let near = wall_ms();
        assert_eq!(
            s.try_spend_at("x", i64::MAX, near),
            at(Spend::First, near),
            "{backend:?}"
        );
    }
    Ok(())
}

#[test]
fn file_corrupt_or_torn_mark_fails_closed() -> TestResult {
    for body in [
        &b""[..],
        b"dos-clock-v1 50",
        b"dos-clock-v1 050\n",
        b"\xff\xfe",
        b"dos-spent-v1 5\n",
    ] {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path().join("spent");
        let s = FileSpentStore::open(&dir).map_err(se)?;
        std::fs::write(dir.join(FileSpentStore::CLOCK_FILE_NAME), body)?;
        assert_eq!(s.high_water(), Err(StoreError::Unavailable), "{body:?}");
        assert_eq!(
            s.try_spend_at("a", 10_000, 5_000),
            Err(StoreError::Unavailable),
            "{body:?}"
        );
        assert_eq!(s.purge_expired(1), Err(StoreError::Unavailable), "{body:?}");
    }
    Ok(())
}

#[test]
fn file_leftover_mark_temp_is_ignored_and_purged() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().join("spent");
    let s = FileSpentStore::open(&dir).map_err(se)?;
    let stale = dir.join(".tmp-clock-1-1");
    std::fs::write(&stale, b"dos-clock-v1 99999999\n")?;
    assert_eq!(s.high_water(), Ok(None));
    assert_eq!(s.try_spend_at("a", 10_000, 5_000), at(Spend::First, 5_000));
    s.purge_expired(1).map_err(se)?;
    assert!(!stale.exists());
    assert_eq!(s.high_water(), Ok(Some(5_000)));
    Ok(())
}

#[test]
fn sqlite_non_integer_mark_fails_closed() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let db = tmp.path().join("spent.db");
    drop(SqliteSpentStore::open(&db).map_err(se)?);
    {
        let c = rusqlite::Connection::open(&db)?;
        c.execute("INSERT INTO clock (id, mark) VALUES (0, 'soon')", [])?;
    }
    assert_eq!(
        SqliteSpentStore::open(&db).err(),
        Some(StoreError::Unavailable)
    );
    Ok(())
}

/// Spenders racing a purger that keeps purging with a huge `now`: whatever the
/// interleaving, a purged token is never spent `First` again and the live one once.
#[test]
fn purge_racing_spend_at_never_respends() -> TestResult {
    const SPENDERS: usize = 12;
    for backend in BACKENDS {
        for round in 0..10 {
            let tmp = tempfile::tempdir()?;
            let stores = (0..SPENDERS)
                .map(|_| open(backend, tmp.path()))
                .collect::<Result<Vec<_>, _>>()
                .map_err(se)?;
            let first = stores.first().ok_or_else(|| fail("no store"))?;
            assert_eq!(first.try_spend_at("old", 100, 10), at(Spend::First, 10));
            let stop = AtomicBool::new(false);
            let (results, errors) = std::thread::scope(|s| {
                let purger = s.spawn(|| {
                    let mut errors = 0u32;
                    loop {
                        if purge(backend, tmp.path(), i64::MAX).is_err() {
                            errors += 1;
                        }
                        if stop.load(Ordering::SeqCst) {
                            break;
                        }
                    }
                    errors
                });
                let results = race(SPENDERS, |i| match stores.get(i) {
                    // Even indexes replay the old token with a rolled-back now.
                    Some(st) if i % 2 == 0 => st.try_spend_at("old", 100, 10).map(|a| a.spend),
                    Some(st) => st.try_spend_at("new", 1_000_000, 10).map(|a| a.spend),
                    None => Err(StoreError::Unavailable),
                });
                stop.store(true, Ordering::SeqCst);
                (results, purger.join().unwrap_or(u32::MAX))
            });
            assert_eq!(errors, 0, "{backend:?} round {round}");
            let (firsts, _, errs) = tally(&results);
            assert_eq!(errs, 0, "{backend:?} round {round}: {results:?}");
            assert_eq!(firsts, 1, "{backend:?} round {round}: {results:?}");
            for (i, r) in results.iter().enumerate() {
                if i % 2 == 0 {
                    assert_eq!(*r, Ok(Spend::AlreadySpent), "{backend:?} round {round}");
                }
            }
        }
    }
    Ok(())
}
