//! The PEP's clock survives restarts (design/pep-durable-clock.md, RT-4 follow-ups):
//! a restart with the clock rolled back, a purge with a huge `now`, concurrent processes
//! across a restart, and crashes between the spend and the mark write.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;
use common::*;
use dos_core::store::SpentStore;
use dos_core::verdict::Verdict;
use dos_pep::{Code, Pep, Request};
use dos_store::{FileSpentStore, SqliteSpentStore};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

const FAR_EXPIRY: i64 = 9_000_000_000_000_000; // < 2^53, after any wall clock

fn dec_for(token: &str, expires: i64) -> Dec {
    Dec::allow()
        .set("token_id", &format!("\"{token}\""))
        .set("token_expires_at_ms", &expires.to_string())
}

/// One call through a fresh `Pep` (a "process start") over `store`.
fn call<S: SpentStore>(env: &Env, store: &S, dec: &Dec, now: i64) -> Result<(), Code> {
    let bytes = dec.json().into_bytes();
    let sig = env.sign(dec);
    let token = dec
        .0
        .iter()
        .find(|(k, _)| k == "token_id")
        .map(|(_, v)| v.trim_matches('"').to_string())
        .unwrap();
    let pep = Pep::new(&env.keys, &env.rev, store, &env.audit);
    let req = Request {
        decision: &bytes,
        signature: &sig,
        action: ACTION.as_bytes(),
        token_id: &token,
        now_unix_ms: now,
        authority: Verdict::Allow,
        evaluators: &[],
    };
    pep.execute(&req, |_p| {
        env.effects.fetch_add(1, Ordering::SeqCst);
        Ok::<(), ()>(())
    })
    .map(|_| ())
    .map_err(|r| r.code)
}

fn file_store(dir: &Path) -> FileSpentStore {
    FileSpentStore::open(dir).unwrap()
}

fn tmp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dos-pep-clock-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn wall_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(0))
}

#[test]
fn restart_with_clock_rolled_back_cannot_revive_expiry_file() {
    let env = Env::new();
    let dir = tmp_dir("rollback-file");
    // A grant at a time past EXPIRES makes that time durable...
    assert_eq!(
        call(
            &env,
            &file_store(&dir),
            &dec_for("late", EXPIRES * 10),
            EXPIRES + 5
        ),
        Ok(())
    );
    // ...then every restart, even with the clock back at NOW, checks against it.
    for _ in 0..3 {
        assert_eq!(
            call(&env, &file_store(&dir), &dec_for("fresh", EXPIRES), NOW),
            Err(Code::Expired),
            "rolled-back clock revived an expired token after restart"
        );
    }
    assert_eq!(file_store(&dir).high_water(), Ok(Some(EXPIRES + 5)));
    assert_eq!(env.effect_count(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn restart_with_clock_rolled_back_cannot_revive_expiry_sqlite() {
    let env = Env::new();
    let dir = tmp_dir("rollback-sqlite");
    let db = dir.join("spent.db");
    // The first grant records EXPIRES + 1000 as the mark.
    assert_eq!(
        call(
            &env,
            &SqliteSpentStore::open(&db).unwrap(),
            &dec_for("a", EXPIRES + 2_000),
            EXPIRES + 1_000
        ),
        Ok(())
    );
    drop(SqliteSpentStore::open(&db).unwrap());
    assert_eq!(
        call(
            &env,
            &SqliteSpentStore::open(&db).unwrap(),
            &dec_for("b", EXPIRES),
            NOW
        ),
        Err(Code::Expired)
    );
    assert_eq!(env.effect_count(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn purge_with_huge_now_then_rollback_is_refused_and_not_bricked() {
    let env = Env::new();
    let dir = tmp_dir("hugepurge");
    let tok = dec_for("tok-1", EXPIRES);
    assert_eq!(call(&env, &file_store(&dir), &tok, NOW), Ok(()));
    assert_eq!(file_store(&dir).purge_expired(i64::MAX), Ok(1));
    // Replay with the old clock, after a restart: refused.
    assert_eq!(
        call(&env, &file_store(&dir), &tok, NOW),
        Err(Code::Expired),
        "purged token respent with a rolled-back now"
    );
    // The huge `now` did not push the mark into the future: an unexpired token still runs.
    assert_eq!(file_store(&dir).high_water(), Ok(Some(EXPIRES + 1)));
    assert_eq!(
        call(
            &env,
            &file_store(&dir),
            &dec_for("tok-2", EXPIRES * 10),
            NOW
        ),
        Ok(())
    );
    assert_eq!(env.effect_count(), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn purge_with_huge_now_then_rollback_sqlite() {
    let env = Env::new();
    let dir = tmp_dir("hugepurge-sqlite");
    let db = dir.join("spent.db");
    let tok = dec_for("tok-1", EXPIRES);
    assert_eq!(
        call(&env, &SqliteSpentStore::open(&db).unwrap(), &tok, NOW),
        Ok(())
    );
    assert_eq!(
        SqliteSpentStore::open(&db).unwrap().purge_expired(i64::MAX),
        Ok(1)
    );
    assert_eq!(
        call(&env, &SqliteSpentStore::open(&db).unwrap(), &tok, NOW),
        Err(Code::Expired)
    );
    assert_eq!(env.effect_count(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn far_future_now_does_not_move_the_durable_mark() {
    let env = Env::new();
    let dir = tmp_dir("farfuture");
    let far = wall_ms() + 24 * 3600 * 1000;
    // Reaches the store (expiry later still): the store refuses the raise.
    assert_eq!(
        call(&env, &file_store(&dir), &dec_for("x", FAR_EXPIRY), far),
        Err(Code::SpentStoreUnavailable)
    );
    assert_eq!(file_store(&dir).high_water(), Ok(None));
    // After a restart the PEP works at the real time.
    assert_eq!(
        call(&env, &file_store(&dir), &dec_for("x", FAR_EXPIRY), NOW),
        Ok(())
    );
    assert_eq!(env.effect_count(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

// --- crash between the spend and the mark write -------------------------------------

#[test]
fn crash_after_mark_before_marker_grants_once() {
    // State left by a crash after the mark write and before the marker: mark only.
    let env = Env::new();
    let dir = tmp_dir("crash-mark-only");
    drop(file_store(&dir));
    std::fs::write(
        dir.join(FileSpentStore::CLOCK_FILE_NAME),
        format!("dos-clock-v1 {NOW}\n"),
    )
    .unwrap();
    let tok = dec_for("tok-1", EXPIRES);
    assert_eq!(call(&env, &file_store(&dir), &tok, NOW), Ok(()));
    assert_eq!(
        call(&env, &file_store(&dir), &tok, NOW),
        Err(Code::AlreadySpent)
    );
    assert_eq!(env.effect_count(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn crash_losing_the_mark_after_the_spend_cannot_double_spend() {
    // State left by a spend whose mark write was lost: marker only, no mark file.
    let env = Env::new();
    let dir = tmp_dir("crash-marker-only");
    let tok = dec_for("tok-1", EXPIRES);
    assert_eq!(call(&env, &file_store(&dir), &tok, NOW), Ok(()));
    std::fs::remove_file(dir.join(FileSpentStore::CLOCK_FILE_NAME)).unwrap();
    // The purge raises the mark itself before it deletes.
    assert_eq!(file_store(&dir).purge_expired(EXPIRES + 1), Ok(1));
    assert_eq!(
        call(&env, &file_store(&dir), &tok, NOW),
        Err(Code::Expired),
        "double spend after a lost mark write"
    );
    assert_eq!(env.effect_count(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn torn_mark_refuses_and_stale_temp_is_ignored() {
    let env = Env::new();
    let dir = tmp_dir("torn");
    drop(file_store(&dir));
    let clock = dir.join(FileSpentStore::CLOCK_FILE_NAME);
    std::fs::write(&clock, b"dos-clock-v1 50").unwrap();
    let tok = dec_for("tok-1", EXPIRES);
    assert_eq!(
        call(&env, &file_store(&dir), &tok, NOW),
        Err(Code::SpentStoreUnavailable)
    );
    assert_eq!(env.effect_count(), 0);
    // A crash mid-write leaves a temp file, never a torn mark: that is harmless.
    std::fs::remove_file(&clock).unwrap();
    std::fs::write(dir.join(".tmp-clock-7-0"), b"dos-clock-v1 9").unwrap();
    assert_eq!(call(&env, &file_store(&dir), &tok, NOW), Ok(()));
    assert_eq!(env.effect_count(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

// --- concurrent processes across a restart ------------------------------------------

const CHILD_DIR: &str = "DOS_PEP_CLOCK_CHILD_DIR";

/// Child process body (run only when spawned by the test below).
#[test]
#[ignore = "child process of concurrent_processes_spend_once_across_restart"]
fn child_spend() {
    let Ok(dir) = std::env::var(CHILD_DIR) else {
        return;
    };
    let env = Env::new();
    let r = call(
        &env,
        &FileSpentStore::open(&dir).unwrap(),
        &dec_for("tok-1", EXPIRES),
        NOW,
    );
    println!(
        "CHILD-RESULT {}",
        if r.is_ok() { "granted" } else { "refused" }
    );
}

fn spawn_round(dir: &Path, n: usize) -> usize {
    let exe = std::env::current_exe().unwrap();
    let children: Vec<_> = (0..n)
        .map(|_| {
            std::process::Command::new(&exe)
                .args(["--exact", "child_spend", "--ignored", "--nocapture"])
                .env(CHILD_DIR, dir)
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    let mut granted = 0;
    let mut answered = 0;
    for c in children {
        let out = c.wait_with_output().unwrap();
        assert!(out.status.success(), "child failed: {out:?}");
        let text = String::from_utf8_lossy(&out.stdout);
        granted += text.matches("CHILD-RESULT granted").count();
        answered += text.matches("CHILD-RESULT ").count();
    }
    assert_eq!(answered, n, "every child must answer");
    granted
}

#[test]
fn concurrent_processes_spend_once_across_restart() {
    let dir = tmp_dir("procs");
    drop(file_store(&dir));
    assert_eq!(spawn_round(&dir, 6), 1, "exactly one process grants");
    // Time passes; the operator purges; every process restarts with the old clock.
    assert_eq!(file_store(&dir).purge_expired(EXPIRES + 1), Ok(1));
    assert_eq!(
        spawn_round(&dir, 6),
        0,
        "a process respent after purge+restart"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
