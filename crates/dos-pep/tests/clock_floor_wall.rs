//! F1 round 6 trace (b): with the wall-clock floor on (E-A8: the host clock is trusted
//! at startup), a caller's `now` below the wall clock is raised to it, so a fresh store
//! cannot be told "it is 1970" to revive a long-expired token.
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
use std::sync::atomic::Ordering;

fn wall_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(0))
}

fn call<S: SpentStore>(env: &Env, store: &S, dec: &Dec, now: i64) -> Result<(), Code> {
    let bytes = dec.json().into_bytes();
    let sig = env.sign(dec);
    let pep = Pep::new(&env.keys, &env.rev, store, &env.audit);
    let req = Request {
        decision: &bytes,
        signature: &sig,
        action: ACTION.as_bytes(),
        token_id: "tok-1",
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

#[test]
fn caller_now_below_wall_is_raised_file() {
    let env = Env::new();
    let dir = std::env::temp_dir().join(format!("dos-floor-b-file-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store = FileSpentStore::open(&dir).unwrap().with_wall_floor();
    let old = Dec::allow()
        .set("issued_at_ms", "0")
        .set("token_expires_at_ms", "100");
    let r = call(&env, &store, &old, 0);
    assert_eq!(
        r,
        Err(Code::Expired),
        "caller now=0 accepted on a fresh store"
    );
    // A token valid at the real time still runs.
    let live = Dec::allow()
        .set("issued_at_ms", "0")
        .set("token_expires_at_ms", &(wall_ms() + 3_600_000).to_string());
    let r2 = call(&env, &store, &live, 0);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(r2, Ok(()));
    assert_eq!(env.effect_count(), 1);
}

#[test]
fn caller_now_below_wall_is_raised_sqlite() {
    let env = Env::new();
    let dir = std::env::temp_dir().join(format!("dos-floor-b-sql-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store = SqliteSpentStore::open(dir.join("spent.db"))
        .unwrap()
        .with_wall_floor();
    let old = Dec::allow()
        .set("issued_at_ms", "0")
        .set("token_expires_at_ms", "100");
    let r = call(&env, &store, &old, 0);
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(r, Err(Code::Expired));
    assert_eq!(env.effect_count(), 0);
}
