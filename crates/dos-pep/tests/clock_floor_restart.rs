//! F1 round 6 trace (a): a call refused before the store still moves time forward, and
//! that time survives a restart. Grant at 0 for a token that expired at 100 must not
//! follow a refused call at 2000.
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

fn short_token() -> Dec {
    Dec::allow()
        .set("issued_at_ms", "0")
        .set("token_expires_at_ms", "100")
}

fn call<S: SpentStore>(env: &Env, store: &S, now: i64) -> Result<(), Code> {
    let dec = short_token();
    let bytes = dec.json().into_bytes();
    let sig = env.sign(&dec);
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
fn refused_call_time_survives_restart_file() {
    let env = Env::new();
    let dir = std::env::temp_dir().join(format!("dos-floor-a-file-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    // Refused before the store (expired): no spend happens.
    assert_eq!(
        call(&env, &FileSpentStore::open(&dir).unwrap(), 2_000),
        Err(Code::Expired)
    );
    // Restart, clock rolled back to 50.
    let second = call(&env, &FileSpentStore::open(&dir).unwrap(), 50);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        second,
        Err(Code::Expired),
        "expired token granted after restart"
    );
    assert_eq!(env.effect_count(), 0);
}

#[test]
fn refused_call_time_survives_restart_sqlite() {
    let env = Env::new();
    let dir = std::env::temp_dir().join(format!("dos-floor-a-sql-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let db = dir.join("spent.db");
    assert_eq!(
        call(&env, &SqliteSpentStore::open(&db).unwrap(), 2_000),
        Err(Code::Expired)
    );
    let second = call(&env, &SqliteSpentStore::open(&db).unwrap(), 50);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        second,
        Err(Code::Expired),
        "expired token granted after restart"
    );
    assert_eq!(env.effect_count(), 0);
}
