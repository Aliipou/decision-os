//! RV46 suspicion: `clock()` persists the request `now` before the signature check. A
//! forged request (bad signature) claiming a time just under the store's ceiling (wall +
//! 5 min) must not push the time ahead for honest callers, neither in this process (the
//! instance mark) nor after a restart (the durable mark). The durable mark it leaves is at
//! most the host wall clock.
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
use std::path::PathBuf;
use std::sync::atomic::Ordering;

fn wall_ms() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

/// A token valid now for two more minutes.
fn token(wall: i64) -> Dec {
    Dec::allow()
        .set("issued_at_ms", &(wall - 60_000).to_string())
        .set("token_expires_at_ms", &(wall + 120_000).to_string())
}

fn forge(sig: &str) -> String {
    let mut b = sig.as_bytes().to_vec();
    b[0] = if b[0] == b'0' { b'1' } else { b'0' };
    String::from_utf8(b).unwrap()
}

fn call<S: SpentStore>(
    env: &Env,
    pep: &Pep<'_, Keys, Rev, S, Audit>,
    dec: &Dec,
    sig: &str,
    now: i64,
) -> Result<(), Code> {
    let bytes = dec.json().into_bytes();
    let req = Request {
        decision: &bytes,
        signature: sig,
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

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("rv46-forged-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn check<S: SpentStore>(open: impl Fn() -> S) {
    let env = Env::new();
    let wall = wall_ms();
    let dec = token(wall);
    let sig = env.sign(&dec);
    let ahead = wall + 240_000; // inside the ceiling (wall + 5 min), after the expiry
    {
        let store = open();
        let pep = Pep::new(&env.keys, &env.rev, &store, &env.audit);
        assert_eq!(
            call(&env, &pep, &dec, &forge(&sig), ahead),
            Err(Code::BadSignature)
        );
        let mark = store.high_water().unwrap();
        assert!(
            mark.is_some_and(|m| m <= wall_ms()),
            "forged now persisted ahead of the wall clock: {mark:?} (wall {wall})"
        );
    }
    // Same process: a forged request and then an honest one on one PEP instance.
    {
        let store = open();
        let pep = Pep::new(&env.keys, &env.rev, &store, &env.audit);
        assert_eq!(
            call(&env, &pep, &dec, &forge(&sig), ahead),
            Err(Code::BadSignature)
        );
        assert_eq!(
            call(&env, &pep, &dec, &sig, wall_ms()),
            Ok(()),
            "a forged request's now poisoned this instance's clock"
        );
    }
    assert_eq!(env.effect_count(), 1);
}

fn check_restart<S: SpentStore>(open: impl Fn() -> S) {
    let env = Env::new();
    let wall = wall_ms();
    let dec = token(wall);
    let sig = env.sign(&dec);
    {
        let store = open();
        let pep = Pep::new(&env.keys, &env.rev, &store, &env.audit);
        assert_eq!(
            call(&env, &pep, &dec, &forge(&sig), wall + 240_000),
            Err(Code::BadSignature)
        );
    }
    let store = open();
    let pep = Pep::new(&env.keys, &env.rev, &store, &env.audit);
    assert_eq!(
        call(&env, &pep, &dec, &sig, wall_ms()),
        Ok(()),
        "a forged request's now survived a restart as the durable mark"
    );
    assert_eq!(env.effect_count(), 1);
}

#[test]
fn forged_now_does_not_advance_the_clock_file() {
    let d = dir("file");
    check(|| FileSpentStore::open(&d).unwrap());
    let d2 = dir("file-restart");
    check_restart(|| FileSpentStore::open(&d2).unwrap());
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(&d2);
}

#[test]
fn forged_now_does_not_advance_the_clock_sqlite() {
    let d = dir("sql");
    check(|| SqliteSpentStore::open(d.join("spent.db")).unwrap());
    let d2 = dir("sql-restart");
    check_restart(|| SqliteSpentStore::open(d2.join("spent.db")).unwrap());
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(&d2);
}
