//! rt/46-v1: the persisted mark is capped by the wall ceiling even when pushed by refused calls.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
mod common;
use common::*;
use dos_core::store::SpentStore;
use dos_core::verdict::Verdict;
use dos_pep::{Code, Pep, Request};
use dos_store::{FileSpentStore, SqliteSpentStore};

fn wall() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64
}

fn junk<S: SpentStore>(env: &Env, store: &S, now: i64) -> Code {
    let dec = Dec::allow();
    let bytes = dec.json().into_bytes();
    let sig = "00".repeat(64);
    let pep = Pep::new(&env.keys, &env.rev, store, &env.audit);
    let req = Request {
        decision: &bytes, signature: &sig, action: ACTION.as_bytes(), token_id: "t",
        now_unix_ms: now, authority: Verdict::Allow, evaluators: &[],
    };
    pep.execute(&req, |_p| Ok::<(), ()>(())).map(|_| ()).unwrap_err().code
}

fn check<S: SpentStore>(env: &Env, s: &S) {
    let w = wall();
    // far future: refused, mark untouched
    assert_eq!(junk(env, s, w + 10 * 60_000), Code::BadTime);
    assert_eq!(s.high_water(), Ok(None), "over-ceiling now must not move the mark");
    // just inside the ceiling: refused (bad sig) but mark moves, bounded
    let _ = junk(env, s, w + 4 * 60_000);
    let m = s.high_water().unwrap().unwrap();
    assert!(m <= wall() + 5 * 60_000, "mark beyond ceiling: {m}");
    // many raises cannot exceed ceiling
    let _ = junk(env, s, wall() + 5 * 60_000);
    let m2 = s.high_water().unwrap().unwrap();
    assert!(m2 <= wall() + 5 * 60_000 + 1000);
}

#[test]
fn cap_file() {
    let env = Env::new();
    let d = std::env::temp_dir().join(format!("rt46-f-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    check(&env, &FileSpentStore::open(&d).unwrap());
    let _ = std::fs::remove_dir_all(&d);
}
#[test]
fn cap_sqlite() {
    let env = Env::new();
    let d = std::env::temp_dir().join(format!("rt46-s-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    check(&env, &SqliteSpentStore::open(&d.join("s.db")).unwrap());
    let _ = std::fs::remove_dir_all(&d);
}

