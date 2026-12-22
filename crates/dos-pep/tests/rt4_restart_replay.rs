//! RT-4: grant at t=0, purge with a later `now`, restart (fresh Pep, reopened store),
//! replay the same signed decision with the old `now`. Must be refused.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;
use common::*;
use dos_core::verdict::Verdict;
use dos_pep::{Pep, Request};
use dos_store::FileSpentStore;
use std::sync::atomic::Ordering;

fn run_once(env: &Env, dir: &std::path::Path, bytes: &[u8], sig: &str, now: i64) -> bool {
    let store = FileSpentStore::open(dir).unwrap();
    let pep = Pep::new(&env.keys, &env.rev, &store, &env.audit);
    let req = Request {
        decision: bytes,
        signature: sig,
        action: ACTION.as_bytes(),
        token_id: "tok-1",
        now_unix_ms: now,
        authority: Verdict::Allow,
        evaluators: &[],
    };
    let r = pep.execute(&req, |_p| {
        env.effects.fetch_add(1, Ordering::SeqCst);
        Ok::<(), ()>(())
    });
    r.is_ok()
}

#[test]
fn replay_after_purge_and_restart_is_refused() {
    let env = Env::new();
    let dir = std::env::temp_dir().join(format!("rt4-replay-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let dec = Dec::allow();
    let bytes = dec.json().into_bytes();
    let sig = env.sign(&dec);

    assert!(run_once(&env, &dir, &bytes, &sig, NOW), "first grant");
    // time passes beyond expiry; operator purges with the real clock
    let purged = FileSpentStore::open(&dir)
        .unwrap()
        .purge_expired(EXPIRES + 1)
        .unwrap();
    assert_eq!(purged, 1);
    // restart: new Pep (high-water = MIN), reopened store. Same request, old now.
    let second = run_once(&env, &dir, &bytes, &sig, NOW);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        !second,
        "double spend: replay after purge+restart was granted"
    );
    assert_eq!(env.effect_count(), 1, "effect ran twice");
}
