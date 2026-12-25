//! RV42: the in-memory high-water mark is raised before the store's wall+5min cap applies,
//! so one request with a far-future `now` makes this Pep refuse every honest token as
//! expired until restart. The durable mark is capped; the instance mark is not.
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

#[test]
fn far_future_now_does_not_poison_instance_clock() {
    let env = Env::new();
    let dir = std::env::temp_dir().join(format!("rv42-poison-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store = FileSpentStore::open(&dir).unwrap();
    let pep = Pep::new(&env.keys, &env.rev, &store, &env.audit);
    let dec = Dec::allow();
    let bytes = dec.json().into_bytes();
    let sig = env.sign(&dec);
    let mk = |now: i64| Request {
        decision: &bytes,
        signature: &sig,
        action: ACTION.as_bytes(),
        token_id: "tok-1",
        now_unix_ms: now,
        authority: Verdict::Allow,
        evaluators: &[],
    };
    // Caller with a bad clock: now ~ year 2253 (inside the safe-integer range).
    let _ = pep.execute(&mk(8_000_000_000_000_000), |_p| Ok::<(), ()>(()));
    // Honest request with the real time must still be grantable.
    let r = pep.execute(&mk(NOW), |_p| {
        env.effects.fetch_add(1, Ordering::SeqCst);
        Ok::<(), ()>(())
    });
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        r.is_ok(),
        "honest token refused after far-future now: {:?}",
        r.err().map(|e| e.code)
    );
}
