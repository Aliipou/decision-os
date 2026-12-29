//! D-03: one expiry convention across the decision-os trust path, at the boundary instant.
//! Valid iff `now < expires_at` (exclusive), unsigned milliseconds since the epoch. Each
//! check that decides whether something time-bound still counts is pinned here at
//! `expires_at - 1` (live) and `expires_at` (expired):
//! the approval ledger (`approval_live`), the spent store's durable mark (`try_spend_at`),
//! and the authority/PEP checks, which have their own boundary tests
//! (`dos-authority/tests/chain.rs::expiry_boundary_instants`,
//! `dos-pep/tests/redteam_pep.rs::rt_hold_expiry_boundary_negative_now_and_epoch`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::time::Duration;

use dos_core::store::SpentStore;
use dos_gateway::trusted::approval_live;
use dos_store::SqliteSpentStore;

#[test]
fn approval_ledger_is_exclusive_at_expiry_in_milliseconds() {
    let created_s: u64 = 1_800_000_000;
    let ttl = Duration::from_millis(60_500);
    let expires = 1_800_000_000_000 + 60_500;
    assert!(approval_live(created_s, ttl, expires - 1));
    assert!(!approval_live(created_s, ttl, expires));
    assert!(!approval_live(created_s, ttl, expires + 1));
    // Sub-second lifetimes count (the old check rounded the ttl down to whole seconds).
    assert!(approval_live(
        created_s,
        Duration::from_millis(1),
        1_800_000_000_000
    ));
    assert!(!approval_live(
        created_s,
        Duration::from_millis(999),
        1_800_000_000_999
    ));
    // Created at most 60 s in the future (clock skew), never more.
    assert!(approval_live(created_s, ttl, 1_800_000_000_000 - 60_000));
    assert!(!approval_live(created_s, ttl, 1_800_000_000_000 - 60_001));
    // Out-of-range inputs refuse.
    assert!(!approval_live(created_s, ttl, -1));
    assert!(!approval_live(u64::MAX, ttl, i64::MAX));
    assert!(!approval_live(created_s, Duration::MAX, 1_800_000_000_000));
}

#[test]
fn spent_store_mark_is_exclusive_at_expiry() {
    let dir = std::env::temp_dir().join(format!("dos-d03b-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let s = SqliteSpentStore::open(dir.join("a.sqlite")).unwrap();
    let at = s.try_spend_at("a".repeat(32).as_str(), 1_000, 999).unwrap();
    assert!(at.high_water < 1_000, "live one ms before expiry");
    let s = SqliteSpentStore::open(dir.join("b.sqlite")).unwrap();
    let at = s
        .try_spend_at("b".repeat(32).as_str(), 1_000, 1_000)
        .unwrap();
    assert!(at.high_water >= 1_000, "expired at the expiry instant");
    let _ = std::fs::remove_dir_all(&dir);
}
