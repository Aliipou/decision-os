//! Concurrency stress for the approval record (`dos_ui::approvals`).
//!
//! The proxy polls a record with `state` while a human resolves it with `resolve` (another
//! process: `decision-os approve`, or the dashboard) and `decision-os approvals` lists it.
//! Invariants pinned here:
//! - a pending record is resolved at most once, however many resolvers race;
//! - a record that exists is never seen as missing/unreadable by a poller or a listing just
//!   because a resolver is replacing it (on Windows a reader racing the rename);
//! - a resolver racing a poller succeeds (the approval is not lost);
//! - a half-written or unreadable record never reads as approved.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use dos_ui::approvals::{pending, record_path, resolve, state, write_pending};

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dos-approval-race-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

const ID: &str = "ask-0123456789abcdef";

/// Many resolvers race on one pending record: exactly one wins, and the final state is the
/// winner's.
#[test]
fn a_pending_record_is_resolved_at_most_once() {
    let dir = tmpdir("once");
    let mut doubles = 0;
    let mut none = 0;
    for round in 0..100 {
        write_pending(&dir, ID, "s", "write_file", "ask").unwrap();
        let n = 8;
        let barrier = Arc::new(Barrier::new(n));
        let wins = Arc::new(AtomicUsize::new(0));
        let approves = Arc::new(AtomicUsize::new(0));
        let hs: Vec<_> = (0..n)
            .map(|i| {
                let (dir, barrier, wins, approves) =
                    (dir.clone(), barrier.clone(), wins.clone(), approves.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    let approve = i % 2 == 0;
                    if resolve(&dir, ID, approve).is_some() {
                        wins.fetch_add(1, Ordering::SeqCst);
                        if approve {
                            approves.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
        let w = wins.load(Ordering::SeqCst);
        if w > 1 {
            doubles += 1;
        }
        if w == 0 {
            none += 1;
        }
        // The stored decision is the single winner's.
        if w == 1 {
            let want = if approves.load(Ordering::SeqCst) == 1 {
                "approved"
            } else {
                "denied"
            };
            let p = record_path(&dir, ID).unwrap();
            assert_eq!(state(&p).as_deref(), Some(want), "round {round}");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        doubles, 0,
        "a record was resolved twice in {doubles}/100 rounds"
    );
    assert_eq!(none, 0, "no resolver won in {none}/100 rounds");
}

/// A poller (the proxy's wait loop) reads the record in a tight loop while a resolver
/// replaces it. The poller must never see "missing/unreadable" (the proxy treats that as
/// Unavailable and deletes the record), and the resolver must never fail.
#[test]
fn a_resolver_racing_a_poller_is_not_lost() {
    let dir = tmpdir("poll");
    let path = record_path(&dir, ID).unwrap();
    let mut failed_resolves = 0;
    let mut blind_reads = 0usize;
    for _ in 0..200 {
        write_pending(&dir, ID, "s", "write_file", "ask").unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let blind = Arc::new(AtomicUsize::new(0));
        let pollers: Vec<_> = (0..3)
            .map(|_| {
                let (p, stop, blind) = (path.clone(), stop.clone(), blind.clone());
                std::thread::spawn(move || {
                    while !stop.load(Ordering::SeqCst) {
                        match state(&p).as_deref() {
                            Some("pending" | "approved") => {}
                            _ => {
                                blind.fetch_add(1, Ordering::SeqCst);
                            }
                        }
                    }
                })
            })
            .collect();
        std::thread::sleep(Duration::from_millis(2));
        if resolve(&dir, ID, true).is_none() {
            failed_resolves += 1;
        }
        std::thread::sleep(Duration::from_millis(2));
        stop.store(true, Ordering::SeqCst);
        for h in pollers {
            h.join().unwrap();
        }
        blind_reads += blind.load(Ordering::SeqCst);
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        failed_resolves, 0,
        "resolve failed against a poller {failed_resolves}/200"
    );
    assert_eq!(
        blind_reads, 0,
        "an existing record read as missing {blind_reads} times"
    );
}

/// `decision-os approvals` lists a pending record while the proxy polls it and other records
/// in the directory are being resolved (temp files appear and are renamed). The pending
/// record must always be listed, and temp files never are.
#[test]
fn a_listing_never_misses_a_pending_record_under_churn() {
    let dir = tmpdir("list");
    write_pending(&dir, ID, "s", "write_file", "ask").unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let mut hs = Vec::new();
    {
        let (p, stop) = (record_path(&dir, ID).unwrap(), stop.clone());
        hs.push(std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                let _ = state(&p);
            }
        }));
    }
    for t in 0..2 {
        let (dir, stop) = (dir.clone(), stop.clone());
        hs.push(std::thread::spawn(move || {
            let mut i = 0u32;
            while !stop.load(Ordering::SeqCst) {
                let other = format!("ask-churn{t}x{i}");
                write_pending(&dir, &other, "s", "t", "r").unwrap();
                let _ = resolve(&dir, &other, i % 2 == 0);
                let _ = std::fs::remove_file(record_path(&dir, &other).unwrap());
                i = i.wrapping_add(1);
            }
        }));
    }
    let end = Instant::now() + Duration::from_secs(3);
    let mut missed = 0;
    let mut scans = 0;
    while Instant::now() < end {
        let l = pending(&dir);
        scans += 1;
        if !l.iter().any(|p| p.id == ID) {
            missed += 1;
        }
        assert!(l.iter().all(|p| p.id.starts_with("ask-")), "{l:?}");
    }
    stop.store(true, Ordering::SeqCst);
    for h in hs {
        h.join().unwrap();
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        missed, 0,
        "pending record missing from {missed}/{scans} listings"
    );
}

/// A half-written or truncated record (a crash mid-write, a planted file) never reads as
/// approved, can never be resolved, and is never listed.
#[test]
fn a_half_written_record_never_counts_as_approved() {
    let dir = tmpdir("half");
    let path = record_path(&dir, ID).unwrap();
    let full = format!(
        r#"{{"id":"{ID}","server":"s","tool":"t","reason":"r","state":"approved","created_unix":1}}"#
    );
    for cut in 0..full.len() {
        std::fs::write(&path, &full.as_bytes()[..cut]).unwrap();
        assert_ne!(state(&path).as_deref(), Some("approved"), "cut {cut}");
        assert!(resolve(&dir, ID, true).is_none(), "cut {cut}");
        assert!(pending(&dir).is_empty(), "cut {cut}");
    }
    // A leftover temp file from a crashed writer is not a record either.
    let pend = full.replace("approved", "pending");
    std::fs::write(dir.join(format!("{ID}.json.1234.tmp")), &pend).unwrap();
    let _ = std::fs::remove_file(&path);
    assert!(state(&path).is_none());
    assert!(resolve(&dir, ID, true).is_none());
    assert!(pending(&dir).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}
