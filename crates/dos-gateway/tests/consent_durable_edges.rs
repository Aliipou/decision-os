//! Edge tests for the round-2 durable parts, written against cargo-mutants survivors.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use dos_consent::*;
use dos_core::sign::SigningKey;
use dos_gateway::consent::{ClockRefused, HighWaterClock, MemoryState};
use dos_gateway::{MAX_CLOCK_SKEW_MS, MemoryConsent};

const NOW: i64 = 1_800_000_000_000;
const HOUR: i64 = 3_600_000;

fn dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("consent_edges_{}_{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A clock with settable wall and monotonic readings; the first reading is NOW at mono 0.
fn clock() -> (Arc<AtomicI64>, Arc<AtomicI64>, HighWaterClock) {
    let t = Arc::new(AtomicI64::new(NOW));
    let m = Arc::new(AtomicI64::new(0));
    let (t2, m2) = (t.clone(), m.clone());
    let c = HighWaterClock::new(Arc::new(move || t2.load(Ordering::SeqCst)))
        .with_monotonic(Arc::new(move || m2.load(Ordering::SeqCst)));
    assert_eq!(c.try_now(), Ok(NOW));
    (t, m, c)
}

#[test]
fn the_bound_is_inclusive_and_has_a_drift_allowance() {
    let (t, m, c) = clock();
    m.store(HOUR, Ordering::SeqCst);
    let bound = NOW + HOUR + HOUR / 1000 + MAX_CLOCK_SKEW_MS;
    t.store(bound + 1, Ordering::SeqCst);
    assert_eq!(
        c.try_now(),
        Err(ClockRefused::Ahead {
            reading: bound + 1,
            bound
        })
    );
    t.store(bound, Ordering::SeqCst);
    assert_eq!(c.try_now(), Ok(bound));
}

#[test]
fn a_slow_clock_lowers_the_projection() {
    let (t, m, c) = clock();
    // an hour passes, the wall clock still reads NOW: the projection is re-based to NOW
    m.store(HOUR, Ordering::SeqCst);
    assert_eq!(c.try_now(), Ok(NOW));
    t.store(NOW + MAX_CLOCK_SKEW_MS + 1, Ordering::SeqCst);
    assert!(matches!(c.try_now(), Err(ClockRefused::Ahead { .. })));
}

#[test]
fn a_reading_on_the_projection_keeps_the_drift_allowance() {
    let (t, m, c) = clock();
    m.store(HOUR, Ordering::SeqCst);
    t.store(NOW + HOUR, Ordering::SeqCst);
    assert_eq!(c.try_now(), Ok(NOW + HOUR));
    let top = NOW + HOUR + HOUR / 1000 + MAX_CLOCK_SKEW_MS;
    t.store(top, Ordering::SeqCst);
    assert_eq!(c.try_now(), Ok(top));
}

#[test]
fn an_unreadable_or_signed_mark_refuses_to_start() {
    let d = dir("mark");
    // a directory where the mark file should be: a read error that is not "not found"
    let p = d.join("clock");
    std::fs::create_dir_all(&p).unwrap();
    assert!(HighWaterClock::persistent(Arc::new(|| NOW), &p).is_err());
    let p = d.join("clock2");
    std::fs::write(&p, "hw +5\n").unwrap();
    assert!(HighWaterClock::persistent(Arc::new(|| NOW), &p).is_err());
    let _ = std::fs::remove_dir_all(&d);
}

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

/// Writes one revocation through a backend and returns the receipt log path and its line.
fn one_receipt(d: &std::path::Path, stated: i64) -> (std::path::PathBuf, String) {
    let p = d.join("receipts.log");
    let _ = std::fs::remove_file(&p);
    let b = MemoryConsent::new(MemoryState::default())
        .with_receipt_log(&p)
        .unwrap();
    b.receive_revocation(
        Revocation {
            consent_id: "c1".into(),
            person: "p2".into(),
            stated_ms: stated,
        }
        .sign(&key(2), 7)
        .unwrap(),
    );
    let line = std::fs::read_to_string(&p).unwrap();
    (p, line)
}

fn opens(p: &std::path::Path) -> bool {
    MemoryConsent::new(MemoryState::default())
        .with_receipt_log(p)
        .is_ok()
}

#[test]
fn receipt_numbers_and_hex_are_strict() {
    let d = dir("strict");
    // negative times round-trip
    let (p, line) = one_receipt(&d, -5);
    assert!(line.contains(" -5 7 "), "{line}");
    let b = MemoryConsent::new(MemoryState::default())
        .with_receipt_log(&p)
        .unwrap();
    let r = b.revocations("c1").unwrap();
    assert_eq!((r[0].body.stated_ms, r[0].received_ms), (-5, 7));
    assert!(r[0].verify(&key(2).verifying_key().to_bytes()));
    drop(b);
    // a '+' sign is not a number of the format
    std::fs::write(&p, line.replace(" -5 7 ", " +5 7 ")).unwrap();
    assert!(!opens(&p));
    std::fs::write(&p, line.replace(" -5 7 ", " 5- 7 ")).unwrap();
    assert!(!opens(&p));
    // nor of the hex: "+7+2" would decode to two bytes under a lax decoder
    let (p, line) = one_receipt(&d, 5);
    let person = hex(b"p2");
    assert!(line.contains(&person));
    std::fs::write(&p, line.replace(&person, "+7+2")).unwrap();
    assert!(!opens(&p));
    let _ = std::fs::remove_dir_all(&d);
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
