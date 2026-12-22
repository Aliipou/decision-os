//! Review round 2 fixes F1-F3: shared use log, durable high-water mark and receipts, clock
//! window. (The reviewer's own probes are `rv2_consent.rs`.)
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
use dos_gateway::consent::{ClockRefused, FileUseLog, HighWaterClock, MemoryState};
use dos_gateway::{ConsentBackend, MAX_CLOCK_SKEW_MS, MemoryConsent};

const NOW: i64 = 1_800_000_000_000;

fn dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("consent_durable_{}_{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn settable(t: i64) -> (Arc<AtomicI64>, Arc<dyn Fn() -> i64 + Send + Sync>) {
    let a = Arc::new(AtomicI64::new(t));
    let b = a.clone();
    (a, Arc::new(move || b.load(Ordering::SeqCst)))
}

#[test]
fn an_empty_spend_writes_nothing() {
    let d = dir("empty");
    let p = d.join("uses.log");
    let log = FileUseLog::open(&p).unwrap();
    assert!(log.try_use_all(&[]).unwrap());
    assert_eq!(std::fs::read(&p).unwrap().len(), 0);
    // and a reopened log still parses
    drop(log);
    assert!(FileUseLog::open(&p).is_ok());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn two_handles_share_counts_both_ways() {
    let d = dir("share");
    let p = d.join("uses.log");
    let a = FileUseLog::open(&p).unwrap();
    let b = FileUseLog::open(&p).unwrap();
    assert!(a.try_use("x1", 2).unwrap());
    assert_eq!(b.uses("x1").unwrap(), 1);
    assert!(b.try_use("x1", 2).unwrap());
    assert!(!a.try_use("x1", 2).unwrap());
    assert_eq!(a.uses("x1").unwrap(), 2);
    // a line another handle wrote that is corrupt refuses (fail closed) and stays refused
    use std::io::Write;
    std::fs::OpenOptions::new()
        .append(true)
        .open(&p)
        .unwrap()
        .write_all(b"spend x1\n")
        .unwrap();
    assert!(a.try_use("y2", 5).is_err());
    assert!(a.uses("y2").is_err());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn the_high_water_mark_survives_a_restart() {
    let d = dir("mark");
    let p = d.join("clock");
    let (_t, src) = settable(NOW);
    let c = HighWaterClock::persistent(src, &p).unwrap();
    assert_eq!(c.try_now(), Ok(NOW));
    assert_eq!(std::fs::read_to_string(&p).unwrap(), format!("hw {NOW}\n"));
    drop(c);
    // restart with the clock stepped back
    let (_t, src) = settable(NOW - 60_000);
    let c = HighWaterClock::persistent(src, &p).unwrap();
    assert_eq!(c.mark(), Some(NOW));
    assert_eq!(c.try_now(), Ok(NOW));
    // a corrupt mark refuses to start
    for bad in [
        "",
        "hw \n",
        "hw 12",
        "hw -5\n",
        "hw 99999999999999999\n",
        "x 1\n",
    ] {
        std::fs::write(&p, bad).unwrap();
        let (_t, src) = settable(NOW);
        assert!(HighWaterClock::persistent(src, &p).is_err(), "{bad:?}");
    }
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_reading_far_ahead_is_refused_and_does_not_raise_the_mark() {
    let (t, src) = settable(NOW);
    let mono = Arc::new(AtomicI64::new(0));
    let m2 = mono.clone();
    let c = HighWaterClock::new(src).with_monotonic(Arc::new(move || m2.load(Ordering::SeqCst)));
    assert_eq!(c.try_now(), Ok(NOW));
    for bad in [i64::MAX, -1] {
        t.store(bad, Ordering::SeqCst);
        assert_eq!(c.try_now(), Err(ClockRefused::OutOfRange(bad)));
    }
    // one hour later by the monotonic clock, two hours by the wall clock: refused
    mono.store(3_600_000, Ordering::SeqCst);
    t.store(NOW + 7_200_000, Ordering::SeqCst);
    assert!(matches!(c.try_now(), Err(ClockRefused::Ahead { .. })));
    assert_eq!(c.mark(), Some(NOW));
    assert_eq!(c.refused(), 3);
    // within the skew: accepted
    t.store(NOW + 3_600_000 + MAX_CLOCK_SKEW_MS, Ordering::SeqCst);
    assert_eq!(c.try_now(), Ok(NOW + 3_600_000 + MAX_CLOCK_SKEW_MS));
    // the accepted reading does not move the projection forward: no creep
    t.store(NOW + 3_600_000 + 2 * MAX_CLOCK_SKEW_MS, Ordering::SeqCst);
    assert!(c.try_now().is_err());
}

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

#[test]
fn receipts_survive_a_restart_and_are_shared() {
    let d = dir("receipts");
    let p = d.join("receipts.log");
    let (_t, src) = settable(NOW);
    let hw = Arc::new(HighWaterClock::new(src));
    let a = MemoryConsent::new(MemoryState::default())
        .with_clock(hw)
        .with_receipt_log(&p)
        .unwrap();
    let b = MemoryConsent::new(MemoryState::default())
        .with_receipt_log(&p)
        .unwrap();
    a.receive_revocation(
        Revocation {
            consent_id: "c1".into(),
            person: "p 2".into(),
            stated_ms: NOW - 5,
        }
        .sign(&key(2), NOW - 5)
        .unwrap(),
    );
    a.receive_disavowal(
        Disavowal {
            person: "p2".into(),
            scope: DisavowScope::One("c9".into()),
        }
        .sign(&key(102), NOW + 10 * MAX_CLOCK_SKEW_MS)
        .unwrap(),
    );
    // the far-future receipt time is capped at the trusted time plus the skew
    assert_eq!(a.time_floor().unwrap(), NOW + MAX_CLOCK_SKEW_MS);
    // another backend on the same file sees both, signatures intact
    let r = b.revocations("c1").unwrap();
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].received_ms, NOW);
    assert!(r[0].verify(&key(2).verifying_key().to_bytes()));
    let dv = b.disavowals("p2").unwrap();
    assert_eq!(dv.len(), 1);
    assert!(dv[0].verify(&key(102).verifying_key().to_bytes()));
    // a restart loads them
    drop((a, b));
    let c = MemoryConsent::new(MemoryState::default())
        .with_receipt_log(&p)
        .unwrap();
    assert_eq!(c.revocations("c1").unwrap().len(), 1);
    assert_eq!(c.time_floor().unwrap(), NOW + MAX_CLOCK_SKEW_MS);
    // a corrupt line refuses to open
    std::fs::write(&p, "rev zz\n").unwrap();
    assert!(
        MemoryConsent::new(MemoryState::default())
            .with_receipt_log(&p)
            .is_err()
    );
    let _ = std::fs::remove_dir_all(&d);
}
