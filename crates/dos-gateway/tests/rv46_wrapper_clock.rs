//! Reviewer probe for PR #46 (RV46-1): the gateway's spent-store wrappers (`BoxedSpent`,
//! `SharedSqlite`) forward `high_water`/`try_spend_at`/`time_ceiling` but not the two methods
//! #46 adds (`raise_high_water`, `time_floor`). The trait defaults then apply, so through the
//! gateway the F1 round-6 fix (persist the mark on every call) and the host-clock floor are
//! silently dropped.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use dos_core::store::{Spend, SpendAt, SpentStore, StoreError};
use dos_exec::{DecisionEngine, MediationRefusal};
use dos_gateway::trusted::{TrustedPath, kernel_dir};
use dos_gateway::{PolicyEngine, open_audit};
use dos_kernel::Target;
use dos_store::SqliteSpentStore;
use serde_json::{Map, Value, json};

const POLICY: &str = "profile = \"open\"\n";

fn root(name: &str) -> PathBuf {
    let r = std::env::temp_dir().join(format!("rv46-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&r);
    std::fs::create_dir_all(&r).unwrap();
    r
}

fn engine() -> Arc<dyn DecisionEngine> {
    Arc::new(PolicyEngine::from_policy_text(POLICY, "p", "t"))
}

fn args() -> Map<String, Value> {
    match json!({"p": 1}) {
        Value::Object(m) => m,
        _ => panic!(),
    }
}

fn target() -> Target<'static> {
    Target::Tool {
        server: "fake",
        tool: "read_file",
    }
}

/// Mint a ticket, corrupt its signature, execute: the PEP refuses after `clock()` ran.
fn refused_call(tp: &TrustedPath) {
    let mut t = tp.propose(target(), &args(), &[], None).expect("minted");
    let mut sig = t.signature.clone().into_bytes();
    sig[0] = if sig[0] == b'0' { b'1' } else { b'0' };
    t.signature = String::from_utf8(sig).unwrap();
    let r = tp.execute(&t, &mut |_a| Ok(json!(1)));
    assert!(
        matches!(
            r,
            Err(MediationRefusal::Denied { .. } | MediationRefusal::Indeterminate { .. })
        ),
        "{r:?}"
    );
}

#[test]
fn sqlite_wrapper_persists_the_mark_of_a_refused_call() {
    let r = root("sqlite");
    let audit = r.join("audit.jsonl");
    let kdir = kernel_dir(&audit);
    {
        let sink = open_audit(&audit, &[5u8; 32], Some(&r.join("audit.lock"))).unwrap();
        let tp = TrustedPath::open(&kdir, sink, "t", engine()).unwrap();
        refused_call(&tp);
    }
    let db = SqliteSpentStore::open(kdir.join("spent.sqlite")).unwrap();
    assert!(
        db.high_water().unwrap().is_some(),
        "RV46-1: a call refused after clock() left no durable mark through SharedSqlite"
    );
}

struct Counting {
    inner: SqliteSpentStore,
    raised: Arc<AtomicUsize>,
    floors: Arc<AtomicUsize>,
}

impl SpentStore for Counting {
    fn try_spend(&self, id: &str, exp: i64) -> Result<Spend, StoreError> {
        self.inner.try_spend(id, exp)
    }
    fn high_water(&self) -> Result<Option<i64>, StoreError> {
        self.inner.high_water()
    }
    fn try_spend_at(&self, id: &str, exp: i64, now: i64) -> Result<SpendAt, StoreError> {
        self.inner.try_spend_at(id, exp, now)
    }
    fn time_ceiling(&self) -> Result<Option<i64>, StoreError> {
        self.inner.time_ceiling()
    }
    fn raise_high_water(&self, now: i64) -> Result<i64, StoreError> {
        self.raised.fetch_add(1, Ordering::SeqCst);
        self.inner.raise_high_water(now)
    }
    fn time_floor(&self) -> Result<Option<i64>, StoreError> {
        self.floors.fetch_add(1, Ordering::SeqCst);
        self.inner.time_floor()
    }
}

#[test]
fn boxed_wrapper_forwards_raise_high_water_and_time_floor() {
    let r = root("boxed");
    let audit = r.join("audit.jsonl");
    let raised = Arc::new(AtomicUsize::new(0));
    let floors = Arc::new(AtomicUsize::new(0));
    let sink = open_audit(&audit, &[5u8; 32], Some(&r.join("audit.lock"))).unwrap();
    let tp = TrustedPath::open_with_spent_store(
        &kernel_dir(&audit),
        Box::new(Counting {
            inner: SqliteSpentStore::open(r.join("inner.sqlite")).unwrap(),
            raised: raised.clone(),
            floors: floors.clone(),
        }),
        sink,
        "t",
        engine(),
    )
    .unwrap();
    refused_call(&tp);
    assert!(
        raised.load(Ordering::SeqCst) >= 1,
        "RV46-1: BoxedSpent dropped raise_high_water"
    );
    assert!(
        floors.load(Ordering::SeqCst) >= 1,
        "RV46-1: BoxedSpent dropped time_floor"
    );
}
