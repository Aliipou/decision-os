//! RV42 merge review: the gateway's spent-store wrappers must carry the store's durable
//! high-water mark, otherwise the PEP falls back to the trait defaults (no saved mark) and
//! RT-4 (double spend after purge + restart) is reopened through the gateway.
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
use dos_exec::DecisionEngine;
use dos_gateway::trusted::{TrustedPath, kernel_dir};
use dos_gateway::{PolicyEngine, open_audit};
use dos_kernel::Target;
use dos_store::SqliteSpentStore;
use serde_json::{Map, Value, json};

const SECRET: [u8; 32] = [5u8; 32];
const POLICY: &str = "profile = \"open\"\n";

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dos-rv42-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn engine() -> Arc<dyn DecisionEngine> {
    Arc::new(PolicyEngine::from_policy_text(POLICY, "policy.toml", "test"))
}

fn args() -> Map<String, Value> {
    match json!({"p": 1}) {
        Value::Object(m) => m,
        _ => unreachable!(),
    }
}

fn ok_effect(_: &Map<String, Value>) -> Result<Value, String> {
    Ok(json!("ran"))
}

/// Production path: the real sqlite store behind `SharedSqlite`. After one granted call the
/// store file must hold a durable mark.
#[test]
fn granted_call_through_the_gateway_leaves_a_durable_mark() {
    let root = tmpdir("sqlite");
    let audit = root.join("audit.jsonl");
    let sink = open_audit(&audit, &SECRET, None).unwrap();
    let kdir = kernel_dir(&audit);
    let tp = TrustedPath::open(&kdir, sink, "test", engine()).unwrap();
    let t = Target::Tool {
        server: "fake",
        tool: "read_file",
    };
    let r = tp.submit(t, &args(), &[], None, &mut ok_effect);
    assert!(r.is_ok(), "{r:?}");
    let mark = SqliteSpentStore::open(kdir.join("spent.sqlite"))
        .unwrap()
        .high_water()
        .unwrap();
    assert!(
        mark.is_some(),
        "no durable mark after a granted call: the wrapper dropped try_spend_at"
    );
}

/// The `BoxedSpent` path: every durable-clock method must reach the inner store.
struct Spy {
    at: AtomicUsize,
    hw: AtomicUsize,
    ceil: AtomicUsize,
}
struct SpyRef(Arc<Spy>);
impl SpentStore for SpyRef {
    fn try_spend(&self, _id: &str, _exp: i64) -> Result<Spend, StoreError> {
        Ok(Spend::First)
    }
    fn high_water(&self) -> Result<Option<i64>, StoreError> {
        self.0.hw.fetch_add(1, Ordering::SeqCst);
        Ok(None)
    }
    fn time_ceiling(&self) -> Result<Option<i64>, StoreError> {
        self.0.ceil.fetch_add(1, Ordering::SeqCst);
        Ok(None)
    }
    fn try_spend_at(&self, _id: &str, _exp: i64, now: i64) -> Result<SpendAt, StoreError> {
        self.0.at.fetch_add(1, Ordering::SeqCst);
        Ok(SpendAt {
            spend: Spend::First,
            high_water: now,
        })
    }
}

#[test]
fn boxed_wrapper_forwards_every_durable_clock_method() {
    let root = tmpdir("spy");
    let audit = root.join("audit.jsonl");
    let sink = open_audit(&audit, &SECRET, None).unwrap();
    let spy = Arc::new(Spy {
        at: AtomicUsize::new(0),
        hw: AtomicUsize::new(0),
        ceil: AtomicUsize::new(0),
    });
    let tp = TrustedPath::open_with_spent_store(
        &kernel_dir(&audit),
        Box::new(SpyRef(Arc::clone(&spy))),
        sink,
        "test",
        engine(),
    )
    .unwrap();
    let t = Target::Tool {
        server: "fake",
        tool: "read_file",
    };
    let r = tp.submit(t, &args(), &[], None, &mut ok_effect);
    assert!(r.is_ok(), "{r:?}");
    assert!(spy.at.load(Ordering::SeqCst) >= 1, "try_spend_at not forwarded");
    assert!(spy.hw.load(Ordering::SeqCst) >= 1, "high_water not forwarded");
    assert!(spy.ceil.load(Ordering::SeqCst) >= 1, "time_ceiling not forwarded");
}
