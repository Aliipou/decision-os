//! D-03 (one expiry convention: valid iff `now < expires_at`, exclusive, milliseconds, `now`
//! from the durable monotonic clock): the trusted path's approval ledger. On the base
//! (rust/integrate 6a0bbc4) it used whole seconds, an inclusive bound
//! (`now <= created + ttl`) and the raw wall clock, so both tests fail there.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dos_core::store::{Spend, SpendAt, SpentStore, StoreError};
use dos_exec::{CallRequest, DecisionEngine, Verdict as Policy};
use dos_gateway::trusted::{TrustedPath, kernel_dir};
use dos_gateway::{PolicyEngine, open_audit};
use dos_kernel::Target;
use dos_store::SqliteSpentStore;
use serde_json::{Map, Value, json};

const POLICY: &str = "profile = \"open\"\n\n[[rule]]\ntool = \"write_file\"\ndecision = \"ask\"\n";

/// A spent store whose durable mark is fixed (`None`: no mark).
struct Marked {
    inner: SqliteSpentStore,
    mark: Option<i64>,
}

impl SpentStore for Marked {
    fn try_spend(&self, token_id: &str, expires_at_unix_ms: i64) -> Result<Spend, StoreError> {
        self.inner.try_spend(token_id, expires_at_unix_ms)
    }
    fn high_water(&self) -> Result<Option<i64>, StoreError> {
        Ok(self.mark)
    }
    fn try_spend_at(
        &self,
        token_id: &str,
        expires_at_unix_ms: i64,
        now_unix_ms: i64,
    ) -> Result<SpendAt, StoreError> {
        self.inner
            .try_spend_at(token_id, expires_at_unix_ms, now_unix_ms)
    }
}

fn wall_ms() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

fn root(name: &str) -> PathBuf {
    let r = std::env::temp_dir().join(format!("dos-d03-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&r);
    std::fs::create_dir_all(&r).unwrap();
    r
}

/// A trusted path over a store with durable mark `mark`, accepting approvals from
/// `<root>/approvals` for `ttl`.
fn open(root: &Path, ttl: Duration, mark: Option<i64>) -> TrustedPath {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let audit = root.join("audit.jsonl");
    let sink = open_audit(&audit, &[3u8; 32], Some(&root.join("audit.lock"))).unwrap();
    let e: Arc<dyn DecisionEngine> = Arc::new(PolicyEngine::from_policy_text(POLICY, "p", "t"));
    let store = Marked {
        inner: SqliteSpentStore::open(root.join(format!("spent-{n}.sqlite"))).unwrap(),
        mark,
    };
    TrustedPath::open_with_spent_store(&kernel_dir(&audit), Box::new(store), sink, "t", e)
        .unwrap()
        .with_approvals(root.join("approvals"), ttl)
}

fn args(n: u32) -> Map<String, Value> {
    match json!({"path": "/w", "n": n}) {
        Value::Object(m) => m,
        _ => panic!(),
    }
}

/// The approval id the gateway's engine issues for `write_file(a)`.
fn ask_id(a: &Map<String, Value>) -> String {
    let e = PolicyEngine::from_policy_text(POLICY, "p", "t");
    let req = CallRequest {
        server: "fake".into(),
        tool: "write_file".into(),
        arguments: a.clone(),
        hints: vec![],
    };
    match e.decide(&req, None).unwrap() {
        Policy::Ask { approval_id, .. } => approval_id,
        v => panic!("{v:?}"),
    }
}

/// A human-approved record for `id`, created at `created_unix` (seconds, as stored).
fn approve(root: &Path, id: &str, created_unix: i64) {
    let dir = root.join("approvals");
    std::fs::create_dir_all(&dir).unwrap();
    let rec = json!({"id": id, "server": "fake", "tool": "write_file", "reason": "x",
        "state": "approved", "created_unix": created_unix});
    std::fs::write(dir.join(format!("{id}.json")), rec.to_string()).unwrap();
}

fn propose(tp: &TrustedPath, a: &Map<String, Value>, id: &str) -> bool {
    let target = Target::Tool {
        server: "fake",
        tool: "write_file",
    };
    tp.propose(target, a, &[], Some(id)).is_ok()
}

#[test]
fn an_approval_is_refused_at_its_expiry_instant() {
    let r = root("instant");
    // Lifetime 1 s, created 1 s ago: it expired at the start of this second (exclusive
    // bound, in ms). The old check (`now_s <= created_s + 1`) still accepted it.
    let tp = open(&r, Duration::from_secs(1), None);
    let a = args(1);
    let id = ask_id(&a);
    approve(&r, &id, wall_ms() / 1000 - 1);
    assert!(!propose(&tp, &a, &id), "approval accepted at its expiry");
    // Control: a fresh approval with a long lifetime is accepted.
    let tp = open(&r, Duration::from_secs(60), None);
    let a = args(2);
    let id = ask_id(&a);
    approve(&r, &id, wall_ms() / 1000);
    assert!(propose(&tp, &a, &id), "a live approval was refused");
    let _ = std::fs::remove_dir_all(&r);
}

#[test]
fn an_approval_is_judged_at_the_durable_clock_not_the_wall_clock() {
    let r = root("durable");
    // The store's durable mark is 10 minutes ahead of this host's wall clock (the clock was
    // set back after the mark was written). A 60 s approval created "now" by the wall clock
    // has already expired by the durable clock.
    let tp = open(&r, Duration::from_secs(60), Some(wall_ms() + 600_000));
    let a = args(3);
    let id = ask_id(&a);
    approve(&r, &id, wall_ms() / 1000);
    assert!(
        !propose(&tp, &a, &id),
        "approval judged at a wall clock behind the durable mark"
    );
    // Control: the same approval with no mark ahead of the wall clock is live.
    let tp = open(&r, Duration::from_secs(60), Some(0));
    let a = args(4);
    let id = ask_id(&a);
    approve(&r, &id, wall_ms() / 1000);
    assert!(propose(&tp, &a, &id), "a live approval was refused");
    let _ = std::fs::remove_dir_all(&r);
}
