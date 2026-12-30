//! PR #38 x #17 x #42 (merge of rust/integrate into ws/revocation): revocation is enforced
//! on the gateway trusted path. A `TrustedPath` given a live revocation source
//! (`with_revocations`) refuses a ticket whose token is revoked, whose kernel epoch is
//! stale, or whose source is unavailable, also when the revocation lands between row 21
//! and the effect; and every revocation question is asked at the PEP's durable clock
//! (#42), never at an older time.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use dos_core::store::{RevocationSource, Spend, SpendAt, SpentStore, StoreError};
use dos_exec::MediationRefusal;
use dos_gateway::trusted::{Ticket, TrustedPath, kernel_dir};
use dos_gateway::{PolicyEngine, open_audit};
use dos_kernel::{RevocationRegistry, Target};
use serde_json::{Map, Value, json};

const SECRET: [u8; 32] = [6u8; 32];

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dos-tprev-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn engine() -> Arc<PolicyEngine> {
    Arc::new(PolicyEngine::from_policy_text(
        "profile = \"open\"\n",
        "p",
        "test",
    ))
}

fn open(root: &Path) -> TrustedPath {
    let audit = root.join("audit.jsonl");
    let sink = open_audit(&audit, &SECRET, Some(&root.join("audit.lock"))).unwrap();
    TrustedPath::open(&kernel_dir(&audit), sink, "test", engine()).unwrap()
}

fn wall() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

fn code(r: Result<Value, MediationRefusal>) -> String {
    match r {
        Ok(v) => panic!("ran: {v}"),
        Err(
            MediationRefusal::Denied { code, .. }
            | MediationRefusal::Deferred { code, .. }
            | MediationRefusal::Indeterminate { code, .. },
        ) => code,
    }
}

fn args() -> Map<String, Value> {
    json!({"path": "/x"}).as_object().unwrap().clone()
}

fn target() -> Target<'static> {
    Target::Tool {
        server: "fake",
        tool: "read_file",
    }
}

fn kid_of(t: &Ticket) -> String {
    let d: Value = serde_json::from_slice(&t.decision).unwrap();
    d["kid"].as_str().unwrap().to_owned()
}

/// A revocation source an owner controls from the test.
#[derive(Default)]
struct Revs {
    revoked: Mutex<HashSet<String>>,
    /// Ids that become revoked (and bump the epoch) right after the n-th `any_revoked`
    /// call returns: a revocation that lands after that check.
    pending: Mutex<Option<(usize, HashSet<String>, i64)>>,
    /// A revocation effective only from this time on (`any_revoked(_, now)` with
    /// `now >= at`), for the ids in `revoked_from`.
    revoked_from: Mutex<Option<(HashSet<String>, i64)>>,
    min_epoch: Mutex<Option<(String, u64)>>,
    down: AtomicBool,
    epoch: AtomicU64,
    calls: AtomicUsize,
    asked_at: Mutex<Vec<i64>>,
}

impl RevocationSource for Revs {
    fn any_revoked(&self, ids: &[String], now: i64) -> Result<bool, StoreError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(StoreError::Unavailable);
        }
        self.asked_at.lock().unwrap().push(now);
        let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        let hit = ids.iter().any(|i| self.revoked.lock().unwrap().contains(i))
            || self
                .revoked_from
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|(set, at)| now >= *at && ids.iter().any(|i| set.contains(i)));
        let mut p = self.pending.lock().unwrap();
        if let Some((after, set, from)) = p.as_ref()
            && *after == n
        {
            *self.revoked_from.lock().unwrap() = Some((set.clone(), *from));
            self.epoch.fetch_add(1, Ordering::SeqCst);
            *p = None;
        }
        Ok(hit)
    }
    fn min_epoch(&self, root_kid: &str) -> Result<u64, StoreError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(StoreError::Unavailable);
        }
        Ok(match &*self.min_epoch.lock().unwrap() {
            Some((k, e)) if k == root_kid => *e,
            _ => 0,
        })
    }
    fn revocation_epoch(&self) -> Result<u64, StoreError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(StoreError::Unavailable);
        }
        Ok(self.epoch.load(Ordering::SeqCst))
    }
}

/// A spent store whose durable mark another process has raised to `mark` (#42).
struct RaisedMark {
    mark: i64,
    spent: Mutex<HashSet<String>>,
}

impl SpentStore for RaisedMark {
    fn try_spend(&self, token_id: &str, _expires: i64) -> Result<Spend, StoreError> {
        Ok(if self.spent.lock().unwrap().insert(token_id.to_owned()) {
            Spend::First
        } else {
            Spend::AlreadySpent
        })
    }
    fn high_water(&self) -> Result<Option<i64>, StoreError> {
        Ok(Some(self.mark))
    }
    fn try_spend_at(&self, token_id: &str, expires: i64, now: i64) -> Result<SpendAt, StoreError> {
        let spend = self.try_spend(token_id, expires)?;
        Ok(SpendAt {
            spend,
            high_water: now.max(self.mark),
        })
    }
}

fn open_raised(root: &Path, mark: i64) -> TrustedPath {
    let audit = root.join("audit.jsonl");
    let sink = open_audit(&audit, &SECRET, Some(&root.join("audit.lock"))).unwrap();
    let spent = Box::new(RaisedMark {
        mark,
        spent: Mutex::new(HashSet::new()),
    });
    TrustedPath::open_with_spent_store(&kernel_dir(&audit), spent, sink, "test", engine()).unwrap()
}

#[test]
fn tp_rev_00_control_a_live_source_with_nothing_revoked_runs() {
    let root = tmpdir("control");
    let revs = Arc::new(Revs::default());
    let tp = open(&root).with_revocations(revs.clone());
    let t = tp.propose(target(), &args(), &[], None).unwrap();
    let out = tp
        .execute(&t, &mut |_| Ok(json!({"ok": true})))
        .expect("an unrevoked ticket runs");
    assert_eq!(out, json!({"ok": true}));
    assert!(
        revs.calls.load(Ordering::SeqCst) >= 1,
        "the trusted path never asked the revocation source (row 21)"
    );
    // The real registry plugs in the same way (empty: nothing revoked).
    let tp = open(&tmpdir("registry"))
        .with_revocations(Arc::new(RevocationRegistry::in_memory(None, None)));
    let t = tp.propose(target(), &args(), &[], None).unwrap();
    tp.execute(&t, &mut |_| Ok(json!({"ok": true})))
        .expect("an empty registry revokes nothing");
}

#[test]
fn tp_rev_01_a_ticket_revoked_after_mint_is_refused_and_never_runs() {
    let root = tmpdir("revoked");
    let revs = Arc::new(Revs::default());
    let tp = open(&root).with_revocations(revs.clone());
    let t = tp.propose(target(), &args(), &[], None).unwrap();
    revs.revoked.lock().unwrap().insert(t.token_id.clone());
    let mut ran = false;
    let r = tp.execute(&t, &mut |_| {
        ran = true;
        Ok(json!({}))
    });
    assert_eq!(code(r), "revoked");
    assert!(!ran, "a revoked ticket reached the effect");
}

#[test]
fn tp_rev_02_a_revocation_landing_after_row_21_is_refused_before_the_effect() {
    let root = tmpdir("race");
    let revs = Arc::new(Revs::default());
    let tp = open(&root).with_revocations(revs.clone());
    let t = tp.propose(target(), &args(), &[], None).unwrap();
    // Revoked right after the first check (row 21) answered "not revoked".
    *revs.pending.lock().unwrap() = Some((1, HashSet::from([t.token_id.clone()]), i64::MIN));
    let mut ran = false;
    let r = tp.execute(&t, &mut |_| {
        ran = true;
        Ok(json!({}))
    });
    assert_eq!(code(r), "revoked");
    assert!(!ran, "the post-spend revocation re-check did not run");
    // A retry is refused at row 21 now (the revocation is visible before the spend).
    assert_eq!(
        code(tp.execute(&t, &mut |_| panic!("the effect ran"))),
        "revoked"
    );
    // And the token was spent by the refused call: with the revocation lifted from the
    // source, the same ticket is still refused, as already spent.
    *revs.revoked_from.lock().unwrap() = None;
    assert_eq!(
        code(tp.execute(&t, &mut |_| panic!("the effect ran"))),
        "already_spent"
    );
}

#[test]
fn tp_rev_03_an_unavailable_source_fails_closed() {
    let root = tmpdir("down");
    let revs = Arc::new(Revs::default());
    let tp = open(&root).with_revocations(revs.clone());
    let t = tp.propose(target(), &args(), &[], None).unwrap();
    revs.down.store(true, Ordering::SeqCst);
    assert_eq!(
        code(tp.execute(&t, &mut |_| panic!("the effect ran"))),
        "revocation_unavailable"
    );
}

#[test]
fn tp_rev_04_a_raised_minimum_epoch_for_the_kernel_key_refuses() {
    let root = tmpdir("epoch");
    let revs = Arc::new(Revs::default());
    let tp = open(&root).with_revocations(revs.clone());
    let t = tp.propose(target(), &args(), &[], None).unwrap();
    *revs.min_epoch.lock().unwrap() = Some((kid_of(&t), 1));
    assert_eq!(
        code(tp.execute(&t, &mut |_| panic!("the effect ran"))),
        "stale_epoch"
    );
}

#[test]
fn tp_rev_05_revocation_is_asked_at_the_durable_clock_never_below_it() {
    let root = tmpdir("durable");
    let mark = wall() + 10_000; // raised by another process; below the 30 s token lifetime
    let revs = Arc::new(Revs::default());
    let tp = open_raised(&root, mark).with_revocations(revs.clone());
    let t = tp.propose(target(), &args(), &[], None).unwrap();
    tp.execute(&t, &mut |_| Ok(json!({}))).unwrap();
    let asked = revs.asked_at.lock().unwrap().clone();
    assert!(!asked.is_empty());
    assert!(
        asked.iter().all(|&a| a >= mark),
        "a revocation check ran below the durable mark {mark}: {asked:?}"
    );
}

#[test]
fn tp_rev_06_a_revocation_effective_up_to_the_raised_mark_is_seen_after_the_spend() {
    // Row 21 runs at `now` (already raised to the durable mark M0); the spend returns a
    // higher mark M1 (another process). A revocation effective at M1 that lands after the
    // raised-mark re-check must still be refused by the post-spend epoch re-check, which
    // therefore asks at M1, not at the older `now`.
    let root = tmpdir("after-spend");
    let m1 = wall() + 20_000;
    struct Rising {
        inner: RaisedMark,
    }
    impl SpentStore for Rising {
        fn try_spend(&self, id: &str, e: i64) -> Result<Spend, StoreError> {
            self.inner.try_spend(id, e)
        }
        fn high_water(&self) -> Result<Option<i64>, StoreError> {
            Ok(None) // the clock sees no mark; the spend then returns M1
        }
        fn try_spend_at(&self, id: &str, e: i64, now: i64) -> Result<SpendAt, StoreError> {
            self.inner.try_spend_at(id, e, now)
        }
    }
    let audit = root.join("audit.jsonl");
    let sink = open_audit(&audit, &SECRET, Some(&root.join("audit.lock"))).unwrap();
    let spent = Box::new(Rising {
        inner: RaisedMark {
            mark: m1,
            spent: Mutex::new(HashSet::new()),
        },
    });
    let revs = Arc::new(Revs::default());
    let tp = TrustedPath::open_with_spent_store(&kernel_dir(&audit), spent, sink, "test", engine())
        .unwrap()
        .with_revocations(revs.clone());
    let t = tp.propose(target(), &args(), &[], None).unwrap();
    // Call 1: row 21 at now; call 2: the raised-mark re-check at M1. After call 2 a
    // revocation effective from M1 lands and bumps the epoch.
    *revs.pending.lock().unwrap() = Some((2, HashSet::from([t.token_id.clone()]), m1));
    let mut ran = false;
    let r = tp.execute(&t, &mut |_| {
        ran = true;
        Ok(json!({}))
    });
    assert_eq!(
        code(r),
        "revoked",
        "asked at: {:?}",
        revs.asked_at.lock().unwrap()
    );
    assert!(!ran);
}
