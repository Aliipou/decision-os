//! Workstream A (revocation, E41) at the PEP: signed principals are checked for
//! disqualification; the revocation epoch is read before row 21 and after the spend, and a
//! revocation that lands in between refuses the effect (the token stays spent).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use dos_core::store::{RevocationSource, Spend, SpentStore, StoreError};
use dos_pep::{Code, Pep};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

/// A live source: revoked ids, disqualified kids, an epoch that counts appends.
#[derive(Default)]
struct Live {
    revoked: Mutex<Vec<String>>,
    disq: Mutex<Vec<String>>,
    epoch: AtomicU64,
    epoch_fail_after: Mutex<Option<usize>>,
    epoch_reads: AtomicUsize,
    revoked_calls: AtomicUsize,
}
impl Live {
    fn revoke(&self, id: &str) {
        self.revoked.lock().unwrap().push(id.into());
        self.epoch.fetch_add(1, Ordering::SeqCst);
    }
    fn disqualify(&self, kid: &str) {
        self.disq.lock().unwrap().push(kid.into());
        self.epoch.fetch_add(1, Ordering::SeqCst);
    }
}
impl RevocationSource for Live {
    fn any_revoked(&self, ids: &[String], _: i64) -> Result<bool, StoreError> {
        self.revoked_calls.fetch_add(1, Ordering::SeqCst);
        let r = self.revoked.lock().unwrap();
        Ok(ids.iter().any(|i| r.contains(i)))
    }
    fn min_epoch(&self, _: &str) -> Result<u64, StoreError> {
        Ok(0)
    }
    fn any_disqualified(&self, kids: &[String], _: i64) -> Result<bool, StoreError> {
        let d = self.disq.lock().unwrap();
        Ok(kids.iter().any(|k| d.contains(k)))
    }
    fn revocation_epoch(&self) -> Result<u64, StoreError> {
        let n = self.epoch_reads.fetch_add(1, Ordering::SeqCst);
        if let Some(after) = *self.epoch_fail_after.lock().unwrap()
            && n >= after
        {
            return Err(StoreError::Unavailable);
        }
        Ok(self.epoch.load(Ordering::SeqCst))
    }
}

/// A spent store that runs `during` inside the spend (a revocation racing the call).
struct RacingSpent<'a> {
    inner: &'a Spent,
    during: Box<dyn Fn() + 'a>,
    fired: AtomicBool,
}
impl SpentStore for RacingSpent<'_> {
    fn try_spend(&self, id: &str, exp: i64) -> Result<Spend, StoreError> {
        (self.during)();
        self.fired.store(true, Ordering::SeqCst);
        self.inner.try_spend(id, exp)
    }
}

fn bound() -> Dec {
    Dec::allow()
        .set("capability_ids", r#"["c0","c1"]"#)
        .set("principals", r#"["k-root","k-1"]"#)
}

fn run_with<R: RevocationSource, S: SpentStore>(
    env: &Env,
    revs: &R,
    spent: &S,
    d: Dec,
) -> Result<dos_pep::Executed<String, ()>, dos_pep::Refusal> {
    let pep = Pep::new(&env.keys, revs, spent, &env.audit);
    let c = Case::new().dec(d);
    // Case::run is typed to the shared harness; build the request here the same way.
    let bytes = c.dec.json().into_bytes();
    let sig = env.sign(&c.dec);
    let req = dos_pep::Request {
        decision: &bytes,
        signature: &sig,
        action: c.action.as_bytes(),
        token_id: &c.token,
        now_unix_ms: c.now,
        authority: c.authority,
        evaluators: &c.evaluators,
    };
    pep.execute(&req, |_| {
        env.effects.fetch_add(1, Ordering::SeqCst);
        Ok("ran".to_string())
    })
}

#[test]
fn a_disqualified_principal_refuses() {
    let env = Env::new();
    let live = Live::default();
    live.disqualify("k-1");
    let r = run_with(&env, &live, &env.spent, bound());
    refused_with(&env, r, Code::Disqualified);
}

#[test]
fn principals_with_a_source_that_has_no_feed_refuse() {
    // The shared harness source keeps the default `any_disqualified`.
    let env = Env::new();
    let r = Case::new().dec(bound()).run(&env, &env.pep());
    refused_with(&env, r, Code::RevocationUnavailable);
}

#[test]
fn malformed_principals_refuse() {
    let env = Env::new();
    let live = Live::default();
    let r = run_with(
        &env,
        &live,
        &env.spent,
        bound().set("principals", r#""k-1""#),
    );
    refused_with(&env, r, Code::MalformedDecision);
    let r = run_with(
        &env,
        &live,
        &env.spent,
        bound().set("principals", r#"["k-1",2]"#),
    );
    refused_with(&env, r, Code::MalformedDecision);
}

#[test]
fn a_clean_bound_decision_runs_and_asks_once_when_nothing_changed() {
    let env = Env::new();
    let live = Live::default();
    assert!(run_with(&env, &live, &env.spent, bound()).is_ok());
    assert_eq!(
        live.revoked_calls.load(Ordering::SeqCst),
        1,
        "no re-check without a new record"
    );
    assert_eq!(live.epoch_reads.load(Ordering::SeqCst), 2);
}

#[test]
fn a_revocation_during_the_spend_refuses_the_effect() {
    for (what, code) in [
        ("c1", Code::Revoked),
        ("tok-1", Code::Revoked),
        ("k-root", Code::Disqualified),
    ] {
        let env = Env::new();
        let live = Live::default();
        let spent = RacingSpent {
            inner: &env.spent,
            during: Box::new(|| {
                if what.starts_with("k-") {
                    live.disqualify(what)
                } else {
                    live.revoke(what)
                }
            }),
            fired: AtomicBool::new(false),
        };
        let r = run_with(&env, &live, &spent, bound());
        let e = refused_with(&env, r, code);
        assert!(spent.fired.load(Ordering::SeqCst));
        // The refusal closes the intent entry as not run; the token is spent for good.
        let log = env.audit.texts();
        assert!(
            log.last().unwrap().contains(r#""executed":false"#),
            "{log:?}"
        );
        assert!(e.audit.is_ok());
        let again = run_with(&env, &live, &env.spent, bound());
        assert!(again.is_err());
    }
}

#[test]
fn an_unrelated_record_during_the_spend_does_not_refuse() {
    let env = Env::new();
    let live = Live::default();
    let spent = RacingSpent {
        inner: &env.spent,
        during: Box::new(|| live.revoke("someone-else")),
        fired: AtomicBool::new(false),
    };
    assert!(run_with(&env, &live, &spent, bound()).is_ok());
    assert_eq!(
        live.revoked_calls.load(Ordering::SeqCst),
        2,
        "re-checked once"
    );
}

#[test]
fn an_epoch_read_failure_refuses_before_and_after_the_spend() {
    for after in [0usize, 1] {
        let env = Env::new();
        let live = Live::default();
        *live.epoch_fail_after.lock().unwrap() = Some(after);
        let r = run_with(&env, &live, &env.spent, bound());
        refused_with(&env, r, Code::RevocationUnavailable);
    }
}

#[test]
fn a_failed_first_epoch_read_refuses_before_anything_is_spent() {
    // Only the first read fails: the call must still refuse, and before the spend.
    struct FirstFails(Live, AtomicBool);
    impl RevocationSource for FirstFails {
        fn any_revoked(&self, ids: &[String], now: i64) -> Result<bool, StoreError> {
            self.0.any_revoked(ids, now)
        }
        fn min_epoch(&self, k: &str) -> Result<u64, StoreError> {
            self.0.min_epoch(k)
        }
        fn any_disqualified(&self, k: &[String], now: i64) -> Result<bool, StoreError> {
            self.0.any_disqualified(k, now)
        }
        fn revocation_epoch(&self) -> Result<u64, StoreError> {
            if self.1.swap(false, Ordering::SeqCst) {
                return Err(StoreError::Unavailable);
            }
            self.0.revocation_epoch()
        }
    }
    let env = Env::new();
    let src = FirstFails(Live::default(), AtomicBool::new(true));
    let r = run_with(&env, &src, &env.spent, bound());
    refused_with(&env, r, Code::RevocationUnavailable);
    assert!(env.spent.inner.lock().unwrap().is_empty(), "nothing spent");
}

#[test]
fn a_revocation_without_any_binding_still_catches_the_token() {
    // A decision with no capability ids (policy path) is still revocable by token id.
    let env = Env::new();
    let live = Live::default();
    let spent = RacingSpent {
        inner: &env.spent,
        during: Box::new(|| live.revoke("tok-1")),
        fired: AtomicBool::new(false),
    };
    let r = run_with(&env, &live, &spent, Dec::allow());
    refused_with(&env, r, Code::Revoked);
}
