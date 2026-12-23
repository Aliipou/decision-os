//! DOS-P03: Loom model checking of the PEP's in-process concurrency (verif/methods-ef).
//!
//! Run: RUSTFLAGS='--cfg loom --cfg curve25519_dalek_backend="fiat"' cargo test -p
//! dos-pep --test loom_pep --release. Loom explores every interleaving (up to
//! `LOOM_MAX_PREEMPTIONS`, default unbounded here) of: the instance high-water mark
//! (`AtomicI64::fetch_max` in `Pep::clock` and after the spend), the reads of the
//! store's durable mark, the store's atomic spend-and-raise step (modelled by a loom
//! `Mutex`, the in-process stand-in for the file lock / sqlite `BEGIN IMMEDIATE`), a
//! concurrent purge, and the re-check at the raised mark.
//!
//! What Loom does NOT cover: the file and SQLite transaction semantics themselves
//! (O_EXCL create, rename atomicity, fsync, WAL, cross-process locks). Those are
//! modelled here as one atomic critical section; the real stores are covered by the
//! linearizability histories and the crash matrix (crates/dos-lincheck).
#![cfg(loom)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;
use common::*;
use dos_core::store::{KeyStore, Spend, SpendAt, SpentStore, StoreError};
use dos_core::verdict::Verdict;
use dos_pep::{Pep, Request};
use loom::sync::Mutex;
use loom::sync::atomic::{AtomicUsize, Ordering};
use loom::thread;
use std::collections::HashMap;

/// Spent store with a durable mark; every method is one atomic step under a loom mutex.
struct LoomStore {
    durable: bool,
    st: Mutex<(Option<i64>, HashMap<String, i64>)>,
    /// (token, now passed in, mark returned, spend) per try_spend_at
    log: Mutex<Vec<(String, i64, i64, Spend)>>,
}

impl LoomStore {
    fn new(durable: bool) -> LoomStore {
        LoomStore {
            durable,
            st: Mutex::new((None, HashMap::new())),
            log: Mutex::new(Vec::new()),
        }
    }
    /// purge_expired: raise the mark above every deleted expiry, then delete.
    fn purge(&self, now: i64) {
        let mut g = self.st.lock().unwrap();
        let largest = g.1.values().copied().filter(|e| *e < now).max();
        if let Some(l) = largest {
            g.0 = Some(g.0.map_or(l + 1, |m| m.max(l + 1)));
        }
        g.1.retain(|_, e| *e >= now);
    }
    /// Another process spent something at `now`: the mark moves to max(mark, now).
    fn advance(&self, now: i64) {
        let mut g = self.st.lock().unwrap();
        g.0 = Some(g.0.map_or(now, |m| m.max(now)));
    }
    fn log(&self) -> Vec<(String, i64, i64, Spend)> {
        self.log.lock().unwrap().clone()
    }
}

impl SpentStore for LoomStore {
    fn try_spend(&self, _id: &str, _exp: i64) -> Result<Spend, StoreError> {
        Err(StoreError::Unavailable) // the PEP must use try_spend_at
    }
    fn high_water(&self) -> Result<Option<i64>, StoreError> {
        if !self.durable {
            return Ok(None);
        }
        Ok(self.st.lock().unwrap().0)
    }
    fn try_spend_at(&self, id: &str, exp: i64, now: i64) -> Result<SpendAt, StoreError> {
        let mut g = self.st.lock().unwrap();
        let hw = if self.durable {
            let hw = g.0.map_or(now, |m| m.max(now));
            g.0 = Some(hw);
            hw
        } else {
            now
        };
        let spend = if hw >= exp {
            Spend::AlreadySpent
        } else if g.1.contains_key(id) {
            Spend::AlreadySpent
        } else {
            g.1.insert(id.to_string(), exp);
            Spend::First
        };
        drop(g);
        self.log
            .lock()
            .unwrap()
            .push((id.to_string(), now, hw, spend));
        Ok(SpendAt {
            spend,
            high_water: hw,
        })
    }
}

/// Trusts the test key only before `until`.
struct KeysUntil {
    kid: String,
    key: [u8; 32],
    until: i64,
}
impl KeyStore for KeysUntil {
    fn verifying_key(&self, kid: &str, now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok((kid == self.kid && now < self.until).then_some(self.key))
    }
}

struct World {
    env: Env,
    keys: KeysUntil,
    store: LoomStore,
    effects: AtomicUsize,
    decisions: HashMap<String, (Vec<u8>, String)>,
}

fn world(durable: bool, key_until: i64, tokens: &[&str]) -> &'static World {
    let env = Env::new();
    let keys = KeysUntil {
        kid: env.sk.kid().to_hex(),
        key: env.sk.verifying_key().to_bytes(),
        until: key_until,
    };
    let decisions = tokens
        .iter()
        .map(|t| {
            let d = Dec::allow().set("token_id", &format!("\"{t}\""));
            let sig = env.sign(&d);
            (t.to_string(), (d.json().into_bytes(), sig))
        })
        .collect();
    Box::leak(Box::new(World {
        env,
        keys,
        store: LoomStore::new(durable),
        effects: AtomicUsize::new(0),
        decisions,
    }))
}

type WPep = Pep<'static, KeysUntil, Rev, LoomStore, Audit>;

fn pep(w: &'static World) -> &'static WPep {
    Box::leak(Box::new(Pep::new(
        &w.keys,
        &w.env.rev,
        &w.store,
        &w.env.audit,
    )))
}

fn exec(w: &'static World, p: &WPep, token: &str, now: i64) -> bool {
    let (bytes, sig) = &w.decisions[token];
    let req = Request {
        decision: bytes,
        signature: sig,
        action: ACTION.as_bytes(),
        token_id: token,
        now_unix_ms: now,
        authority: Verdict::Allow,
        evaluators: &[],
    };
    p.execute(&req, |_| {
        w.effects.fetch_add(1, Ordering::SeqCst);
        Ok::<(), ()>(())
    })
    .is_ok()
}

/// U-ONCE + RT-4 in one process: two PEP instances (as after a restart) share the store;
/// one spends tok-1, the other purges past its expiry and replays it with the old now.
#[test]
fn spend_once_across_instances_with_concurrent_purge() {
    loom::model(|| {
        let w = world(true, i64::MAX, &["tok-1"]);
        let (a, b) = (pep(w), pep(w));
        let t1 = thread::spawn(move || exec(w, a, "tok-1", NOW));
        let t2 = thread::spawn(move || {
            w.store.purge(EXPIRES + 1);
            exec(w, b, "tok-1", NOW)
        });
        let (g1, g2) = (t1.join().unwrap(), t2.join().unwrap());
        assert!(!(g1 && g2), "token granted twice");
        assert_eq!(
            w.effects.load(Ordering::SeqCst),
            usize::from(g1) + usize::from(g2)
        );
        // any grant happened with the store's mark below the expiry
        for (_, _, hw, spend) in w.store.log() {
            if spend == Spend::First {
                assert!(hw < EXPIRES);
            }
        }
    });
}

/// The instance mark never goes backwards (U-EXPIRY within an instance, non-durable
/// store so the durable mark cannot mask it): thread A's second call, made after its
/// first returned at 6000, is checked at >= 6000 even though it says 4000 and thread B
/// concurrently offers 5000.
#[test]
fn instance_mark_is_monotone() {
    loom::model(|| {
        let w = world(false, i64::MAX, &["tok-a", "tok-b", "tok-c"]);
        let p = pep(w);
        let t1 = thread::spawn(move || {
            exec(w, p, "tok-a", NOW + 1_000);
            exec(w, p, "tok-b", NOW - 1_000);
        });
        let t2 = thread::spawn(move || {
            exec(w, p, "tok-c", NOW);
        });
        t1.join().unwrap();
        t2.join().unwrap();
        let log = w.store.log();
        let b = log.iter().find(|(t, ..)| t == "tok-b").unwrap();
        assert!(
            b.1 >= NOW + 1_000,
            "tok-b checked at {} < {}",
            b.1,
            NOW + 1_000
        );
        let c = log.iter().find(|(t, ..)| t == "tok-c").unwrap();
        assert!(c.1 >= NOW, "tok-c checked at {}", c.1);
    });
}

/// The durable mark moves (another process) between the PEP's clock read and its spend:
/// a grant is only possible if the key is still trusted at the mark the spend returned.
#[test]
fn recheck_at_the_raised_mark() {
    let until = NOW + 100;
    loom::model(move || {
        let w = world(true, until, &["tok-1"]);
        let p = pep(w);
        let t1 = thread::spawn(move || exec(w, p, "tok-1", NOW));
        let t2 = thread::spawn(move || w.store.advance(NOW + 500));
        let granted = t1.join().unwrap();
        t2.join().unwrap();
        let log = w.store.log();
        if granted {
            let (_, _, hw, spend) = log[0];
            assert_eq!(spend, Spend::First);
            assert!(hw < until, "granted with the key lapsed at the mark {hw}");
        }
    });
}
