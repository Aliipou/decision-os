//! Shared test harness: a signing "kernel", fake trusted stores with failure switches.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_core::canon::{canonicalize, to_jcs};
use dos_core::sign::{Domain, SigningKey, hex_encode};
use dos_core::store::{
    AuditReceipt, AuditSink, KeyStore, RevocationSource, Spend, SpentStore, StoreError,
};
use dos_core::verdict::Verdict;
use dos_pep::{Code, Executed, MonotonicClock, Pep, Refusal, Request};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::collections::HashSet;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};

pub const ISSUED: i64 = 1_000;
pub const EXPIRES: i64 = 10_000;
pub const NOW: i64 = 5_000;
pub const ACTION: &str = r#"{"actor":"alice","tool":"send","action_purpose":"support","data_labels":["b","a"],"nonce":"n1","payload":{"to":"x","amt":5}}"#;

pub fn sha_hex(bytes: &[u8]) -> String {
    hex_encode(&Sha256::digest(bytes))
}

/// Independent fingerprint: keys written in sorted order, then JCS, then SHA-256.
pub fn binding(
    actor: &str,
    cap: &str,
    purpose: &str,
    labels: &str,
    aref: &str,
    payload: &str,
) -> String {
    let s = format!(
        r#"{{"action_purpose":"{purpose}","action_ref":"{aref}","actor":"{actor}","capability":"{cap}","data_labels":{labels},"payload":{payload}}}"#
    );
    sha_hex(&canonicalize(s.as_bytes()).unwrap())
}

pub fn std_binding() -> String {
    binding(
        "alice",
        "tool:send",
        "support",
        r#"["a","b"]"#,
        "n1",
        r#"{"amt":5,"to":"x"}"#,
    )
}

pub fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

/// A decision as ordered raw-JSON fields, so tests can set, drop and corrupt any field.
#[derive(Clone)]
pub struct Dec(pub Vec<(String, String)>);

impl Dec {
    pub fn allow() -> Dec {
        let kid = signing_key().kid().to_hex();
        let f = |k: &str, v: String| (k.to_string(), v);
        Dec(vec![
            f("v", "1".into()),
            f("kid", format!("\"{kid}\"")),
            f("verdict", "\"ALLOW\"".into()),
            f("action_ref", "\"n1\"".into()),
            f("action_binding", format!("\"{}\"", std_binding())),
            f("issued_at_ms", ISSUED.to_string()),
            f("capability", "\"tool:send\"".into()),
            f("token_id", "\"tok-1\"".into()),
            f("token_expires_at_ms", EXPIRES.to_string()),
            f("reason", "\"ok\"".into()),
        ])
    }
    pub fn set(mut self, k: &str, raw: &str) -> Dec {
        self.0.retain(|(n, _)| n != k);
        self.0.push((k.to_string(), raw.to_string()));
        self
    }
    pub fn drop_field(mut self, k: &str) -> Dec {
        self.0.retain(|(n, _)| n != k);
        self
    }
    pub fn json(&self) -> String {
        let body: Vec<String> = self.0.iter().map(|(k, v)| format!("\"{k}\":{v}")).collect();
        format!("{{{}}}", body.join(","))
    }
}

pub struct Keys {
    pub map: Mutex<HashMap<String, [u8; 32]>>,
    pub fail: AtomicBool,
}
impl KeyStore for Keys {
    fn verifying_key(&self, kid: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(StoreError::Unavailable);
        }
        Ok(self.map.lock().unwrap().get(kid).copied())
    }
}

pub struct Rev {
    pub revoked: Mutex<Vec<String>>,
    pub min_epoch: AtomicU64,
    pub fail: AtomicBool,
    pub fail_epoch: AtomicBool,
    pub seen: Mutex<Vec<Vec<String>>>,
}
impl RevocationSource for Rev {
    fn any_revoked(&self, ids: &[String], _now: i64) -> Result<bool, StoreError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(StoreError::Unavailable);
        }
        self.seen.lock().unwrap().push(ids.to_vec());
        let r = self.revoked.lock().unwrap();
        Ok(ids.iter().any(|i| r.contains(i)))
    }
    fn min_epoch(&self, _root: &str) -> Result<u64, StoreError> {
        if self.fail_epoch.load(Ordering::SeqCst) {
            return Err(StoreError::Unavailable);
        }
        Ok(self.min_epoch.load(Ordering::SeqCst))
    }
}

pub struct Spent {
    pub invalid: AtomicBool,
    pub inner: Mutex<HashSet<String>>,
    pub fail: AtomicBool,
}
impl SpentStore for Spent {
    fn try_spend(&self, id: &str, exp: i64) -> Result<Spend, StoreError> {
        if self.invalid.load(Ordering::SeqCst) {
            return Err(StoreError::InvalidInput);
        }
        if self.fail.load(Ordering::SeqCst) {
            return Err(StoreError::Unavailable);
        }
        let _ = exp;
        if self.inner.lock().unwrap().insert(id.to_string()) {
            Ok(Spend::First)
        } else {
            Ok(Spend::AlreadySpent)
        }
    }
}

pub struct Audit {
    pub entries: Mutex<Vec<Vec<u8>>>,
    /// Fail the append whose 0-based call index equals this value (negative: never).
    pub fail_at: AtomicI64,
    pub fail_all: AtomicBool,
    pub calls: AtomicUsize,
}
impl AuditSink for Audit {
    fn append(&self, entry: &[u8]) -> Result<AuditReceipt, StoreError> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_all.load(Ordering::SeqCst) || self.fail_at.load(Ordering::SeqCst) == n as i64 {
            return Err(StoreError::Unavailable);
        }
        let mut e = self.entries.lock().unwrap();
        e.push(entry.to_vec());
        Ok(AuditReceipt {
            seq: (e.len() - 1) as u64,
            entry_hash: sha_hex(entry),
        })
    }
}
impl Audit {
    pub fn texts(&self) -> Vec<String> {
        self.entries
            .lock()
            .unwrap()
            .iter()
            .map(|e| String::from_utf8(e.clone()).unwrap())
            .collect()
    }
}

pub struct Env {
    pub sk: SigningKey,
    pub keys: Keys,
    pub rev: Rev,
    pub spent: Spent,
    pub audit: Audit,
    pub effects: AtomicUsize,
}

pub type TestPep<'a> = Pep<'a, Keys, Rev, Spent, Audit>;

/// A monotonic source that never advances: the default for tests that do not study time.
/// Elapsed time is then 0, so the bound is last now + max skew.
pub struct Frozen;
impl MonotonicClock for Frozen {
    fn now_ms(&self) -> u64 {
        0
    }
}
pub static FROZEN: Frozen = Frozen;

impl Env {
    pub fn new() -> Env {
        let sk = signing_key();
        let mut m = HashMap::new();
        m.insert(sk.kid().to_hex(), sk.verifying_key().to_bytes());
        Env {
            sk,
            keys: Keys {
                map: Mutex::new(m),
                fail: AtomicBool::new(false),
            },
            rev: Rev {
                revoked: Mutex::new(vec![]),
                min_epoch: AtomicU64::new(0),
                fail: AtomicBool::new(false),
                fail_epoch: AtomicBool::new(false),
                seen: Mutex::new(vec![]),
            },
            spent: Spent {
                inner: Mutex::new(HashSet::new()),
                invalid: AtomicBool::new(false),
                fail: AtomicBool::new(false),
            },
            audit: Audit {
                entries: Mutex::new(vec![]),
                fail_at: AtomicI64::new(-1),
                fail_all: AtomicBool::new(false),
                calls: AtomicUsize::new(0),
            },
            effects: AtomicUsize::new(0),
        }
    }
    pub fn pep(&self) -> TestPep<'_> {
        Pep::new(&self.keys, &self.rev, &self.spent, &self.audit, &FROZEN)
    }
    /// A PEP on a caller-supplied monotonic source and skew (clock tests).
    pub fn pep_with<'a>(&'a self, mono: &'a dyn MonotonicClock, skew_ms: i64) -> TestPep<'a> {
        Pep::new(&self.keys, &self.rev, &self.spent, &self.audit, mono).with_max_skew(skew_ms)
    }
    pub fn sign(&self, dec: &Dec) -> String {
        self.sign_domain(Domain::Decision, dec)
    }
    pub fn sign_domain(&self, d: Domain, dec: &Dec) -> String {
        let jcs = canonicalize(dec.json().as_bytes()).unwrap();
        self.sk.sign(d, &jcs).to_hex()
    }
    pub fn effect_count(&self) -> usize {
        self.effects.load(Ordering::SeqCst)
    }
}

/// One request, every field overridable.
#[derive(Clone)]
pub struct Case {
    pub dec: Dec,
    pub dec_bytes: Option<Vec<u8>>,
    pub sig: Option<String>,
    pub action: String,
    pub token: String,
    pub now: i64,
    pub authority: Verdict,
    pub evaluators: Vec<Verdict>,
}

impl Case {
    pub fn new() -> Case {
        Case {
            dec: Dec::allow(),
            dec_bytes: None,
            sig: None,
            action: ACTION.to_string(),
            token: "tok-1".to_string(),
            now: NOW,
            authority: Verdict::Allow,
            evaluators: vec![],
        }
    }
    pub fn dec(mut self, d: Dec) -> Case {
        self.dec = d;
        self
    }
    pub fn action(mut self, a: &str) -> Case {
        self.action = a.to_string();
        self
    }
    pub fn now(mut self, n: i64) -> Case {
        self.now = n;
        self
    }
    pub fn token(mut self, t: &str) -> Case {
        self.token = t.to_string();
        self
    }
    pub fn auth(mut self, a: Verdict, e: &[Verdict]) -> Case {
        self.authority = a;
        self.evaluators = e.to_vec();
        self
    }
    pub fn sig(mut self, s: &str) -> Case {
        self.sig = Some(s.to_string());
        self
    }
    pub fn bytes(mut self, b: &[u8]) -> Case {
        self.dec_bytes = Some(b.to_vec());
        self
    }
    /// Sign and run. The effect counts itself and returns `tool|payload-jcs`.
    pub fn run(&self, env: &Env, pep: &TestPep<'_>) -> Result<Executed<String, ()>, Refusal> {
        let bytes = self
            .dec_bytes
            .clone()
            .unwrap_or_else(|| self.dec.json().into_bytes());
        let sig = self.sig.clone().unwrap_or_else(|| env.sign(&self.dec));
        let req = Request {
            decision: &bytes,
            signature: &sig,
            action: self.action.as_bytes(),
            token_id: &self.token,
            now_unix_ms: self.now,
            authority: self.authority,
            evaluators: &self.evaluators,
        };
        pep.execute(&req, |permit| {
            env.effects.fetch_add(1, Ordering::SeqCst);
            let jcs = to_jcs(permit.payload()).map_err(|_| ())?;
            Ok(format!(
                "{}|{}",
                permit.tool(),
                String::from_utf8(jcs).map_err(|_| ())?
            ))
        })
    }
}

#[track_caller]
pub fn refused_with(env: &Env, r: Result<Executed<String, ()>, Refusal>, code: Code) -> Refusal {
    let before = env.effect_count();
    match r {
        Ok(_) => panic!("expected refusal {code:?}, effect ran"),
        Err(e) => {
            assert_eq!(e.code, code, "wrong refusal code");
            assert_eq!(
                env.effect_count(),
                before,
                "effect must not run on {code:?}"
            );
            e
        }
    }
}
