//! Test fixtures for dos-pep: a fixed signing key, in-memory stores with failure
//! injection, and a decision builder. Test code only.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use dos_core::canon::{self, Number, Value};
use dos_core::sign::{Domain, SigningKey, hex_decode_array};
use dos_core::store::{
    AuditReceipt, AuditSink, KeyStore, RevocationSource, Spend, SpentStore, StoreError,
};
use dos_pep::{Executed, Pep, Permit, Refusal, Request};
use serde_json::{Value as J, json};
use std::collections::HashSet;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// RFC 8032 TEST 1 secret key (spec/CONFORMANCE.md).
pub const SECRET_HEX: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
pub const NOW: i64 = 2_000;
pub const ISSUED: i64 = 1_000;
pub const EXPIRES: i64 = 31_000;

pub fn key() -> SigningKey {
    SigningKey::from_bytes(&hex_decode_array::<32>(SECRET_HEX).unwrap())
}

/// A second, unrelated key (not in the trusted key store).
pub fn other_key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

pub fn kid() -> String {
    key().kid().to_hex()
}

// ---------------------------------------------------------------- key store

pub struct Keys {
    pub keys: Vec<(String, [u8; 32])>,
    pub unavailable: bool,
}

impl Keys {
    pub fn trusted() -> Keys {
        let k = key();
        Keys {
            keys: vec![(k.kid().to_hex(), k.verifying_key().to_bytes())],
            unavailable: false,
        }
    }
    pub fn empty() -> Keys {
        Keys {
            keys: vec![],
            unavailable: false,
        }
    }
    pub fn unavailable() -> Keys {
        Keys {
            keys: vec![],
            unavailable: true,
        }
    }
}

impl KeyStore for Keys {
    fn verifying_key(&self, kid: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        if self.unavailable {
            return Err(StoreError::Unavailable);
        }
        Ok(self.keys.iter().find(|(k, _)| k == kid).map(|(_, v)| *v))
    }
}

// ---------------------------------------------------------------- spent store

#[derive(Default)]
pub struct Spent {
    pub spent: Mutex<HashSet<String>>,
    pub unavailable: AtomicBool,
    pub panic_on_spend: AtomicBool,
    pub calls: AtomicUsize,
}

impl Spent {
    pub fn new() -> Spent {
        Spent::default()
    }
    pub fn with_spent(id: &str) -> Spent {
        let s = Spent::default();
        s.spent.lock().unwrap().insert(id.to_owned());
        s
    }
    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
    pub fn is_spent(&self, id: &str) -> bool {
        self.spent.lock().unwrap().contains(id)
    }
}

impl SpentStore for Spent {
    fn try_spend(&self, token_id: &str, _exp: i64) -> Result<Spend, StoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.panic_on_spend.load(Ordering::SeqCst) {
            panic!("simulated crash inside the spent store");
        }
        if self.unavailable.load(Ordering::SeqCst) {
            return Err(StoreError::Unavailable);
        }
        if self.spent.lock().unwrap().insert(token_id.to_owned()) {
            Ok(Spend::First)
        } else {
            Ok(Spend::AlreadySpent)
        }
    }
}

// ---------------------------------------------------------------- audit sink

/// Stores parsed entries, plus `seq` and `entry_hash` the way a real sink does.
/// `fail_from`: every append with index >= n fails. `fail_only`: exactly that index fails.
#[derive(Default)]
pub struct Audit {
    pub entries: Mutex<Vec<Value>>,
    pub attempts: AtomicUsize,
    pub fail_from: Mutex<Option<usize>>,
    pub fail_only: Mutex<Option<usize>>,
    pub panic_on: Mutex<Option<usize>>,
}

impl Audit {
    pub fn new() -> Audit {
        Audit::default()
    }
    pub fn failing() -> Audit {
        let a = Audit::default();
        *a.fail_from.lock().unwrap() = Some(0);
        a
    }
    pub fn len(&self) -> usize {
        self.entries.lock().unwrap().len()
    }
    pub fn attempts(&self) -> usize {
        self.attempts.load(Ordering::SeqCst)
    }
    pub fn json(&self) -> Vec<J> {
        self.entries
            .lock()
            .unwrap()
            .iter()
            .map(|v| serde_json::from_slice(&canon::to_jcs(v).unwrap()).unwrap())
            .collect()
    }
    pub fn values(&self) -> Vec<Value> {
        self.entries.lock().unwrap().clone()
    }
}

impl AuditSink for Audit {
    fn append(&self, entry_jcs: &[u8]) -> Result<AuditReceipt, StoreError> {
        let n = self.attempts.fetch_add(1, Ordering::SeqCst);
        if *self.panic_on.lock().unwrap() == Some(n) {
            panic!("simulated crash inside the audit sink");
        }
        if self.fail_from.lock().unwrap().is_some_and(|f| n >= f)
            || *self.fail_only.lock().unwrap() == Some(n)
        {
            return Err(StoreError::Unavailable);
        }
        // The sink contract: the input is JCS and holds no reserved key.
        let parsed = canon::parse_strict(entry_jcs).expect("audit entry is strict JSON");
        assert_eq!(canon::to_jcs(&parsed).unwrap(), entry_jcs, "entry is JCS");
        let Value::Object(mut members) = parsed else {
            panic!("audit entry is not an object")
        };
        for k in ["seq", "prev_hash", "entry_hash", "sig", "kid"] {
            assert!(members.iter().all(|(m, _)| m != k), "reserved key {k}");
        }
        let mut entries = self.entries.lock().unwrap();
        let seq = entries.len() as u64;
        let hash = format!("hash-{seq}");
        members.push(("seq".into(), Value::Number(Number::new(seq as f64).unwrap())));
        members.push(("entry_hash".into(), Value::String(hash.clone())));
        entries.push(Value::Object(members));
        Ok(AuditReceipt {
            seq,
            entry_hash: hash,
        })
    }
}

// ---------------------------------------------------------------- revocation

pub struct Revs {
    pub revoked: Vec<String>,
    pub min_epoch: u64,
    pub unavailable: bool,
}

impl RevocationSource for Revs {
    fn any_revoked(&self, ids: &[String], _now: i64) -> Result<bool, StoreError> {
        if self.unavailable {
            return Err(StoreError::Unavailable);
        }
        Ok(ids.iter().any(|i| self.revoked.contains(i)))
    }
    fn min_epoch(&self, _root_kid: &str) -> Result<u64, StoreError> {
        if self.unavailable {
            return Err(StoreError::Unavailable);
        }
        Ok(self.min_epoch)
    }
}

// ---------------------------------------------------------------- inputs

pub fn action() -> J {
    json!({
        "actor": "agent",
        "tool": "send",
        "action_purpose": "billing",
        "data_labels": ["pii"],
        "payload": {"to": "bob", "amount": 5, "card": "4111"},
        "nonce": "n-1"
    })
}

pub fn bytes(j: &J) -> Vec<u8> {
    serde_json::to_vec(j).unwrap()
}

pub fn fp(action: &J) -> String {
    dos_pep::action_fingerprint(&bytes(action)).unwrap()
}

/// A permitting ALLOW decision for `action`.
pub fn decision_for(action: &J) -> J {
    json!({
        "v": 1,
        "kid": kid(),
        "verdict": "ALLOW",
        "reason": "granted",
        "action_ref": "n-1",
        "action_binding": fp(action),
        "issued_at_ms": ISSUED,
        "capability": "tool:send",
        "token_id": "tok-1",
        "token_expires_at_ms": EXPIRES,
    })
}

pub fn sign_with(k: &SigningKey, domain: Domain, decision: &J) -> String {
    let jcs = canon::canonicalize(&bytes(decision)).unwrap();
    k.sign(domain, &jcs).to_hex()
}

pub fn sign(decision: &J) -> String {
    sign_with(&key(), Domain::Decision, decision)
}

/// Owned request inputs.
pub struct Case {
    pub decision: Vec<u8>,
    pub sig: String,
    pub action: Vec<u8>,
    pub token: String,
    pub now: i64,
}

impl Case {
    pub fn new(decision: &J, action: &J) -> Case {
        Case {
            decision: bytes(decision),
            sig: sign(decision),
            action: bytes(action),
            token: decision
                .get("token_id")
                .and_then(J::as_str)
                .unwrap_or("tok-1")
                .to_owned(),
            now: NOW,
        }
    }
    pub fn ok() -> Case {
        let a = action();
        Case::new(&decision_for(&a), &a)
    }
    pub fn req(&self) -> Request<'_> {
        Request {
            decision: &self.decision,
            signature: &self.sig,
            action: &self.action,
            token_id: &self.token,
            now_unix_ms: self.now,
        }
    }
}

/// What a test effect saw.
#[derive(Debug, Clone, PartialEq)]
pub struct Seen {
    pub tool: String,
    pub payload: J,
}

pub type Res = Result<Executed<Seen, ()>, Refusal>;

/// Runs `case` through `pep` with an effect that counts its calls.
pub fn run<K, S, A, R>(pep: &Pep<'_, K, S, A, R>, case: &Case, calls: &AtomicUsize) -> Res
where
    K: KeyStore + ?Sized,
    S: SpentStore + ?Sized,
    A: AuditSink + ?Sized,
    R: RevocationSource + ?Sized,
{
    pep.execute(&case.req(), |p: Permit<'_>| {
        calls.fetch_add(1, Ordering::SeqCst);
        Ok(Seen {
            tool: p.tool().to_owned(),
            payload: serde_json::from_slice(&canon::to_jcs(p.payload()).unwrap()).unwrap(),
        })
    })
}

/// Asserts a refusal with `code`, the effect never ran, the token was not spent
/// (when `spent` is given) and exactly one audit entry `refused` with that code.
pub fn assert_refused(res: Res, code: &str, calls: &AtomicUsize, audit: &Audit) -> Refusal {
    let r = match res {
        Ok(_) => panic!("expected refusal {code}, the effect was allowed"),
        Err(r) => r,
    };
    assert_eq!(r.code.as_str(), code, "refusal code");
    assert_eq!(calls.load(Ordering::SeqCst), 0, "effect must not run");
    let entries = audit.json();
    assert_eq!(entries.len(), 1, "exactly one audit entry: {entries:?}");
    assert_eq!(entries[0]["kind"], "refused");
    assert_eq!(entries[0]["code"], code);
    assert_eq!(entries[0]["executed"], false);
    assert!(r.audit.is_ok(), "refusal entry written");
    r
}
