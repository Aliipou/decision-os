//! A signing "kernel" and in-memory trusted stores, so every broker test goes through the PEP:
//! a decision signed by a trusted key, bound to the exact action, with a one-time token.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_broker::{Broker, BrokerError, Output};
use dos_core::canon::{parse_strict, to_jcs};
use dos_core::sign::{Domain, SigningKey};
use dos_core::store::{
    AuditReceipt, AuditSink, KeyStore, RevocationSource, Spend, SpentStore, StoreError,
};
use dos_core::verdict::Verdict;
use dos_pep::{Code, Executed, Pep, Refusal, Request};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

pub const ISSUED: i64 = 1_000;
pub const EXPIRES: i64 = 10_000;
pub const NOW: i64 = 5_000;

pub struct Keys(pub HashMap<String, [u8; 32]>);
impl KeyStore for Keys {
    fn verifying_key(&self, kid: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok(self.0.get(kid).copied())
    }
}

pub struct NoRevocations;
impl RevocationSource for NoRevocations {
    fn any_revoked(&self, _ids: &[String], _now: i64) -> Result<bool, StoreError> {
        Ok(false)
    }
    fn min_epoch(&self, _root: &str) -> Result<u64, StoreError> {
        Ok(0)
    }
}

pub struct Spent(pub Mutex<HashSet<String>>);
impl SpentStore for Spent {
    fn try_spend(&self, id: &str, _exp: i64) -> Result<Spend, StoreError> {
        if self.0.lock().unwrap().insert(id.to_string()) {
            Ok(Spend::First)
        } else {
            Ok(Spend::AlreadySpent)
        }
    }
}

pub struct Audit {
    pub entries: Mutex<Vec<String>>,
    pub fail: AtomicBool,
}
impl AuditSink for Audit {
    fn append(&self, entry: &[u8]) -> Result<AuditReceipt, StoreError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(StoreError::Unavailable);
        }
        let mut e = self.entries.lock().unwrap();
        e.push(String::from_utf8(entry.to_vec()).unwrap());
        Ok(AuditReceipt {
            seq: (e.len() - 1) as u64,
            entry_hash: format!("{:064x}", e.len()),
        })
    }
}

/// One authorized action: what an agent would present to the broker.
#[derive(Clone)]
pub struct Authorized {
    pub decision: Vec<u8>,
    pub signature: String,
    pub action: Vec<u8>,
    pub token: String,
}

pub struct Kernel {
    pub sk: SigningKey,
    pub keys: Keys,
    pub rev: NoRevocations,
    pub spent: Spent,
    pub audit: Audit,
    n: AtomicUsize,
}

impl Kernel {
    pub fn new() -> Kernel {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let mut m = HashMap::new();
        m.insert(sk.kid().to_hex(), sk.verifying_key().to_bytes());
        Kernel {
            sk,
            keys: Keys(m),
            rev: NoRevocations,
            spent: Spent(Mutex::new(HashSet::new())),
            audit: Audit {
                entries: Mutex::new(Vec::new()),
                fail: AtomicBool::new(false),
            },
            n: AtomicUsize::new(0),
        }
    }

    pub fn pep(&self) -> Pep<'_, Keys, NoRevocations, Spent, Audit> {
        Pep::new(&self.keys, &self.rev, &self.spent, &self.audit)
    }

    /// The action an agent proposes: `tool` with `args` as the payload.
    pub fn action(tool: &str, args: &serde_json::Value, nonce: &str) -> Vec<u8> {
        serde_json::json!({
            "actor": "agent",
            "tool": tool,
            "action_purpose": "test",
            "nonce": nonce,
            "payload": args,
        })
        .to_string()
        .into_bytes()
    }

    /// A decision with `verdict`, signed by `sk`, bound to exactly `action`.
    pub fn sign_for(
        &self,
        sk: &SigningKey,
        verdict: &str,
        tool: &str,
        action: &[u8],
        token: &str,
    ) -> (Vec<u8>, String) {
        let parsed = parse_strict(action).unwrap();
        let view = dos_core::fingerprint::view(&parsed).unwrap();
        let d = serde_json::json!({
            "v": 1,
            "kid": sk.kid().to_hex(),
            "verdict": verdict,
            "action_ref": view.action_ref,
            "action_binding": view.binding,
            "issued_at_ms": ISSUED,
            "capability": format!("tool:{tool}"),
            "token_id": token,
            "token_expires_at_ms": EXPIRES,
            "reason": "test",
        })
        .to_string();
        let jcs = to_jcs(&parse_strict(d.as_bytes()).unwrap()).unwrap();
        let sig = sk.sign(Domain::Decision, &jcs).to_hex();
        (d.into_bytes(), sig)
    }

    /// The kernel allows `tool(args)` and mints a fresh one-time token for it.
    pub fn authorize(&self, tool: &str, args: &serde_json::Value) -> Authorized {
        let n = self.n.fetch_add(1, Ordering::SeqCst);
        let token = format!("tok-{n}");
        let action = Kernel::action(tool, args, &format!("nonce-{n}"));
        let (decision, signature) = self.sign_for(&self.sk, "ALLOW", tool, &action, &token);
        Authorized {
            decision,
            signature,
            action,
            token,
        }
    }

    pub fn present(
        &self,
        broker: &Broker,
        a: &Authorized,
    ) -> Result<Executed<Output, BrokerError>, Refusal> {
        let req = Request {
            decision: &a.decision,
            signature: &a.signature,
            action: &a.action,
            token_id: &a.token,
            now_unix_ms: NOW,
            authority: Verdict::Allow,
            evaluators: &[],
        };
        broker.execute(&self.pep(), &req)
    }

    /// Authorize and present once. `Err` is the PEP refusal code or the broker error code.
    pub fn call(
        &self,
        broker: &Broker,
        tool: &str,
        args: serde_json::Value,
    ) -> Result<Output, String> {
        let a = self.authorize(tool, &args);
        match self.present(broker, &a) {
            Ok(ex) => ex.result.map_err(|e| e.code.to_string()),
            Err(r) => Err(format!("pep:{:?}", r.code)),
        }
    }
}

/// The call was refused (by the PEP or the broker) and did nothing.
#[track_caller]
pub fn refused(r: Result<Output, String>) -> String {
    match r {
        Ok(o) => panic!("expected a refusal, effect ran: {o:?}"),
        Err(e) => e,
    }
}

pub fn pep_code(r: Result<Executed<Output, BrokerError>, Refusal>) -> Code {
    match r {
        Ok(ex) => panic!("expected a PEP refusal, got {:?}", ex.result),
        Err(r) => r.code,
    }
}
