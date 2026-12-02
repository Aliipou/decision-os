//! Shared by the `pep_*` fuzz targets: in-memory trusted stores and the invariants every
//! `Pep::execute` call must keep, whatever the input.
#![allow(dead_code)]

use dos_core::sign::SigningKey;
use dos_core::store::{
    AuditReceipt, AuditSink, KeyStore, RevocationSource, Spend, SpentStore, StoreError,
};
use dos_core::verdict::Verdict;
use dos_pep::{Code, Executed, Pep, Refusal, Request};
use std::cell::{Cell, RefCell};
use std::collections::HashSet;

/// The trusted kernel key (not the conformance test key, which the PEP refuses).
pub fn kernel_key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

pub fn verdict_of(b: u8) -> Verdict {
    Verdict::ALL[usize::from(b) % Verdict::ALL.len()]
}

pub struct Keys {
    pub kid: String,
    pub key: [u8; 32],
}
impl KeyStore for Keys {
    fn verifying_key(&self, kid: &str, _: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok((kid == self.kid).then_some(self.key))
    }
}

pub struct Rev {
    pub revoked: Vec<String>,
}
impl RevocationSource for Rev {
    fn any_revoked(&self, ids: &[String], _: i64) -> Result<bool, StoreError> {
        Ok(ids.iter().any(|i| self.revoked.contains(i)))
    }
    fn min_epoch(&self, _: &str) -> Result<u64, StoreError> {
        Ok(0)
    }
}

#[derive(Default)]
pub struct Spent(pub RefCell<HashSet<String>>);
impl SpentStore for Spent {
    fn try_spend(&self, id: &str, _: i64) -> Result<Spend, StoreError> {
        if id.is_empty() {
            return Err(StoreError::InvalidInput);
        }
        if self.0.borrow_mut().insert(id.to_owned()) {
            Ok(Spend::First)
        } else {
            Ok(Spend::AlreadySpent)
        }
    }
}

#[derive(Default)]
pub struct Audit(pub RefCell<Vec<Vec<u8>>>);
impl AuditSink for Audit {
    fn append(&self, entry: &[u8]) -> Result<AuditReceipt, StoreError> {
        let mut e = self.0.borrow_mut();
        e.push(entry.to_vec());
        let seq = (e.len() - 1) as u64;
        Ok(AuditReceipt {
            seq,
            entry_hash: format!("{seq:064x}"),
        })
    }
}

pub struct Env {
    pub keys: Keys,
    pub rev: Rev,
    pub spent: Spent,
    pub audit: Audit,
}

impl Env {
    pub fn new(revoked: Vec<String>) -> Env {
        let sk = kernel_key();
        Env {
            keys: Keys {
                kid: sk.kid().to_hex(),
                key: sk.verifying_key().to_bytes(),
            },
            rev: Rev { revoked },
            spent: Spent::default(),
            audit: Audit::default(),
        }
    }
    pub fn pep(&self) -> Pep<'_, Keys, Rev, Spent, Audit> {
        Pep::new(&self.keys, &self.rev, &self.spent, &self.audit)
    }
    pub fn entries(&self) -> usize {
        self.audit.0.borrow().len()
    }
}

/// What the effect saw, if it ran.
pub struct Seen {
    pub tool: String,
    pub payload: dos_core::canon::Value,
    pub verdict: Verdict,
}

/// One call with the invariants that hold for every input:
/// * a refusal never runs the effect and is audited (one entry before the intent, or
///   intent plus outcome when the spend refused);
/// * an effect runs only after its intent entry is written, and gets an outcome entry;
/// * the effect never sees a non-permitting verdict.
pub fn call(env: &Env, pep: &Pep<'_, Keys, Rev, Spent, Audit>, req: &Request<'_>) -> Option<Seen> {
    let before = env.entries();
    let seen: RefCell<Option<Seen>> = RefCell::new(None);
    let runs = Cell::new(0u32);
    let r: Result<Executed<(), ()>, Refusal> = pep.execute(req, |permit| {
        runs.set(runs.get() + 1);
        assert_eq!(
            env.entries(),
            before + 1,
            "effect ran before its intent entry"
        );
        assert!(
            permit.verdict().is_permitting(),
            "effect saw a non-permitting verdict"
        );
        *seen.borrow_mut() = Some(Seen {
            tool: permit.tool().to_owned(),
            payload: permit.payload().clone(),
            verdict: permit.verdict(),
        });
        Ok(())
    });
    match r {
        Ok(ex) => {
            assert_eq!(runs.get(), 1);
            assert!(ex.outcome.is_ok());
            assert_eq!(env.entries(), before + 2, "intent and outcome entries");
        }
        Err(refusal) => {
            assert_eq!(
                runs.get(),
                0,
                "refused but the effect ran: {:?}",
                refusal.code
            );
            assert!(refusal.audit.is_ok(), "refusal not audited");
            let spend_refusal = matches!(
                refusal.code,
                Code::AlreadySpent | Code::BadTokenId | Code::SpentStoreUnavailable
            );
            let want = if spend_refusal {
                before + 2
            } else {
                before + 1
            };
            assert_eq!(env.entries(), want, "audit entries for {:?}", refusal.code);
        }
    }
    seen.into_inner()
}
