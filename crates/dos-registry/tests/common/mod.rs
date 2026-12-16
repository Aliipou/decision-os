//! Fixtures: fixed keys, a genesis, record builders.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Mutex;

use dos_audit::{Anchor, Head};
use dos_authority::cap::{Right, RightSet, SignedCapability};
use dos_authority::mint::{Grant, delegate, issue_root};
use dos_core::canon::Value;
use dos_core::sign::SigningKey;
use dos_core::store::StoreError;
use dos_registry::record::{Kind, body_value, l, n, s, sign};
use dos_registry::{Ctx, Record, Registry, Reject};

pub const REG: &str = "reg-1";
pub const WINDOW: i64 = 1_000;
pub const T0: i64 = 10_000;
pub const LATER: i64 = T0 + 10 * WINDOW;

/// Person key `i` (1..=40).
pub fn pk(i: u8) -> SigningKey {
    SigningKey::from_bytes(&[i; 32])
}
/// Kid of person key `i`, memoized (deriving a public key is slow in debug builds).
pub fn kid(i: u8) -> String {
    static KIDS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    KIDS.get_or_init(|| (0..=255u8).map(|j| pk(j).kid().to_hex()).collect())[usize::from(i)].clone()
}
/// Attestor key `i` (1..=3).
pub fn ak(i: u8) -> SigningKey {
    SigningKey::from_bytes(&[200 + i; 32])
}
/// A key nobody registered: the operator, a kernel key, an admin.
pub fn operator() -> SigningKey {
    SigningKey::from_bytes(&[250; 32])
}

pub fn genesis() -> Record {
    let b = body_value(
        Kind::Genesis,
        "",
        0,
        vec![
            ("registry_id", s(REG)),
            (
                "attestors",
                l(&[
                    ak(1).verifying_key().to_hex(),
                    ak(2).verifying_key().to_hex(),
                    ak(3).verifying_key().to_hex(),
                ]),
            ),
            ("threshold", n(2)),
            ("commons", l(&["water:*", "air"])),
            ("challenge_window_ms", n(WINDOW as u64)),
        ],
    )
    .unwrap();
    sign(&b, &[]).unwrap()
}

pub fn rec(
    kind: Kind,
    version: u64,
    fields: Vec<(&str, Value)>,
    signers: &[&SigningKey],
) -> Record {
    sign(&body_value(kind, REG, version, fields).unwrap(), signers).unwrap()
}

pub struct W {
    pub reg: Registry,
    pub now: i64,
}

impl W {
    pub fn new() -> W {
        W {
            reg: Registry::from_genesis(&genesis()).unwrap(),
            now: T0,
        }
    }
    /// A registry with persons 1..=n registered.
    pub fn with(np: u8) -> W {
        let mut w = W::new();
        for i in 1..=np {
            w.register(i).unwrap();
        }
        w
    }
    pub fn apply(&mut self, r: &Record) -> Result<u64, Reject> {
        self.reg.apply(r, self.now, &Ctx::default())
    }
    pub fn at(&mut self, t: i64) -> &mut W {
        self.now = t;
        self
    }
    pub fn register(&mut self, i: u8) -> Result<u64, Reject> {
        let r = rec(
            Kind::RegisterPerson,
            0,
            vec![
                ("person", s(&kid(i))),
                ("key", s(&pk(i).verifying_key().to_hex())),
            ],
            &[&pk(i), &ak(1), &ak(2)],
        );
        self.apply(&r)
    }
    pub fn nonce(&self, o: &str) -> u64 {
        self.reg.object(o).map_or(0, |e| e.nonce)
    }
    pub fn pver(&self, i: u8) -> u64 {
        self.reg.person(&kid(i)).unwrap().version
    }
    pub fn acquire(&mut self, o: &str, who: u8, witness: u8) -> Result<u64, Reject> {
        let r = rec(
            Kind::Acquire,
            self.nonce(o),
            vec![
                ("object", s(o)),
                ("claimant", s(&kid(who))),
                ("basis", s("first_possession")),
                ("evidence", s(&"ab".repeat(32))),
                ("witnesses", l(&[kid(witness)])),
            ],
            &[&pk(who), &pk(witness)],
        );
        self.apply(&r)
    }
    pub fn transfer(
        &mut self,
        o: &str,
        to: &[String],
        signers: &[&SigningKey],
    ) -> Result<u64, Reject> {
        let r = rec(
            Kind::Transfer,
            self.nonce(o),
            vec![
                ("object", s(o)),
                ("to", l(to)),
                ("kind", s("deed")),
                ("terms", s(&"cd".repeat(32))),
            ],
            signers,
        );
        self.apply(&r)
    }
    /// Person `who` holds `o` undisputed and past its window.
    pub fn own(&mut self, o: &str, who: u8, witness: u8) {
        self.acquire(o, who, witness).unwrap();
        self.now += 2 * WINDOW;
    }
    pub fn attest(&mut self, kind: Kind, who: u8, extra: &[&SigningKey]) -> Result<u64, Reject> {
        let mut signers: Vec<&SigningKey> = vec![];
        let a1 = ak(1);
        let a2 = ak(2);
        signers.push(&a1);
        signers.push(&a2);
        signers.extend_from_slice(extra);
        let r = rec(
            kind,
            self.pver(who),
            vec![("person", s(&kid(who)))],
            &signers,
        );
        self.apply(&r)
    }
    pub fn entity(
        &mut self,
        id: &str,
        class: &str,
        members: &[String],
        signers: &[&SigningKey],
    ) -> Result<u64, Reject> {
        let r = rec(
            Kind::RegisterEntity,
            0,
            vec![
                ("entity", s(id)),
                ("class", s(class)),
                ("members", l(members)),
            ],
            signers,
        );
        self.apply(&r)
    }
    pub fn appoint(&mut self, o: &str, party: u8, arbiter: u8) -> Result<u64, Reject> {
        let r = rec(
            Kind::Appoint,
            self.nonce(o),
            vec![
                ("object", s(o)),
                ("party", s(&kid(party))),
                ("arbiter", s(&kid(arbiter))),
            ],
            &[&pk(party)],
        );
        self.apply(&r)
    }
    pub fn challenge(&mut self, o: &str, who: u8) -> Result<u64, Reject> {
        let r = rec(
            Kind::Challenge,
            self.nonce(o),
            vec![
                ("object", s(o)),
                ("challenger", s(&kid(who))),
                ("grounds", s(&"ef".repeat(32))),
            ],
            &[&pk(who)],
        );
        self.apply(&r)
    }
    pub fn adjudicate(&mut self, o: &str, arbiter: u8, award: &[String]) -> Result<u64, Reject> {
        let r = rec(
            Kind::Adjudicate,
            self.nonce(o),
            vec![
                ("object", s(o)),
                ("arbiter", s(&kid(arbiter))),
                ("award", l(award)),
                ("forum", s("arbitration")),
                ("decision", s(&"12".repeat(32))),
            ],
            &[&pk(arbiter)],
        );
        self.apply(&r)
    }
    pub fn mandate(
        &mut self,
        o: &str,
        actor: u8,
        exp: i64,
        signers: &[&SigningKey],
    ) -> Result<u64, Reject> {
        let r = rec(
            Kind::JointMandate,
            self.nonce(o),
            vec![
                ("object", s(o)),
                ("actor", s(&kid(actor))),
                ("expires_at_ms", n(exp as u64)),
            ],
            signers,
        );
        self.apply(&r)
    }
}

pub fn rights(rs: &[Right]) -> RightSet {
    RightSet::of(rs)
}

pub fn grant(subject: &str, res: &[&str], rs: &[Right], exp: i64) -> Grant {
    Grant {
        subject: subject.to_string(),
        resources: res.iter().map(|x| x.to_string()).collect(),
        rights: rights(rs),
        expires_at_ms: exp,
        epoch: 0,
    }
}

/// principal -> agent, one root link on `res` with `rs`.
pub fn chain_to(
    principal: &SigningKey,
    agent: &str,
    res: &[&str],
    rs: &[Right],
) -> Vec<SignedCapability> {
    vec![issue_root(principal, &grant(agent, res, rs, LATER * 10)).unwrap()]
}

/// principal -> middle -> agent.
pub fn chain2(
    principal: &SigningKey,
    middle: &SigningKey,
    agent: &str,
    res: &[&str],
) -> Vec<SignedCapability> {
    let c0 = issue_root(
        principal,
        &grant(
            &middle.kid().to_hex(),
            res,
            &[Right::Delegate, Right::Write],
            LATER * 10,
        ),
    )
    .unwrap();
    let c1 = delegate(
        &c0,
        middle,
        &grant(agent, res, &[Right::Write], LATER * 10),
        T0,
    )
    .unwrap();
    vec![c0, c1]
}

pub fn chain_value(c: &[SignedCapability]) -> Value {
    Value::Array(c.iter().map(|x| x.to_value().unwrap()).collect())
}

pub fn artifact(
    w: &mut W,
    o: &str,
    agent: &SigningKey,
    chain: &[SignedCapability],
) -> Result<u64, Reject> {
    let r = rec(
        Kind::CreateArtifact,
        w.nonce(o),
        vec![
            ("artifact", s(o)),
            ("agent_key", s(&agent.verifying_key().to_hex())),
            ("chain", chain_value(chain)),
        ],
        &[agent],
    );
    w.apply(&r)
}

/// In-memory anchor with failure and rollback switches.
#[derive(Default)]
pub struct MemAnchor {
    pub head: Mutex<Option<Head>>,
    pub fail_publish: Mutex<bool>,
    pub fail_latest: Mutex<bool>,
}

impl Anchor for MemAnchor {
    fn publish(&self, head: &Head) -> Result<(), StoreError> {
        if *self.fail_publish.lock().unwrap() {
            return Err(StoreError::Unavailable);
        }
        *self.head.lock().unwrap() = Some(head.clone());
        Ok(())
    }
    fn latest(&self) -> Result<Option<Head>, StoreError> {
        if *self.fail_latest.lock().unwrap() {
            return Err(StoreError::Unavailable);
        }
        Ok(self.head.lock().unwrap().clone())
    }
}
