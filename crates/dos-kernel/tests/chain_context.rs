//! Merge of rust/integrate (#17, `context_digest`) into ws/revocation (`mint_with_chain`):
//! the capability path signs the policy context too. A chain-minted decision carries both
//! the chain binding (`capability_ids`, `principals`) and `context_digest`; the PEP runs it
//! only under the hints it was minted under, and a revoked link refuses it under those
//! same hints.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::HashSet;
use std::sync::Mutex;

use dos_authority::cap::{Right, RightSet, SignedCapability};
use dos_authority::mint::{Grant, delegate, issue_root};
use dos_authority::{BuiltinPdp, OwnerKind, TrustAnchor, TrustAnchors};
use dos_core::canon::{Value, parse_strict};
use dos_core::sign::SigningKey;
use dos_core::store::{
    AuditReceipt, AuditSink, KeyStore, RevocationSource, Spend, SpentStore, StoreError,
};
use dos_core::verdict::Verdict;
use dos_kernel::{Decided, Kernel, Minted, Minter, PolicySource, Proposal, Target};
use dos_pep::{Code, Pep, Request};

const NOW: i64 = 1_700_000_000_000;
const FAR: i64 = NOW + 86_400_000;

fn root() -> SigningKey {
    SigningKey::from_bytes(&[21u8; 32])
}
fn key1() -> SigningKey {
    SigningKey::from_bytes(&[22u8; 32])
}

fn grant(subject: &str, res: &str, rights: &[Right]) -> Grant {
    Grant {
        subject: subject.into(),
        resources: vec![res.into()],
        rights: RightSet::of(rights),
        expires_at_ms: FAR,
        epoch: 1,
    }
}

fn chain() -> Vec<SignedCapability> {
    let dx = [Right::Delegate, Right::Execute];
    let c0 = issue_root(&root(), &grant(&key1().kid().to_hex(), "tool:*", &dx)).unwrap();
    let c1 = delegate(
        &c0,
        &key1(),
        &grant("agent:test", "tool:fs/*", &[Right::Execute]),
        NOW,
    )
    .unwrap();
    vec![c0, c1]
}

struct Anchors;
impl TrustAnchors for Anchors {
    fn anchor(&self, k: &str, _now: i64) -> Result<Option<TrustAnchor>, StoreError> {
        Ok((k == root().kid().to_hex()).then(|| TrustAnchor {
            key: root().verifying_key().to_bytes(),
            domain: vec!["tool:*".into()],
            kind: OwnerKind::Human,
        }))
    }
}

struct OneKey(String, [u8; 32]);
impl KeyStore for OneKey {
    fn verifying_key(&self, k: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok((k == self.0).then_some(self.1))
    }
}

#[derive(Default)]
struct Revs(Mutex<HashSet<String>>);
impl RevocationSource for Revs {
    fn any_revoked(&self, ids: &[String], _now: i64) -> Result<bool, StoreError> {
        let r = self.0.lock().unwrap();
        Ok(ids.iter().any(|i| r.contains(i)))
    }
    fn min_epoch(&self, _k: &str) -> Result<u64, StoreError> {
        Ok(0)
    }
    fn any_disqualified(&self, _kids: &[String], _now: i64) -> Result<bool, StoreError> {
        Ok(false) // a live feed with nobody disqualified (the default fails closed)
    }
}

#[derive(Default)]
struct Spent(Mutex<HashSet<String>>);
impl SpentStore for Spent {
    fn try_spend(&self, id: &str, _exp: i64) -> Result<Spend, StoreError> {
        Ok(if self.0.lock().unwrap().insert(id.to_owned()) {
            Spend::First
        } else {
            Spend::AlreadySpent
        })
    }
}

#[derive(Default)]
struct Log(Mutex<usize>);
impl AuditSink for Log {
    fn append(&self, _e: &[u8]) -> Result<AuditReceipt, StoreError> {
        let mut n = self.0.lock().unwrap();
        *n += 1;
        Ok(AuditReceipt {
            seq: *n as u64,
            entry_hash: format!("{:064x}", *n),
        })
    }
}

struct Allow;
impl PolicySource for Allow {
    fn decide(&self, _: &Proposal<'_>, _: &[String], _: Option<&str>) -> Result<Verdict, String> {
        Ok(Verdict::Allow)
    }
}

fn proposal() -> Proposal<'static> {
    Proposal {
        target: Target::Tool {
            server: "fs",
            tool: "write_file",
        },
        actor: "agent:test",
        purpose: "",
        labels: &[],
        payload: parse_strict(br#"{"path":"/x"}"#).unwrap(),
    }
}

fn mint(m: &Minter<Allow>, hints: &[String], token: u8) -> (Minted, Vec<u8>) {
    let out = m
        .mint_with_chain(
            &proposal(),
            hints,
            None,
            &[],
            &[token; 16],
            &[token; 16],
            NOW,
            &chain(),
            &BuiltinPdp::new(Vec::new(), false),
            &Anchors,
            &Revs::default(),
        )
        .unwrap();
    match out.decided {
        Decided::Minted(d) => (d, out.action.jcs().to_vec()),
        Decided::Refused(v) => panic!("refused {v:?}"),
    }
}

fn run(
    m: &Minter<Allow>,
    d: &Minted,
    action: &[u8],
    revs: &Revs,
    hints: &[String],
) -> Result<(), Code> {
    let keys = OneKey(m.kid_hex(), m.verifying_key().to_bytes());
    let (spent, log) = (Spent::default(), Log::default());
    let pep = Pep::new(&keys, revs, &spent, &log);
    let req = Request {
        decision: &d.decision,
        signature: &d.signature,
        action,
        token_id: &d.token_id,
        now_unix_ms: NOW + 1,
        authority: Verdict::Allow,
        evaluators: &[Verdict::Allow],
    };
    pep.execute_in_context(&req, hints, |_| Ok::<(), ()>(()))
        .map(|_| ())
        .map_err(|r| r.code)
}

fn members(d: &Minted) -> Vec<String> {
    match parse_strict(&d.decision).unwrap() {
        Value::Object(f) => f.into_iter().map(|(k, _)| k).collect(),
        _ => panic!("not an object"),
    }
}

fn h(xs: &[&str]) -> Vec<String> {
    xs.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn chain_ctx_01_a_chain_minted_decision_signs_both_the_binding_and_the_hints() {
    let m = Minter::new(Kernel::new(SigningKey::from_bytes(&[23u8; 32])), Allow);
    let (d, _) = mint(&m, &h(&["readOnlyHint"]), 1);
    let k = members(&d);
    for want in ["capability_ids", "principals", "context_digest"] {
        assert!(k.iter().any(|x| x == want), "{want} missing: {k:?}");
    }
    // No hints: no context member, the binding stays.
    let (d, _) = mint(&m, &[], 2);
    let k = members(&d);
    assert!(k.iter().any(|x| x == "capability_ids"));
    assert!(!k.iter().any(|x| x == "context_digest"), "{k:?}");
}

#[test]
fn chain_ctx_02_the_pep_runs_it_only_under_its_hints_and_refuses_a_revoked_link() {
    let m = Minter::new(Kernel::new(SigningKey::from_bytes(&[24u8; 32])), Allow);
    let hints = h(&["readOnlyHint"]);
    let revs = Revs::default();
    let (d, a) = mint(&m, &hints, 3);
    assert_eq!(run(&m, &d, &a, &revs, &[]), Err(Code::ContextMismatch));
    assert_eq!(
        run(&m, &d, &a, &revs, &h(&["destructiveHint"])),
        Err(Code::ContextMismatch)
    );
    assert_eq!(run(&m, &d, &a, &revs, &hints), Ok(()));
    // A link revoked after mint: refused under the right hints too.
    let (d, a) = mint(&m, &hints, 4);
    revs.0.lock().unwrap().insert(chain()[1].id().to_hex());
    assert_eq!(run(&m, &d, &a, &revs, &hints), Err(Code::Revoked));
}
