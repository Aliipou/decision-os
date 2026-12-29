//! Review of PR #38 (rv38) at fac97d5: the live registry's clock, a second opener of the
//! registry file, a record that cannot be replayed, and two things the PEP does not check
//! again for a chain-minted decision.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use dos_authority::cap::{Right, RightSet, SignedCapability};
use dos_authority::mint::{Grant, delegate, issue_root};
use dos_authority::{
    Attestors, BuiltinPdp, Determination, DisqualificationNotice, OwnerKind,
    SignedDisqualification, SignedRevocation, TrustAnchor, TrustAnchors,
};
use dos_core::canon::parse_strict;
use dos_core::sign::SigningKey;
use dos_core::store::{
    AuditReceipt, AuditSink, KeyStore, RevocationSource, Spend, SpentStore, StoreError,
};
use dos_core::verdict::Verdict;
use dos_kernel::{
    Decided, Kernel, Minted, Minter, PolicySource, Proposal, RevocationRegistry, Target,
};
use dos_pep::{Pep, Request};

const DAY: i64 = 86_400_000;

fn wall() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}
fn root() -> SigningKey {
    SigningKey::from_bytes(&[11; 32])
}
fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}
fn kid(k: &SigningKey) -> String {
    k.kid().to_hex()
}
fn grant(subject: &str, resources: Vec<String>, rights: &[Right], exp: i64) -> Grant {
    Grant {
        subject: subject.into(),
        resources,
        rights: RightSet::of(rights),
        expires_at_ms: exp,
        epoch: 1,
    }
}

/// owner(root) -> key(1) -> key(2) -> agent:test, the leaf expiring at `leaf_exp`.
fn chain(now: i64, leaf_exp: i64) -> Vec<SignedCapability> {
    let dx = [Right::Delegate, Right::Execute];
    let exp = now + DAY;
    let c0 = issue_root(
        &root(),
        &grant(&kid(&key(1)), vec!["tool:*".into()], &dx, exp),
    )
    .unwrap();
    let c1 = delegate(
        &c0,
        &key(1),
        &grant(&kid(&key(2)), vec!["tool:fs/*".into()], &dx, exp),
        now,
    )
    .unwrap();
    let c2 = delegate(
        &c1,
        &key(2),
        &grant(
            "agent:test",
            vec!["tool:fs/*".into()],
            &[Right::Execute],
            leaf_exp,
        ),
        now,
    )
    .unwrap();
    vec![c0, c1, c2]
}

struct RootKeys;
impl KeyStore for RootKeys {
    fn verifying_key(&self, k: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok((k == kid(&root())).then(|| root().verifying_key().to_bytes()))
    }
}
struct Anchors;
impl TrustAnchors for Anchors {
    fn anchor(&self, k: &str, _now: i64) -> Result<Option<TrustAnchor>, StoreError> {
        Ok((k == kid(&root())).then(|| TrustAnchor {
            key: root().verifying_key().to_bytes(),
            domain: vec!["tool:*".into()],
            kind: OwnerKind::Human,
        }))
    }
}

fn holder_notice(signer: &SigningKey, c: &SignedCapability, at: i64) -> SignedRevocation {
    SignedRevocation::issue(signer, c.id(), at).unwrap()
}

fn attestors() -> Attestors {
    Attestors::new(vec![key(201).verifying_key(), key(202).verifying_key()], 2).unwrap()
}
fn disqualify(subject: &SigningKey, at_ms: i64) -> SignedDisqualification {
    SignedDisqualification::issue(
        DisqualificationNotice {
            determination: Determination::Disqualify,
            subject: subject.kid(),
            evidence: [0; 32],
            at_ms,
        },
        &[&key(201), &key(202)],
    )
    .unwrap()
}

/// E-A8 (owner decision): before the first `observe_now` the host wall clock bounds a
/// determination. A holder revocation taken ten minutes ago must not replace it with a
/// frozen mark: a genuine disqualification signed now has to be accepted.
#[test]
fn rv38_a_holder_revocation_must_not_freeze_the_attestors_clock() {
    let now = wall();
    let c = chain(now, now + DAY);
    let control = RevocationRegistry::in_memory(Some(attestors()), None);
    control
        .attest(disqualify(&key(9), now))
        .expect("control: a fresh registry takes a determination signed now");

    let reg = RevocationRegistry::in_memory(Some(attestors()), None);
    let ten_minutes_ago = now - 600_000;
    reg.revoke_holder(
        holder_notice(&key(2), &c[2], ten_minutes_ago),
        &c,
        &RootKeys,
        ten_minutes_ago,
    )
    .expect("control: the holder revocation is taken");
    let r = reg.attest(disqualify(&key(9), now));
    assert!(
        r.is_ok(),
        "a compromised key cannot be disqualified after an unrelated revocation: {r:?}"
    );
}

/// design/revocation.md: "a corrupt [caller clock] cannot block" a revocation. One accepted
/// revocation by the lowest holder with a low `now` must not make the root's revocation,
/// made with the correct time, refused.
#[test]
fn rv38_a_low_clock_revocation_must_not_block_later_revocations() {
    let now = wall();
    let c = chain(now, now + DAY);
    let reg = RevocationRegistry::in_memory(None, None);
    let _ = reg.revoke_holder(holder_notice(&key(2), &c[2], 1), &c, &RootKeys, 1);
    let r = reg.revoke_holder(holder_notice(&root(), &c[1], now), &c, &RootKeys, now);
    let ids = [c[1].id().to_hex()];
    assert!(
        r.is_ok() && reg.any_revoked(&ids, now) != Ok(false),
        "the root's revocation was refused, the capability stays live: {r:?}"
    );
}

/// "One revocation state": a second registry on the same file must be refused, or its
/// revocations must reach the first one (or the first one must stop answering).
#[test]
fn rv38_a_second_opener_must_not_leave_the_first_answering_not_revoked() {
    let now = wall();
    let c = chain(now, now + DAY);
    let path = tmp("two-openers");
    let first = RevocationRegistry::open(&path, None, None).unwrap();
    let Ok(second) = RevocationRegistry::open(&path, None, None) else {
        return; // refused: correct
    };
    second
        .revoke_holder(holder_notice(&root(), &c[1], now), &c, &RootKeys, now)
        .unwrap();
    let answer = first.any_revoked(&[c[1].id().to_hex()], now);
    assert!(
        answer != Ok(false),
        "the first registry still answers `not revoked`: {answer:?}"
    );
}

/// design/revocation.md: every record passes the same checks live and at replay. A record
/// the registry accepts must not make the file unopenable.
#[test]
fn rv38_an_accepted_revocation_must_replay_after_a_restart() {
    let now = wall();
    let resources: Vec<String> = (0..64)
        .map(|i| format!("tool:{}{i:02}", "\u{1}".repeat(240)))
        .collect();
    let big = issue_root(
        &root(),
        &grant("agent:test", resources, &[Right::Execute], now + DAY),
    )
    .unwrap();
    let c = vec![big];
    let path = tmp("replay");
    let keys: Arc<dyn KeyStore + Send + Sync> = Arc::new(RootKeys);
    let reg = RevocationRegistry::open_with(&path, None, Some(keys.clone()), None).unwrap();
    let accepted = reg.revoke_holder(holder_notice(&root(), &c[0], now), &c, &RootKeys, now);
    drop(reg);
    let reopened = RevocationRegistry::open_with(&path, None, Some(keys), None);
    assert!(
        reopened.is_ok(),
        "accepted live ({accepted:?}) but the file no longer opens: {:?}",
        reopened.err()
    );
}

fn tmp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("dos-rv38-{}-{name}.log", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

// ---- chain-minted decisions at the PEP ----

struct Allow;
impl PolicySource for Allow {
    fn decide(&self, _: &Proposal<'_>, _: &[String], _: Option<&str>) -> Result<Verdict, String> {
        Ok(Verdict::Allow)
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
struct Sink(AtomicU64);
impl AuditSink for Sink {
    fn append(&self, _: &[u8]) -> Result<AuditReceipt, StoreError> {
        let seq = self.0.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(AuditReceipt {
            seq,
            entry_hash: format!("{seq:064x}"),
        })
    }
}
struct KernelKey(String, [u8; 32]);
impl KeyStore for KernelKey {
    fn verifying_key(&self, k: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok((k == self.0).then_some(self.1))
    }
}
/// A live source whose epoch floor for the chain's root can be raised.
#[derive(Default)]
struct Floor {
    floor: AtomicU64,
    changes: AtomicU64,
}
impl RevocationSource for Floor {
    fn any_revoked(&self, _: &[String], _: i64) -> Result<bool, StoreError> {
        Ok(false)
    }
    fn any_disqualified(&self, _: &[String], _: i64) -> Result<bool, StoreError> {
        Ok(false)
    }
    fn min_epoch(&self, root_kid: &str) -> Result<u64, StoreError> {
        Ok(if root_kid == kid(&root()) {
            self.floor.load(Ordering::SeqCst)
        } else {
            0
        })
    }
    fn revocation_epoch(&self) -> Result<u64, StoreError> {
        Ok(self.changes.load(Ordering::SeqCst))
    }
}

fn mint(m: &Minter<Allow>, c: &[SignedCapability], revs: &Floor, now: i64) -> (Minted, Vec<u8>) {
    let p = Proposal {
        target: Target::Tool {
            server: "fs",
            tool: "write_file",
        },
        actor: "agent:test",
        purpose: "",
        labels: &[],
        payload: parse_strict(br#"{"path":"/x"}"#).unwrap(),
    };
    let out = m
        .mint_with_chain(
            &p,
            &[],
            None,
            &[],
            &[3; 16],
            &[4; 16],
            now,
            c,
            &BuiltinPdp::new(Vec::new(), false),
            &Anchors,
            revs,
        )
        .expect("control: the chain grants at mint time");
    match out.decided {
        Decided::Minted(d) => (d, out.action.jcs().to_vec()),
        Decided::Refused(v) => panic!("refused {v:?}"),
    }
}

fn ran(m: &Minter<Allow>, d: &Minted, action: &[u8], revs: &Floor, now: i64) -> bool {
    let keys = KernelKey(m.kid_hex(), m.verifying_key().to_bytes());
    let (spent, sink) = (Spent::default(), Sink::default());
    let pep = Pep::new(&keys, revs, &spent, &sink);
    let req = Request {
        decision: &d.decision,
        signature: &d.signature,
        action,
        token_id: &d.token_id,
        now_unix_ms: now,
        authority: Verdict::Allow,
        evaluators: &[Verdict::Allow],
    };
    let mut ran = false;
    let _ = pep.execute::<(), (), _>(&req, |_| {
        ran = true;
        Ok(())
    });
    ran
}

fn minter() -> Minter<Allow> {
    Minter::new(Kernel::new(key(99)), Allow)
}

/// U-EXPIRY (spec/INVARIANT_MAP.md): a capability is refused at or after its expiry.
#[test]
fn rv38_no_effect_after_the_capability_expired() {
    const NOW: i64 = 1_700_000_000_000;
    let (m, revs) = (minter(), Floor::default());
    let c = chain(NOW, NOW + 1_000);
    let (d, action) = mint(&m, &c, &revs, NOW);
    assert!(
        ran(&m, &d, &action, &revs, NOW + 1),
        "control: it runs while the capability lives"
    );
    assert!(
        !ran(&m, &d, &action, &revs, NOW + 5_000),
        "the effect ran 4 s after the capability expired"
    );
}

/// U-EPOCH / design/revocation.md goal 4: raising the epoch floor of the capability's root
/// must beat a minted but unspent decision.
#[test]
fn rv38_a_raised_epoch_floor_beats_an_unspent_chain_decision() {
    const NOW: i64 = 1_700_000_000_000;
    let (m, revs) = (minter(), Floor::default());
    let c = chain(NOW, NOW + DAY);
    let (d, action) = mint(&m, &c, &revs, NOW);
    assert!(
        ran(&m, &d, &action, &revs, NOW + 1),
        "control: it runs before the floor is raised"
    );
    revs.floor.store(2, Ordering::SeqCst);
    revs.changes.fetch_add(1, Ordering::SeqCst);
    assert!(
        !ran(&m, &d, &action, &revs, NOW + 2),
        "the effect ran under an epoch-1 chain although its root's floor is 2"
    );
}
