//! Workstream A (revocation, E41) through the kernel minter, the live registry and the
//! real PEP: a revoked capability yields no minted decision, a minted but unspent decision
//! dies with its capability, and no interleaving of one revocation with one PEP call lets
//! the effect run after the revocation committed (test model of the mint/revoke/spend
//! race; TLA+ model: formal/revocation/RevocationRace.tla).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use dos_authority::cap::{Right, RightSet, SignedCapability};
use dos_authority::mint::{Grant, delegate, issue_root};
use dos_authority::{
    Accepted, Attestors, BuiltinPdp, Determination, DisqualificationNotice, OwnerKind, Record,
    SignedDisqualification, SignedRevocation, SignedRotation, TrustAnchor, TrustAnchors,
};
use dos_core::canon::{Value, parse_strict};
use dos_core::sign::SigningKey;
use dos_core::store::{
    AuditReceipt, AuditSink, KeyStore, RevocationFreshness, RevocationSource, Spend, SpentStore,
    StalenessBound, StoreError,
};
use dos_core::verdict::Verdict;
use dos_kernel::{
    Decided, Kernel, MintError, Minted, Minter, PolicySource, Proposal, RegistryError,
    RevocationRegistry, Target,
};
use dos_pep::{Code, Pep, Request};

const NOW: i64 = 1_700_000_000_000;
const FAR: i64 = NOW + 86_400_000;

fn root() -> SigningKey {
    SigningKey::from_bytes(&[11u8; 32])
}
fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}
fn kid(k: &SigningKey) -> String {
    k.kid().to_hex()
}
fn att(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[200 + n; 32])
}
fn attestors() -> Attestors {
    Attestors::new(vec![att(1).verifying_key(), att(2).verifying_key()], 2).unwrap()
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

/// owner(root) -> key(1) -> key(2) -> agent:test on `tool:fs/*`.
fn chain() -> Vec<SignedCapability> {
    let dx = [Right::Delegate, Right::Execute];
    let c0 = issue_root(&root(), &grant(&kid(&key(1)), "tool:*", &dx)).unwrap();
    let c1 = delegate(&c0, &key(1), &grant(&kid(&key(2)), "tool:fs/*", &dx), NOW).unwrap();
    let c2 = delegate(
        &c1,
        &key(2),
        &grant("agent:test", "tool:fs/*", &[Right::Execute]),
        NOW,
    )
    .unwrap();
    vec![c0, c1, c2]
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
struct RootKeys;
impl KeyStore for RootKeys {
    fn verifying_key(&self, k: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok((k == kid(&root())).then(|| root().verifying_key().to_bytes()))
    }
}
struct OneKey(String, [u8; 32]);
impl KeyStore for OneKey {
    fn verifying_key(&self, k: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok((k == self.0).then_some(self.1))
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
struct Log {
    entries: Mutex<Vec<Vec<u8>>>,
    fail: AtomicBool,
}
impl AuditSink for Log {
    fn append(&self, e: &[u8]) -> Result<AuditReceipt, StoreError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(StoreError::Unavailable);
        }
        let mut l = self.entries.lock().unwrap();
        l.push(e.to_vec());
        Ok(AuditReceipt {
            seq: l.len() as u64,
            entry_hash: format!("{:064x}", l.len()),
        })
    }
}

struct Allow;
impl PolicySource for Allow {
    fn decide(&self, _: &Proposal<'_>, _: &[String], _: Option<&str>) -> Result<Verdict, String> {
        Ok(Verdict::Allow)
    }
}

fn minter() -> Minter<Allow> {
    Minter::new(Kernel::new(SigningKey::from_bytes(&[9u8; 32])), Allow)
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

fn mint<R: RevocationSource + ?Sized>(
    m: &Minter<Allow>,
    c: &[SignedCapability],
    revs: &R,
    token: u8,
) -> Result<(Minted, Vec<u8>), MintError> {
    let out = m.mint_with_chain(
        &proposal(),
        &[],
        None,
        &[],
        &[token; 16],
        &[token; 16],
        NOW,
        c,
        &BuiltinPdp::new(Vec::new(), false),
        &Anchors,
        revs,
    )?;
    match out.decided {
        Decided::Minted(d) => Ok((d, out.action.jcs().to_vec())),
        Decided::Refused(v) => panic!("refused {v:?}"),
    }
}

/// Runs the decision through the real PEP over `revs` and `spent`; Ok if the effect ran.
fn spend<R: RevocationSource, S: SpentStore>(
    m: &Minter<Allow>,
    d: &Minted,
    action: &[u8],
    revs: &R,
    spent: &S,
    effect: impl FnOnce(),
) -> Result<(), Code> {
    let keys = OneKey(m.kid_hex(), m.verifying_key().to_bytes());
    let log = Log::default();
    let pep = Pep::new(&keys, revs, spent, &log);
    let req = Request {
        decision: &d.decision,
        signature: &d.signature,
        action,
        token_id: &d.token_id,
        now_unix_ms: NOW + 1,
        authority: Verdict::Allow,
        evaluators: &[],
    };
    pep.execute(&req, |_| {
        effect();
        Ok::<(), ()>(())
    })
    .map(|_| ())
    .map_err(|r| r.code)
}

fn revoke(reg: &RevocationRegistry, by: &SigningKey, c: &[SignedCapability], i: usize) {
    let n = SignedRevocation::issue(by, c[i].id(), NOW).unwrap();
    assert!(matches!(
        reg.revoke_holder(n, c, &RootKeys, NOW),
        Ok(Accepted::Appended(_))
    ));
}

fn disqualify(reg: &RevocationRegistry, who: &SigningKey) {
    let d = SignedDisqualification::issue(
        DisqualificationNotice {
            determination: Determination::Disqualify,
            subject: who.kid(),
            evidence: [3; 32],
            at_ms: NOW + i64::from(who.kid().to_bytes()[0]),
        },
        &[&att(1), &att(2)],
    )
    .unwrap();
    reg.attest(d).unwrap();
}

// ---- minter ----

#[test]
fn a_clean_chain_mints_a_decision_bound_to_its_ids_and_principals() {
    let reg = RevocationRegistry::in_memory(Some(attestors()), None);
    let m = minter();
    let c = chain();
    let (d, action) = mint(&m, &c, &reg, 1).unwrap();
    let v = parse_strict(&d.decision).unwrap();
    let Value::Object(f) = v else { panic!() };
    let list = |name: &str| match &f.iter().find(|(k, _)| k == name).unwrap().1 {
        Value::Array(a) => a.len(),
        _ => panic!(),
    };
    assert_eq!(list("capability_ids"), 3);
    assert_eq!(
        list("principals"),
        dos_authority::chain_principals(&c).len()
    );
    assert_eq!(
        spend(&m, &d, &action, &reg, &Spent::default(), || {}),
        Ok(())
    );
}

#[test]
fn a_revoked_capability_is_never_minted() {
    for i in 0..3 {
        let reg = RevocationRegistry::in_memory(None, None);
        revoke(&reg, &root(), &chain(), i);
        let r = mint(&minter(), &chain(), &reg, 1);
        assert_eq!(r.unwrap_err(), MintError::Authority("revoked"));
    }
}

#[test]
fn a_disqualified_issuer_is_never_minted_under() {
    let reg = RevocationRegistry::in_memory(Some(attestors()), None);
    disqualify(&reg, &key(1));
    assert_eq!(
        mint(&minter(), &chain(), &reg, 1).unwrap_err(),
        MintError::Authority("disqualified")
    );
}

#[test]
fn revocation_beats_a_minted_but_unspent_decision() {
    let m = minter();
    let c = chain();
    for i in 0..3 {
        let reg = RevocationRegistry::in_memory(None, None);
        let (d, action) = mint(&m, &c, &reg, 1).unwrap();
        // key(1) holds c0: it may revoke c1 and c2; the root may revoke anything.
        let by = if i == 0 { root() } else { key(1) };
        revoke(&reg, &by, &c, i);
        assert_eq!(
            spend(&m, &d, &action, &reg, &Spent::default(), || {}),
            Err(Code::Revoked)
        );
    }
}

#[test]
fn disqualification_beats_a_minted_but_unspent_decision() {
    let m = minter();
    let reg = RevocationRegistry::in_memory(Some(attestors()), None);
    let (d, action) = mint(&m, &chain(), &reg, 1).unwrap();
    disqualify(&reg, &key(2));
    assert_eq!(
        spend(&m, &d, &action, &reg, &Spent::default(), || {}),
        Err(Code::Disqualified)
    );
}

#[test]
fn the_delegate_cannot_revoke_upward_or_undo() {
    let reg = RevocationRegistry::in_memory(Some(attestors()), None);
    let c = chain();
    revoke(&reg, &key(1), &c, 1);
    // key(2), the delegate of c1, cannot revoke c0, and nothing it signs lifts c1.
    let n = SignedRevocation::issue(&key(2), c[0].id(), NOW).unwrap();
    assert_eq!(
        reg.revoke_holder(n, &c, &RootKeys, NOW),
        Err(RegistryError::Refused(
            dos_authority::AuthorityError::RevokerNotAncestor
        ))
    );
    let lift = SignedDisqualification::issue(
        DisqualificationNotice {
            determination: Determination::Reinstate,
            subject: key(2).kid(),
            evidence: [0; 32],
            at_ms: NOW,
        },
        &[&key(2), &root()],
    )
    .unwrap();
    assert!(reg.attest(lift).is_err());
    assert_eq!(
        mint(&minter(), &c, &reg, 2).unwrap_err(),
        MintError::Authority("revoked")
    );
    assert_eq!(reg.revocation_epoch(), Ok(1));
}

// ---- the race (test model) ----

/// Revokes link `target` in `reg` at the `at`-th call (0-based) the PEP makes to either the
/// revocation source or the spent store (and never, if `at` is past the last call).
struct Racing<'a> {
    reg: &'a RevocationRegistry,
    chain: &'a [SignedCapability],
    target: usize,
    at: usize,
    calls: AtomicUsize,
    fired: AtomicBool,
}
impl Racing<'_> {
    fn tick(&self) {
        if self.calls.fetch_add(1, Ordering::SeqCst) == self.at {
            let by = if self.target == 0 { root() } else { key(1) };
            let n = SignedRevocation::issue(&by, self.chain[self.target].id(), NOW).unwrap();
            self.reg
                .revoke_holder(n, self.chain, &RootKeys, NOW)
                .unwrap();
            self.fired.store(true, Ordering::SeqCst);
        }
    }
}
impl RevocationSource for Racing<'_> {
    fn any_revoked(&self, ids: &[String], now: i64) -> Result<bool, StoreError> {
        self.tick();
        self.reg.any_revoked(ids, now)
    }
    fn min_epoch(&self, k: &str) -> Result<u64, StoreError> {
        self.tick();
        self.reg.min_epoch(k)
    }
    fn any_disqualified(&self, kids: &[String], now: i64) -> Result<bool, StoreError> {
        self.tick();
        self.reg.any_disqualified(kids, now)
    }
    fn revocation_epoch(&self) -> Result<u64, StoreError> {
        self.tick();
        self.reg.revocation_epoch()
    }
}
struct RacingSpent<'a>(&'a Racing<'a>, Spent);
impl SpentStore for RacingSpent<'_> {
    fn try_spend(&self, id: &str, exp: i64) -> Result<Spend, StoreError> {
        self.0.tick();
        let r = self.1.try_spend(id, exp);
        self.0.tick();
        r
    }
}

/// Every interleaving of one revocation (of any link) with one PEP call: the effect runs
/// only if the revocation had not committed when the effect was entered, and it does run
/// when the revocation comes after every PEP read (no spurious refusal).
#[test]
fn no_interleaving_runs_an_effect_after_the_revocation() {
    let m = minter();
    let c = chain();
    for target in 0..3 {
        let mut ran_after_last_read = false;
        for at in 0..16 {
            let reg = RevocationRegistry::in_memory(None, None);
            let (d, action) = mint(&m, &c, &reg, 1).unwrap();
            let race = Racing {
                reg: &reg,
                chain: &c,
                target,
                at,
                calls: AtomicUsize::new(0),
                fired: AtomicBool::new(false),
            };
            let spent = RacingSpent(&race, Spent::default());
            let fired_at_effect = AtomicBool::new(false);
            let r = spend(&m, &d, &action, &race, &spent, || {
                fired_at_effect.store(race.fired.load(Ordering::SeqCst), Ordering::SeqCst);
            });
            if r.is_ok() {
                assert!(
                    !fired_at_effect.load(Ordering::SeqCst),
                    "target {target}, revoked at call {at}: the effect ran after the revocation"
                );
                if !race.fired.load(Ordering::SeqCst) {
                    ran_after_last_read = true;
                }
            } else {
                assert_eq!(r, Err(Code::Revoked), "target {target}, at {at}");
                assert!(race.fired.load(Ordering::SeqCst));
            }
        }
        assert!(
            ran_after_last_read,
            "liveness: some schedule runs the effect"
        );
    }
}

// ---- registry: audit, persistence, poisoning, staleness ----

#[test]
fn every_record_is_audited() {
    let log = Arc::new(Log::default());
    let reg = RevocationRegistry::in_memory(Some(attestors()), Some(log.clone()));
    revoke(&reg, &key(1), &chain(), 1);
    disqualify(&reg, &key(2));
    let e = log.entries.lock().unwrap().clone();
    assert_eq!(e.len(), 2);
    let text = String::from_utf8(e[0].clone()).unwrap();
    assert!(text.contains(r#""type":"revocation""#), "{text}");
    assert!(text.contains(r#""record_kind":"holder""#), "{text}");
    assert!(text.contains(&chain()[1].id().to_hex()), "{text}");
}

#[test]
fn a_failing_audit_sink_cannot_block_a_revocation() {
    let log = Arc::new(Log::default());
    log.fail.store(true, Ordering::SeqCst);
    let reg = RevocationRegistry::in_memory(None, Some(log));
    let m = minter();
    let c = chain();
    let n = SignedRevocation::issue(&key(1), c[1].id(), NOW).unwrap();
    assert_eq!(
        reg.revoke_holder(n, &c, &RootKeys, NOW),
        Err(RegistryError::Audit)
    );
    assert!(reg.is_poisoned());
    // Poisoned: every read refuses, so nothing is minted and nothing runs.
    assert_eq!(
        mint(&m, &c, &reg, 1).unwrap_err(),
        MintError::Authority("store_unavailable")
    );
    let clean = RevocationRegistry::in_memory(None, None);
    let (d, action) = mint(&m, &c, &clean, 2).unwrap();
    assert_eq!(
        spend(&m, &d, &action, &reg, &Spent::default(), || {}),
        Err(Code::RevocationUnavailable)
    );
}

fn tmp(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("dos-rev-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("revocations.jsonl")
}

#[test]
fn records_survive_a_restart() {
    let p = tmp("restart");
    let c = chain();
    {
        let reg =
            RevocationRegistry::open_with(&p, Some(attestors()), Some(Arc::new(RootKeys)), None)
                .unwrap();
        revoke(&reg, &key(1), &c, 2);
        disqualify(&reg, &key(4));
    }
    let reg = RevocationRegistry::open_with(&p, Some(attestors()), Some(Arc::new(RootKeys)), None)
        .unwrap();
    assert_eq!(reg.revocation_epoch(), Ok(2));
    assert_eq!(
        mint(&minter(), &c, &reg, 1).unwrap_err(),
        MintError::Authority("revoked")
    );
    assert_eq!(reg.any_disqualified(&[kid(&key(4))], NOW), Ok(true));
}

#[test]
fn an_altered_file_refuses_to_open() {
    let p = tmp("altered");
    let c = chain();
    {
        let reg = RevocationRegistry::open_with(&p, None, Some(Arc::new(RootKeys)), None).unwrap();
        revoke(&reg, &key(1), &c, 2);
    }
    let good = std::fs::read(&p).unwrap();
    // Unterminated last record (a torn write).
    std::fs::write(&p, &good[..good.len() - 1]).unwrap();
    assert!(matches!(
        RevocationRegistry::open_with(&p, None, Some(Arc::new(RootKeys)), None),
        Err(RegistryError::Corrupt(_))
    ));
    // The same record twice.
    let mut twice = good.clone();
    twice.extend_from_slice(&good);
    std::fs::write(&p, &twice).unwrap();
    assert!(matches!(
        RevocationRegistry::open_with(&p, None, Some(Arc::new(RootKeys)), None),
        Err(RegistryError::Corrupt(_))
    ));
    // A flipped byte.
    let mut flipped = good.clone();
    let i = flipped.iter().position(|b| *b == b'"').unwrap();
    flipped[i] = b'\'';
    std::fs::write(&p, &flipped).unwrap();
    assert!(matches!(
        RevocationRegistry::open_with(&p, None, Some(Arc::new(RootKeys)), None),
        Err(RegistryError::Corrupt(_))
    ));
    std::fs::write(&p, &good).unwrap();
    assert!(RevocationRegistry::open_with(&p, None, Some(Arc::new(RootKeys)), None).is_ok());
}

#[test]
fn a_stale_replica_refuses_minting_and_spending() {
    let m = minter();
    let c = chain();
    let upstream = RevocationRegistry::in_memory(None, None);
    revoke(&upstream, &key(1), &c, 2);
    let replica = RevocationRegistry::in_memory(None, None).with_keys(Arc::new(RootKeys));
    replica.observe_now(NOW);
    let bounded = StalenessBound::new(&replica, 5_000);
    // Never synced: stale.
    assert_eq!(
        mint(&m, &c, &bounded, 1).unwrap_err(),
        MintError::Authority("store_unavailable")
    );
    // Synced but without the record: fresh, so it grants (the bound is the contract).
    replica.mark_synced(NOW);
    assert!(mint(&m, &c, &bounded, 1).is_ok());
    // The record arrives; the decision minted before it now dies at the PEP.
    let (d, action) = mint(&m, &c, &bounded, 3).unwrap();
    for r in upstream.records().unwrap() {
        replica.ingest(r).unwrap();
    }
    assert_eq!(
        spend(&m, &d, &action, &bounded, &Spent::default(), || {}),
        Err(Code::Revoked)
    );
    // Past the bound with no new sync: refused whatever the state.
    let later = RevocationRegistry::in_memory(None, None);
    later.observe_now(NOW);
    later.mark_synced(NOW - 5_002);
    let (d, action) = mint(&m, &c, &RevocationRegistry::in_memory(None, None), 4).unwrap();
    assert_eq!(
        spend(
            &m,
            &d,
            &action,
            &StalenessBound::new(&later, 5_000),
            &Spent::default(),
            || {}
        ),
        Err(Code::RevocationUnavailable)
    );
}

#[test]
fn a_replica_does_not_take_an_unverifiable_reinstatement() {
    let upstream = RevocationRegistry::in_memory(Some(attestors()), None);
    disqualify(&upstream, &key(2));
    let replica = RevocationRegistry::in_memory(Some(attestors()), None);
    for r in upstream.records().unwrap() {
        replica.ingest(r).unwrap();
    }
    let forged = SignedDisqualification::issue(
        DisqualificationNotice {
            determination: Determination::Reinstate,
            subject: key(2).kid(),
            evidence: [0; 32],
            at_ms: NOW,
        },
        &[&key(5), &key(6)],
    )
    .unwrap();
    assert!(
        replica
            .ingest(Record::Attested {
                determination: forged
            })
            .is_err()
    );
    assert_eq!(replica.any_disqualified(&[kid(&key(2))], NOW), Ok(true));
}

// ---- review fixes (RV-1 .. RV-4 and extras) ----

fn anchor_record(by: &SigningKey, target: &SignedCapability) -> Record {
    Record::Anchor {
        notice: SignedRevocation::issue(by, target.id(), NOW).unwrap(),
    }
}

#[test]
fn ingest_applies_the_live_rules_to_every_record_kind() {
    let c = chain();
    let replica =
        RevocationRegistry::in_memory(Some(attestors()), None).with_keys(Arc::new(RootKeys));
    replica.observe_now(NOW);
    // A genuine anchor record is taken; one signed by a non-anchor is not.
    assert!(matches!(
        replica.ingest(anchor_record(&root(), &c[2])),
        Ok(Accepted::Appended(1))
    ));
    assert!(matches!(
        replica.ingest(anchor_record(&key(1), &c[1])),
        Err(RegistryError::Refused(_))
    ));
    // A holder record whose signer is below the target is refused, even over ingest.
    let n = SignedRevocation::issue(&key(2), c[1].id(), NOW).unwrap();
    assert!(
        replica
            .ingest(Record::Holder {
                notice: n,
                chain: c[..2].to_vec()
            })
            .is_err()
    );
    // Without anchor keys a replica takes no anchor or holder record at all.
    let bare = RevocationRegistry::in_memory(Some(attestors()), None);
    assert!(bare.ingest(anchor_record(&root(), &c[2])).is_err());
    assert_eq!(bare.revocation_epoch(), Ok(0));
}

#[test]
fn ingest_refuses_a_replayed_determination() {
    let upstream = RevocationRegistry::in_memory(Some(attestors()), None);
    let det = |d, at| {
        SignedDisqualification::issue(
            DisqualificationNotice {
                determination: d,
                subject: key(2).kid(),
                evidence: [1; 32],
                at_ms: at,
            },
            &[&att(1), &att(2)],
        )
        .unwrap()
    };
    let r1 = det(Determination::Reinstate, NOW + 1);
    upstream
        .attest(det(Determination::Disqualify, NOW))
        .unwrap();
    upstream.attest(r1.clone()).unwrap();
    upstream
        .attest(det(Determination::Disqualify, NOW + 2))
        .unwrap();
    let replica = RevocationRegistry::in_memory(Some(attestors()), None);
    for r in upstream.records().unwrap() {
        replica.ingest(r).unwrap();
    }
    assert_eq!(
        replica.ingest(Record::Attested { determination: r1 }),
        Err(RegistryError::Refused(
            dos_authority::AuthorityError::StaleDetermination
        ))
    );
    assert_eq!(replica.any_disqualified(&[kid(&key(2))], NOW), Ok(true));
}

#[test]
fn a_sync_time_ahead_of_the_local_clock_is_clamped_and_audited() {
    let log = Arc::new(Log::default());
    let reg = RevocationRegistry::in_memory(None, Some(log.clone()));
    reg.observe_now(NOW);
    reg.mark_synced(NOW + 1_000_000);
    assert_eq!(reg.synced_at_ms(), Ok(NOW));
    let e = log.entries.lock().unwrap().clone();
    assert_eq!(e.len(), 1);
    assert!(
        String::from_utf8(e[0].clone())
            .unwrap()
            .contains("revocation_sync_clamped")
    );
    // Fresh now, stale once the local clock is past the bound.
    let b = StalenessBound::new(&reg, 1_000);
    assert!(b.any_revoked(&["x".into()], NOW + 1_000).is_ok());
    assert!(b.any_revoked(&["x".into()], NOW + 1_001).is_err());
    // Within the clock it is taken as is.
    reg.observe_now(NOW + 5_000);
    reg.mark_synced(NOW + 4_000);
    assert_eq!(reg.synced_at_ms(), Ok(NOW + 4_000));
}

#[test]
fn the_minter_clock_never_goes_back() {
    let m = minter();
    let reg = RevocationRegistry::in_memory(None, None);
    let issued = |d: &Minted| {
        let Value::Object(f) = parse_strict(&d.decision).unwrap() else {
            panic!()
        };
        match &f.iter().find(|(k, _)| k == "issued_at_ms").unwrap().1 {
            Value::Number(n) => n.get() as i64,
            _ => panic!(),
        }
    };
    let later = m
        .mint_with_chain(
            &proposal(),
            &[],
            None,
            &[],
            &[1; 16],
            &[1; 16],
            NOW + 60_000,
            &chain(),
            &BuiltinPdp::new(Vec::new(), false),
            &Anchors,
            &reg,
        )
        .unwrap();
    let Decided::Minted(later) = later.decided else {
        panic!()
    };
    // A rolled-back clock: the decision is still issued at the high-water time.
    let (back, _) = mint(&m, &chain(), &reg, 2).unwrap();
    assert_eq!(issued(&later), NOW + 60_000);
    assert_eq!(issued(&back), NOW + 60_000);
}

#[test]
fn the_audit_log_holds_the_chain_head() {
    let log = Arc::new(Log::default());
    let p = tmp("head");
    let c = chain();
    let reg = RevocationRegistry::open_with(
        &p,
        Some(attestors()),
        Some(Arc::new(RootKeys)),
        Some(log.clone()),
    )
    .unwrap();
    revoke(&reg, &key(1), &c, 2);
    disqualify(&reg, &key(4));
    let head = dos_core::sign::hex_encode(&reg.head().unwrap());
    let last = String::from_utf8(log.entries.lock().unwrap().last().unwrap().clone()).unwrap();
    assert!(
        last.contains(&format!(r#""entry_sha256":"{head}""#)),
        "{last}"
    );
    drop(reg);
    // Cutting the last line leaves a valid shorter chain whose head no longer matches the
    // audit log: detectable against it (and owner replicas), not from the file alone.
    let bytes = std::fs::read(&p).unwrap();
    let cut = bytes[..bytes.len() - 1]
        .iter()
        .rposition(|b| *b == b'\n')
        .unwrap()
        + 1;
    std::fs::write(&p, &bytes[..cut]).unwrap();
    let reopened =
        RevocationRegistry::open_with(&p, Some(attestors()), Some(Arc::new(RootKeys)), None)
            .unwrap();
    assert_ne!(dos_core::sign::hex_encode(&reopened.head().unwrap()), head);
    drop(reopened);
    // Removing the FIRST line breaks the chain: refused.
    let first = bytes.iter().position(|b| *b == b'\n').unwrap() + 1;
    std::fs::write(&p, &bytes[first..]).unwrap();
    assert!(matches!(
        RevocationRegistry::open_with(&p, Some(attestors()), Some(Arc::new(RootKeys)), None),
        Err(RegistryError::Corrupt(_))
    ));
}

#[test]
fn rotation_survives_a_restart() {
    let p = tmp("rotate");
    let new_set = || {
        dos_authority::Attestors::new(vec![att(3).verifying_key(), att(4).verifying_key()], 2)
            .unwrap()
    };
    {
        let reg = RevocationRegistry::open_with(&p, Some(attestors()), None, None).unwrap();
        reg.rotate(SignedRotation::issue(new_set(), 1, &[&att(1), &att(2)]).unwrap())
            .unwrap();
        let d = SignedDisqualification::issue(
            DisqualificationNotice {
                determination: Determination::Disqualify,
                subject: key(7).kid(),
                evidence: [2; 32],
                at_ms: NOW,
            },
            &[&att(3), &att(4)],
        )
        .unwrap();
        reg.attest(d).unwrap();
    }
    // Reopened from the GENESIS set: the rotation in the file brings it to the new set.
    let reg = RevocationRegistry::open_with(&p, Some(attestors()), None, None).unwrap();
    assert_eq!(reg.any_disqualified(&[kid(&key(7))], NOW), Ok(true));
    assert_eq!(reg.revocation_epoch(), Ok(2));
}
