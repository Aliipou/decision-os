//! Independent red-team tests for workstream E (write-ahead audit). Tests named `finding_*`
//! fail on the reviewed code; tests named `kill_*` pass and pin behaviour so that mutants of
//! the checks (head-hash, fork evidence, ordering, domain separation) are caught.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use dos_audit::merkle;
use dos_audit::*;
use dos_core::canon::{self, Value};
use dos_core::sign::{Domain, SigningKey};
use dos_core::store::{AuditReceipt, AuditSink, KeyStore, StoreError};

const LOG: [u8; 32] = [3u8; 32];
const VICTIM: [u8; 32] = [21u8; 32];
const OTHER: [u8; 32] = [22u8; 32];

struct Keys(HashMap<String, [u8; 32]>);
impl Keys {
    fn of(secrets: &[[u8; 32]]) -> Keys {
        Keys(
            secrets
                .iter()
                .map(|s| {
                    let k = SigningKey::from_bytes(s);
                    (k.kid().to_hex(), k.verifying_key().to_bytes())
                })
                .collect(),
        )
    }
}
impl KeyStore for Keys {
    fn verifying_key(&self, kid: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok(self.0.get(kid).copied())
    }
}

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dos-rv-wal-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn anchor_of(log: &Path) -> PathBuf {
    let mut a = log.as_os_str().to_os_string();
    a.push(".anchor");
    PathBuf::from(a)
}

fn read(log: &Path, keys: &Keys) -> Result<VerifiedLog, VerifyError> {
    let anchor = read_anchor_file(&anchor_of(log), keys, 0)?;
    let opts = VerifyOptions {
        keys,
        now_unix_ms: 0,
        python_compat: false,
        anchor,
    };
    read_verified(&std::fs::read(log).unwrap(), &opts)
}

fn put(s: &FileSink, j: &str) -> AuditReceipt {
    s.append(j.as_bytes()).unwrap()
}

/// A log of `n` notes whose content depends on `variant` (so two variants have different roots).
fn log_of(n: u32, variant: &str, tag: &str) -> (PathBuf, FileSink) {
    let d = dir(tag);
    let log = d.join("audit.log");
    let s = FileSink::open(&log, &LOG).unwrap();
    for i in 0..n {
        put(&s, &format!(r#"{{"kind":"note","n":{i},"v":"{variant}"}}"#));
    }
    (log, s)
}

fn head_of(log: &Path, size: u64, keys: &Keys) -> (LogTree, TreeHead) {
    let t = LogTree::new(&read(log, keys).unwrap()).unwrap();
    let h = t.tree_head(size, &SigningKey::from_bytes(&LOG)).unwrap();
    (t, h)
}

fn entry(seq: u64, hash: &str, members: &[(&str, Value)]) -> LogEntry {
    LogEntry {
        seq,
        entry_hash: hash.to_owned(),
        line: Vec::new(),
        members: members
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.clone()))
            .collect(),
    }
}
fn st(s: &str) -> Value {
    Value::String(s.to_owned())
}

// ---------------------------------------------------------------------------------------------
// FINDINGS (fail on the reviewed code)
// ---------------------------------------------------------------------------------------------

/// RV-1. The replica holds two signed heads (size 5, then size 9). The log later signs a
/// *different* root at size 5. That is ForkEvidence against the held size-5 head, but
/// `advance` only compares with the latest head, so it answers `Inconsistent` and a third party
/// gets nothing.
#[test]
fn finding_fork_against_an_earlier_held_head_is_not_evidence() {
    let keys = Keys::of(&[LOG]);
    let (log_a, s_a) = log_of(5, "a", "rv1-a");
    let (t5, h5a) = head_of(&log_a, 5, &keys);
    let mut r = Replica::start(h5a.clone(), &keys, 0).unwrap();
    for i in 5..9 {
        put(&s_a, &format!(r#"{{"kind":"note","n":{i},"v":"a"}}"#));
    }
    let _ = t5;
    let (t9, h9a) = head_of(&log_a, 9, &keys);
    r.advance(h9a, &t9.consistency(5, 9).unwrap(), &keys, 0).unwrap();

    // The log writer shows the owner a different history of the same size 5, validly signed.
    let (log_b, _s_b) = log_of(5, "b", "rv1-b");
    let (_tb, h5b) = head_of(&log_b, 5, &keys);
    assert_eq!(h5a.size, h5b.size);
    assert_ne!(h5a.root, h5b.root);
    match r.advance(h5b.clone(), &[], &keys, 0) {
        Err(ReplicaError::Fork(ev)) => assert!(ev.holds(&keys, 0)),
        other => panic!("two signed size-5 roots held, no ForkEvidence: {other:?}"),
    }
    // The evidence exists: the pair is checkable by a third party.
    assert!(ForkEvidence { a: h5a, b: h5b }.holds(&keys, 0));
}

/// RV-2. The owner's erasure is blocked by a damaged payload file: `redact` returns `Corrupt`
/// and deletes nothing, so one flipped byte (bit rot, or the operator) keeps the personal data
/// on disk against the owner's signed request.
#[test]
fn finding_owner_cannot_erase_a_payload_file_that_no_longer_opens_its_commitment() {
    let d = dir("rv2");
    let log = d.join("audit.log");
    let s = FileSink::open(&log, &LOG).unwrap();
    let store = PayloadStore::open(d.join("p")).unwrap();
    let owner = SigningKey::from_bytes(&VICTIM);
    let okid = owner.kid().to_hex();
    let c = store.put(&okid, b"amount=5 to=bob").unwrap();
    let f = d.join("p").join(format!("{c}.payload"));
    let mut b = std::fs::read(&f).unwrap();
    *b.last_mut().unwrap() ^= 1;
    std::fs::write(&f, b).unwrap();
    let persons = Keys::of(&[VICTIM]);
    let sig = sign_redaction(&owner, &c).unwrap();
    let r = store.redact(&s, &persons, 0, &c, &okid, &sig);
    assert_eq!(r, Ok(()), "owner's signed erasure refused");
    assert!(!f.exists(), "the owner's data is still on disk after a signed erasure");
}

/// RV-3. `check_write_ahead` resets an intent's "has outcome" flag when the same intent entry
/// appears twice in the slice, so an intent released twice passes. A repeated seq / entry_hash
/// is not a chain.
#[test]
fn finding_write_ahead_check_accepts_a_repeated_intent_entry() {
    let ih = "aa".repeat(32);
    let intent = |seq| entry(seq, &ih, &[("kind", st("intent"))]);
    let outcome = |seq, h: &str| {
        entry(
            seq,
            h,
            &[
                ("kind", st("outcome")),
                ("intent_hash", st(&ih)),
                ("executed", Value::Bool(true)),
            ],
        )
    };
    let log = vec![
        intent(0),
        outcome(1, &"bb".repeat(32)),
        intent(0), // same seq, same hash again
        outcome(3, &"cc".repeat(32)),
    ];
    let r = check_write_ahead(&log);
    assert!(r.is_err(), "one intent, two executed outcomes accepted: {r:?}");
}

// ---------------------------------------------------------------------------------------------
// KILL TESTS (pass; pin behaviour against mutants)
// ---------------------------------------------------------------------------------------------

fn forged_head(size: u64, root: &str, head_hash: &str, key: &SigningKey) -> TreeHead {
    let kid = key.kid().to_hex();
    let text = format!(
        r#"{{"kind":"tree-head","size":{size},"root":"{root}","head_hash":"{head_hash}","log_kid":"{kid}"}}"#
    );
    let v = canon::parse_strict(text.as_bytes()).unwrap();
    let bytes = canon::to_jcs(&v).unwrap();
    TreeHead {
        size,
        root: root.to_owned(),
        head_hash: head_hash.to_owned(),
        log_kid: kid,
        sig: key.sign(Domain::AuditClaim, &bytes).to_hex(),
    }
}

#[test]
fn kill_head_hash_of_the_last_entry_is_checked() {
    let keys = Keys::of(&[LOG]);
    let (log, _s) = log_of(6, "k", "k-head");
    let (t, honest) = head_of(&log, 6, &keys);
    let lk = SigningKey::from_bytes(&LOG);
    // Sanity: my signing of a head matches the library's.
    let same = forged_head(6, &honest.root, &honest.head_hash, &lk);
    assert_eq!(same, honest);
    // A validly signed head that names the wrong last entry.
    let bad = forged_head(6, &honest.root, &"11".repeat(32), &lk);
    assert!(bad.verify(&keys, 0).is_ok());
    let d = t.disclose(&bad, &[5]).unwrap();
    assert_eq!(d.verify(&keys, 0), Err(DisclosureError::HeadMismatch(0)));
    // Not the last entry: no head check needed, still fine.
    assert!(t.disclose(&bad, &[2]).unwrap().verify(&keys, 0).is_ok());
}

#[test]
fn kill_replica_same_head_but_other_head_hash_is_refused_and_unchanged() {
    let keys = Keys::of(&[LOG]);
    let (log, _s) = log_of(6, "k", "k-same");
    let (_t, honest) = head_of(&log, 6, &keys);
    let lk = SigningKey::from_bytes(&LOG);
    let mut r = Replica::start(honest.clone(), &keys, 0).unwrap();
    let bad = forged_head(6, &honest.root, &"11".repeat(32), &lk);
    assert_eq!(r.advance(bad, &[], &keys, 0), Err(ReplicaError::Inconsistent));
    assert_eq!(r.head(), Some(&honest));
    // The same head again is accepted (idempotent poll).
    assert_eq!(r.advance(honest.clone(), &[], &keys, 0), Ok(()));
    // Proof that is not empty for equal sizes is refused.
    assert_eq!(
        r.advance(honest.clone(), &["00".repeat(32)], &keys, 0),
        Err(ReplicaError::Inconsistent)
    );
}

#[test]
fn kill_fork_evidence_needs_same_size_same_key_valid_sigs_different_roots() {
    let keys = Keys::of(&[LOG, OTHER]);
    let lk = SigningKey::from_bytes(&LOG);
    let ok = SigningKey::from_bytes(&OTHER);
    let r1 = "01".repeat(32);
    let r2 = "02".repeat(32);
    let g = "00".repeat(32);
    let a = forged_head(4, &r1, &g, &lk);
    let b = forged_head(4, &r2, &g, &lk);
    assert!(ForkEvidence { a: a.clone(), b: b.clone() }.holds(&keys, 0));
    // different sizes
    let b5 = forged_head(5, &r2, &g, &lk);
    assert!(!ForkEvidence { a: a.clone(), b: b5 }.holds(&keys, 0));
    // same root
    assert!(!ForkEvidence { a: a.clone(), b: a.clone() }.holds(&keys, 0));
    // different keys (both trusted)
    let bo = forged_head(4, &r2, &g, &ok);
    assert!(!ForkEvidence { a: a.clone(), b: bo }.holds(&keys, 0));
    // a forged second head: signature does not match
    let mut bad = b.clone();
    bad.sig = a.sig.clone();
    assert!(!ForkEvidence { a: a.clone(), b: bad }.holds(&keys, 0));
    // key not trusted
    assert!(!ForkEvidence { a, b }.holds(&Keys::of(&[OTHER]), 0));
}

#[test]
fn kill_tree_head_signature_covers_every_field() {
    let keys = Keys::of(&[LOG]);
    let (log, _s) = log_of(6, "k", "k-cover");
    let (_t, h) = head_of(&log, 6, &keys);
    assert!(h.verify(&keys, 0).is_ok());
    let mut x = h.clone();
    x.size = 5;
    assert!(x.verify(&keys, 0).is_err());
    let mut x = h.clone();
    x.root = "22".repeat(32);
    assert!(x.verify(&keys, 0).is_err());
    let mut x = h.clone();
    x.head_hash = "22".repeat(32);
    assert!(x.verify(&keys, 0).is_err());
    let mut x = h.clone();
    x.log_kid = SigningKey::from_bytes(&OTHER).kid().to_hex();
    assert!(x.verify(&Keys::of(&[LOG, OTHER]), 0).is_err());
    // uppercase hex is refused even though the bytes are the same
    let mut x = h.clone();
    x.root = x.root.to_uppercase();
    assert!(x.verify(&keys, 0).is_err());
    // A head signature is not a log-entry signature and vice versa.
    let kid = SigningKey::from_bytes(&LOG);
    let text = format!(
        r#"{{"kind":"tree-head","size":6,"root":"{}","head_hash":"{}","log_kid":"{}"}}"#,
        h.root, h.head_hash, h.log_kid
    );
    let bytes = canon::to_jcs(&canon::parse_strict(text.as_bytes()).unwrap()).unwrap();
    let mut x = h.clone();
    x.sig = kid.sign(Domain::AuditHead, &bytes).to_hex();
    assert!(x.verify(&keys, 0).is_err(), "audit-head signature accepted as audit-claim");
    x.sig = kid.sign(Domain::Decision, &bytes).to_hex();
    assert!(x.verify(&keys, 0).is_err());
}

#[test]
fn kill_write_ahead_order_and_shape() {
    let h = |c: &str| c.repeat(32);
    let intent = |seq, hash: &str| entry(seq, hash, &[("kind", st("intent"))]);
    let outcome = |seq, hash: &str, target: &str, ran: bool| {
        entry(
            seq,
            hash,
            &[
                ("kind", st("outcome")),
                ("intent_hash", st(target)),
                ("executed", Value::Bool(ran)),
            ],
        )
    };
    // Naming a later intent.
    let r = check_write_ahead(&[outcome(0, &h("b1"), &h("a1"), true), intent(1, &h("a1"))]);
    assert_eq!(r, Err(WalViolation::OutcomeWithoutPriorIntent { seq: 0 }));
    // Naming an entry that is not an intent (an earlier outcome / a refused entry).
    let r = check_write_ahead(&[
        intent(0, &h("a1")),
        outcome(1, &h("b1"), &h("a1"), false),
        outcome(2, &h("c1"), &h("b1"), true),
    ]);
    assert_eq!(r, Err(WalViolation::OutcomeWithoutPriorIntent { seq: 2 }));
    let r = check_write_ahead(&[
        entry(0, &h("d1"), &[("kind", st("refused"))]),
        outcome(1, &h("b1"), &h("d1"), true),
    ]);
    assert_eq!(r, Err(WalViolation::OutcomeWithoutPriorIntent { seq: 1 }));
    // Malformed outcomes.
    for m in [
        vec![("kind", st("outcome")), ("intent_hash", st(&h("a1"))), ("executed", st("true"))],
        vec![("kind", st("outcome")), ("executed", Value::Bool(true))],
        vec![("kind", st("outcome")), ("intent_hash", Value::Null), ("executed", Value::Bool(true))],
    ] {
        let r = check_write_ahead(&[intent(0, &h("a1")), entry(1, &h("b1"), &m)]);
        assert_eq!(r, Err(WalViolation::MalformedOutcome { seq: 1 }));
    }
    // Reuse of an intent for a second outcome, even with executed=false after true.
    let r = check_write_ahead(&[
        intent(0, &h("a1")),
        outcome(1, &h("b1"), &h("a1"), true),
        outcome(2, &h("c1"), &h("a1"), false),
    ]);
    assert_eq!(r, Err(WalViolation::DuplicateOutcome { seq: 2 }));
    // Open intents are listed in log order and are not violations.
    let r = check_write_ahead(&[intent(0, &h("a1")), intent(1, &h("a2")), outcome(2, &h("b1"), &h("a2"), true)])
        .unwrap();
    assert_eq!((r.intents, r.executed, r.open_intents.clone()), (2, 1, vec![h("a1")]));
}

#[test]
fn kill_merkle_edges() {
    let l = |i: u8| merkle::leaf_hash(&[i; 32]);
    let leaves: Vec<_> = (0..7u8).map(l).collect();
    let root = merkle::root(&leaves);
    // leaf / node domain separation: a node is not a leaf, and a duplicated last leaf is a
    // different tree (no CVE-2012-2459 ambiguity).
    let mut cat = [0u8; 64];
    cat[..32].copy_from_slice(&leaves[0]);
    cat[32..].copy_from_slice(&leaves[1]);
    assert_ne!(merkle::root(&leaves[..2]), merkle::leaf_hash(&cat));
    let mut dup = leaves.clone();
    dup.push(leaves[6]);
    assert_ne!(merkle::root(&dup), root);
    assert_ne!(merkle::root(&leaves[..3]), merkle::root(&[leaves[0], leaves[1], leaves[2], leaves[2]]));
    // inclusion: index >= size, size 0, wrong size
    let p = merkle::inclusion_proof(&leaves, 3).unwrap();
    assert!(merkle::verify_inclusion(&leaves[3], 3, 7, &p, &root));
    assert!(!merkle::verify_inclusion(&leaves[3], 7, 7, &p, &root));
    assert!(!merkle::verify_inclusion(&leaves[3], 3, 0, &p, &root));
    assert!(!merkle::verify_inclusion(&leaves[3], 3, 3, &p, &root));
    assert!(merkle::inclusion_proof(&leaves, 7).is_none());
    assert!(merkle::inclusion_proof(&[], 0).is_none());
    // single leaf
    assert!(merkle::verify_inclusion(&leaves[0], 0, 1, &[], &leaves[0]));
    assert!(!merkle::verify_inclusion(&leaves[1], 0, 1, &[], &leaves[0]));
    // consistency: old size 0, m > n, equal sizes
    let r3 = merkle::root(&leaves[..3]);
    let cp = merkle::consistency_proof(&leaves, 3).unwrap();
    assert!(merkle::verify_consistency(3, 7, &r3, &root, &cp));
    assert!(!merkle::verify_consistency(0, 7, &merkle::root(&[]), &root, &[]));
    assert!(!merkle::verify_consistency(8, 7, &root, &root, &[]));
    assert!(!merkle::verify_consistency(7, 7, &root, &r3, &[]));
    assert!(merkle::verify_consistency(7, 7, &root, &root, &[]));
    assert!(!merkle::verify_consistency(7, 7, &root, &root, &[root]));
    assert!(merkle::consistency_proof(&leaves, 0).is_none());
    assert!(merkle::consistency_proof(&leaves, 8).is_none());
    // exhaustive for a larger range than the in-tree test
    for n in 34..=70usize {
        let ls: Vec<_> = (0..n).map(|i| merkle::leaf_hash(&(i as u64).to_be_bytes())).collect();
        let rn = merkle::root(&ls);
        for m in [1, n / 3 + 1, n / 2, n - 1, n] {
            let p = merkle::consistency_proof(&ls, m).unwrap();
            assert!(merkle::verify_consistency(m as u64, n as u64, &merkle::root(&ls[..m]), &rn, &p));
        }
        for i in [0, n / 2, n - 1] {
            let p = merkle::inclusion_proof(&ls, i).unwrap();
            assert!(merkle::verify_inclusion(&ls[i], i as u64, n as u64, &p, &rn));
        }
    }
}

#[test]
fn kill_disclosure_index_and_seq_binding() {
    let keys = Keys::of(&[LOG]);
    let (log, _s) = log_of(9, "k", "k-disc");
    let (t, h) = head_of(&log, 9, &keys);
    let d = t.disclose(&h, &[3, 8]).unwrap();
    assert!(d.verify(&keys, 0).is_ok());
    // index at the size boundary
    let mut x = d.clone();
    x.items[0].index = 9;
    assert!(matches!(x.verify(&keys, 0), Err(DisclosureError::BadIndex(0))));
    // entry 3 presented at the index of entry 5 with the proof of 5
    let d5 = t.disclose(&h, &[5]).unwrap();
    let mut x = d.clone();
    x.items[0].line = d5.items[0].line.clone();
    assert!(x.verify(&keys, 0).is_err());
    // entry 3's line with entry 5's index and proof
    let mut x = d5.clone();
    x.items[0].line = d.items[0].line.clone();
    assert!(x.verify(&keys, 0).is_err());
    // empty proof for a non-singleton tree
    let mut x = d.clone();
    x.items[0].proof.clear();
    assert!(x.verify(&keys, 0).is_err());
    // proof with extra element
    let mut x = d.clone();
    x.items[0].proof.push("00".repeat(32));
    assert!(x.verify(&keys, 0).is_err());
    // non-hex proof element is malformed
    let mut x = d.clone();
    x.items[0].proof[0] = "zz".into();
    assert_eq!(x.verify(&keys, 0), Err(DisclosureError::Malformed));
    // a stale head cannot be kept by a replica that moved on
    let mut r = Replica::start(h.clone(), &keys, 0).unwrap();
    let (_t2, h5) = head_of(&log, 5, &keys);
    assert_eq!(r.keep(t.disclose(&h5, &[1]).unwrap_or(d.clone()), &keys, 0).err().is_some(), true);
    assert!(r.keep(d, &keys, 0).is_ok());
}

#[test]
fn kill_replica_rollback_and_reload() {
    let keys = Keys::of(&[LOG]);
    let (log, s) = log_of(4, "k", "k-roll");
    let (_t4, h4) = head_of(&log, 4, &keys);
    let mut r = Replica::start(h4.clone(), &keys, 0).unwrap();
    for i in 4..8 {
        put(&s, &format!(r#"{{"kind":"note","n":{i},"v":"k"}}"#));
    }
    let (t8, h8) = head_of(&log, 8, &keys);
    r.advance(h8.clone(), &t8.consistency(4, 8).unwrap(), &keys, 0).unwrap();
    // rollback to the head already held, and to a smaller valid head
    let (_t3, h3) = head_of(&log, 3, &keys);
    assert_eq!(r.advance(h4.clone(), &[], &keys, 0), Err(ReplicaError::Inconsistent));
    assert_eq!(r.advance(h3, &[], &keys, 0), Err(ReplicaError::Inconsistent));
    assert_eq!(r.head(), Some(&h8));
    // after reload the same refusals hold
    let mut back = Replica::from_jcs(&r.to_jcs().unwrap(), &keys, 0).unwrap();
    assert_eq!(back.advance(h4, &[], &keys, 0), Err(ReplicaError::Inconsistent));
    assert_eq!(back.head(), Some(&h8));
    // a stored replica whose second head is not consistent with the first is refused at load
    let (log_b, _sb) = log_of(8, "other", "k-roll-b");
    let (_tb, h8b) = head_of(&log_b, 8, &keys);
    let bad = Replica::start(h8b, &keys, 0).unwrap();
    let mut text = String::from_utf8(r.to_jcs().unwrap()).unwrap();
    let good_first = String::from_utf8(bad.to_jcs().unwrap()).unwrap();
    assert_ne!(text, good_first);
    text = text.replacen(&h8.root, &"00".repeat(32), 1);
    assert!(Replica::from_jcs(text.as_bytes(), &keys, 0).is_err());
    // a different log key is refused
    let other_keys = Keys::of(&[LOG, OTHER]);
    let o = SigningKey::from_bytes(&OTHER);
    let ho = forged_head(8, &h8.root, &h8.head_hash, &o);
    assert_eq!(r.advance(ho, &[], &other_keys, 0), Err(ReplicaError::WrongLog));
}

#[test]
fn kill_redaction_order_and_ownership() {
    // The payload file must still exist, intact, at the moment the redaction entry is appended.
    struct Probe(PathBuf, std::cell::Cell<Option<bool>>);
    impl AuditSink for Probe {
        fn append(&self, _: &[u8]) -> Result<AuditReceipt, StoreError> {
            let ok = std::fs::read(&self.0).map(|b| b.windows(5).any(|w| w == b"hello")).unwrap_or(false);
            self.1.set(Some(ok));
            Ok(AuditReceipt { seq: 0, entry_hash: "0".repeat(64) })
        }
    }
    let d = dir("k-red");
    let store = PayloadStore::open(d.join("p")).unwrap();
    let owner = SigningKey::from_bytes(&VICTIM);
    let okid = owner.kid().to_hex();
    let c = store.put(&okid, b"hello world").unwrap();
    let f = d.join("p").join(format!("{c}.payload"));
    let persons = Keys::of(&[VICTIM, OTHER]);
    let probe = Probe(f.clone(), std::cell::Cell::new(None));
    // someone else's signature for the owner's payload: nothing appended, file intact
    let other = SigningKey::from_bytes(&OTHER);
    let osig = sign_redaction(&other, &c).unwrap();
    assert_eq!(
        store.redact(&probe, &persons, 0, &c, &other.kid().to_hex(), &osig),
        Err(PayloadError::NotOwner)
    );
    assert_eq!(probe.1.get(), None);
    assert!(f.exists());
    // a signature for another commit
    let other_commit = "ab".repeat(32);
    let wrong = sign_redaction(&owner, &other_commit).unwrap();
    assert_eq!(
        store.redact(&probe, &persons, 0, &c, &okid, &wrong),
        Err(PayloadError::NotOwner)
    );
    assert!(f.exists());
    // key store down: nothing happens
    struct Down;
    impl KeyStore for Down {
        fn verifying_key(&self, _: &str, _: i64) -> Result<Option<[u8; 32]>, StoreError> {
            Err(StoreError::Unavailable)
        }
    }
    let sig = sign_redaction(&owner, &c).unwrap();
    assert_eq!(
        store.redact(&probe, &Down, 0, &c, &okid, &sig),
        Err(PayloadError::Unavailable)
    );
    assert!(f.exists());
    // the real erasure: file intact when the entry is appended, gone afterwards
    store.redact(&probe, &persons, 0, &c, &okid, &sig).unwrap();
    assert_eq!(probe.1.get(), Some(true), "file was touched before the redaction entry");
    assert!(!f.exists());
    // no leftover files (salt or payload) in the store directory
    assert_eq!(std::fs::read_dir(d.join("p")).unwrap().count(), 0);
    // commitments that are not 64 lowercase hex never reach the file system
    for bad in ["../x", "..\\x", "", &"A".repeat(64), &"a".repeat(63)] {
        assert_eq!(store.get(bad), Err(PayloadError::InvalidInput));
    }
}

#[test]
fn kill_victim_only_closure_edges() {
    let d = dir("k-inc");
    let log = d.join("audit.log");
    let s = FileSink::open(&log, &LOG).unwrap();
    let persons = Keys::of(&[LOG, VICTIM, OTHER]);
    let victim = SigningKey::from_bytes(&VICTIM);
    let vk = victim.kid().to_hex();
    let a = put(&s, r#"{"kind":"intent","token_digest":"t"}"#);
    let b = put(&s, r#"{"kind":"intent","token_digest":"u"}"#);
    let i1 = s.append(&incident_open_entry(&victim, &a.entry_hash, &"ef".repeat(32)).unwrap()).unwrap();
    let i2 = s.append(&incident_open_entry(&victim, &b.entry_hash, &"ef".repeat(32)).unwrap()).unwrap();
    // The victim's closure of i1 replayed against i2 does not close i2.
    let sig1 = sign_incident_close(&victim, &i1.entry_hash).unwrap();
    s.append(&incident_close_entry(&i2.entry_hash, &vk, &sig1).unwrap()).unwrap();
    let l = Ledger::build(&read(&log, &persons).unwrap(), &persons, 0).unwrap();
    assert_eq!(l.incident_status(&i2.entry_hash), IncidentStatus::Open);
    assert_eq!(l.incident_status(&i1.entry_hash), IncidentStatus::Open);
    // Key-store substitution: a store that maps the victim's kid to another public key.
    struct Swap(String, [u8; 32]);
    impl KeyStore for Swap {
        fn verifying_key(&self, kid: &str, _: i64) -> Result<Option<[u8; 32]>, StoreError> {
            Ok((kid == self.0).then_some(self.1))
        }
    }
    let evil = SigningKey::from_bytes(&OTHER);
    let swapped = Swap(vk.clone(), evil.verifying_key().to_bytes());
    let l = Ledger::build(&read(&log, &persons).unwrap(), &swapped, 0).unwrap();
    assert_eq!(l.incident_status(&i1.entry_hash), IncidentStatus::Unknown);
    // An incident opened with a signature by a key outside `persons` is Unknown, and a closure
    // by that key does not make it Closed.
    let stranger = SigningKey::from_bytes(&[77u8; 32]);
    let c = a.entry_hash.clone();
    let i3 = s.append(&incident_open_entry(&stranger, &c, &"ef".repeat(32)).unwrap()).unwrap();
    let sg = sign_incident_close(&stranger, &i3.entry_hash).unwrap();
    s.append(&incident_close_entry(&i3.entry_hash, &stranger.kid().to_hex(), &sg).unwrap()).unwrap();
    let l = Ledger::build(&read(&log, &persons).unwrap(), &persons, 0).unwrap();
    assert_eq!(l.incident_status(&i3.entry_hash), IncidentStatus::Unknown);
    // Close entries naming a non-incident are a dangling link: the whole ledger errors.
    s.append(&incident_close_entry(&a.entry_hash, &vk, &sig1).unwrap()).unwrap();
    assert!(matches!(
        Ledger::build(&read(&log, &persons).unwrap(), &persons, 0),
        Err(LedgerError::DanglingLink { .. })
    ));
}
