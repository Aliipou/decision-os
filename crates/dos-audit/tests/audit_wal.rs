//! Workstream E (design/audit-wal.md): write-ahead check, data minimisation, selective
//! disclosure and owner-held replicas, reversal/remedy links, victim-only closure, and
//! UNKNOWN => DEFER.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use dos_audit::judge::{self, Finding, Unknown, Use};
use dos_audit::*;
use dos_core::sign::SigningKey;
use dos_core::store::{AuditReceipt, AuditSink, KeyStore, StoreError};
use dos_core::verdict::Verdict;
use proptest::prelude::*;

const LOG: [u8; 32] = [3u8; 32];
const VICTIM: [u8; 32] = [21u8; 32];
const OTHER: [u8; 32] = [22u8; 32];

/// Trusts the given keys (log key, persons).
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
    let d = std::env::temp_dir().join(format!("dos-audit-wal-{}-{tag}", std::process::id()));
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

fn intent(s: &FileSink, n: u32) -> AuditReceipt {
    put(s, &format!(r#"{{"kind":"intent","token_digest":"t{n}"}}"#))
}

fn outcome(s: &FileSink, intent: &str, ran: bool) -> AuditReceipt {
    put(
        s,
        &format!(r#"{{"executed":{ran},"intent_hash":"{intent}","kind":"outcome","result":"ok"}}"#),
    )
}

// ---- 1. write-ahead check ------------------------------------------------------------------

#[test]
fn write_ahead_report_lists_open_intents() {
    let d = dir("wal");
    let log = d.join("audit.log");
    let s = FileSink::open(&log, &LOG).unwrap();
    let a = intent(&s, 1);
    outcome(&s, &a.entry_hash, true);
    let b = intent(&s, 2);
    let c = intent(&s, 3);
    outcome(&s, &c.entry_hash, false);
    let v = read(&log, &Keys::of(&[LOG])).unwrap();
    assert!(v.anchored);
    let r = check_write_ahead(&v.entries).unwrap();
    assert_eq!(r.intents, 3);
    assert_eq!(r.executed, 1);
    assert_eq!(r.open_intents, vec![b.entry_hash]);
}

#[test]
fn outcome_without_prior_intent_is_a_violation() {
    let d = dir("wal-bad");
    let log = d.join("audit.log");
    let s = FileSink::open(&log, &LOG).unwrap();
    let a = intent(&s, 1);
    outcome(&s, &"ab".repeat(32), true); // names no intent
    let v = read(&log, &Keys::of(&[LOG])).unwrap();
    assert_eq!(
        check_write_ahead(&v.entries),
        Err(WalViolation::OutcomeWithoutPriorIntent { seq: 1 })
    );
    // An outcome naming an intent that comes later is also refused: order is checked.
    let d2 = dir("wal-later");
    let log2 = d2.join("audit.log");
    let s2 = FileSink::open(&log2, &LOG).unwrap();
    outcome(&s2, &a.entry_hash, true);
    let v2 = read(&log2, &Keys::of(&[LOG])).unwrap();
    assert!(check_write_ahead(&v2.entries).is_err());
    // Two outcomes for one intent (an effect released twice).
    outcome(&s, &a.entry_hash, true);
    let d3 = dir("wal-dup");
    let log3 = d3.join("audit.log");
    let s3 = FileSink::open(&log3, &LOG).unwrap();
    let x = intent(&s3, 9);
    outcome(&s3, &x.entry_hash, true);
    outcome(&s3, &x.entry_hash, true);
    let v3 = read(&log3, &Keys::of(&[LOG])).unwrap();
    assert_eq!(
        check_write_ahead(&v3.entries),
        Err(WalViolation::DuplicateOutcome { seq: 2 })
    );
    // An outcome without `executed`.
    put(&s3, r#"{"intent_hash":"x","kind":"outcome"}"#);
    let v3 = read(&log3, &Keys::of(&[LOG])).unwrap();
    assert!(check_write_ahead(&v3.entries).is_err());
}

#[cfg(feature = "fault-injection")]
#[test]
fn disk_full_mid_line_rolls_back_and_recovers() {
    let d = dir("full");
    let log = d.join("audit.log");
    let s = FileSink::open(&log, &LOG).unwrap();
    intent(&s, 1);
    let before = std::fs::read(&log).unwrap();
    for room in [0i64, 1, 10, 100] {
        s.fault().space_left.store(room, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            s.append(br#"{"kind":"intent","token_digest":"t2"}"#),
            Err(StoreError::Unavailable)
        );
        assert_eq!(std::fs::read(&log).unwrap(), before, "room {room}");
    }
    s.fault().space_left.store(-1, std::sync::atomic::Ordering::SeqCst);
    intent(&s, 2);
    assert_eq!(read(&log, &Keys::of(&[LOG])).unwrap().entries.len(), 2);
}

#[test]
fn read_only_log_refuses_appends() {
    let d = dir("ro");
    let log = d.join("audit.log");
    let s = FileSink::open(&log, &LOG).unwrap();
    intent(&s, 1);
    let mut p = std::fs::metadata(&log).unwrap().permissions();
    p.set_readonly(true);
    std::fs::set_permissions(&log, p.clone()).unwrap();
    let r = s.append(b"{}");
    #[allow(clippy::permissions_set_readonly_false)]
    p.set_readonly(false);
    std::fs::set_permissions(&log, p).unwrap();
    assert_eq!(r, Err(StoreError::Unavailable));
}

// ---- 2. data minimisation ------------------------------------------------------------------

#[test]
fn payloads_live_outside_the_chain_and_the_owner_can_erase_them() {
    let d = dir("payload");
    let log = d.join("audit.log");
    let s = FileSink::open(&log, &LOG).unwrap();
    let store = PayloadStore::open(d.join("payloads")).unwrap();
    let owner = SigningKey::from_bytes(&VICTIM);
    let okid = owner.kid().to_hex();
    let secret = b"amount=5 to=bob";
    let c = store.put(&okid, secret).unwrap();
    put(&s, &format!(r#"{{"kind":"intent","payload_commit":"{c}"}}"#));
    let raw = std::fs::read(&log).unwrap();
    assert!(!raw.windows(secret.len()).any(|w| w == secret), "payload in the chain");
    assert_eq!(store.get(&c).unwrap().bytes, secret);
    let persons = Keys::of(&[VICTIM, OTHER, LOG]);

    // The operator (log key) and another person cannot erase it.
    for k in [&LOG, &OTHER] {
        let sk = SigningKey::from_bytes(k);
        let sig = sign_redaction(&sk, &c).unwrap();
        assert_eq!(
            store.redact(&s, &persons, 0, &c, &sk.kid().to_hex(), &sig),
            Err(PayloadError::NotOwner)
        );
        // A real signature by the owner, presented as someone else's: refused.
        let osig = sign_redaction(&owner, &c).unwrap();
        assert_eq!(
            store.redact(&s, &persons, 0, &c, &sk.kid().to_hex(), &osig),
            Err(PayloadError::NotOwner)
        );
    }
    assert!(store.get(&c).is_ok());
    assert_eq!(read(&log, &persons).unwrap().entries.len(), 1, "no entry for a refused redaction");

    // The owner erases it: entry first, then the file. The chain still verifies.
    let sig = sign_redaction(&owner, &c).unwrap();
    store.redact(&s, &persons, 0, &c, &okid, &sig).unwrap();
    assert_eq!(store.get(&c), Err(PayloadError::Absent));
    let v = read(&log, &persons).unwrap();
    assert_eq!(v.entries.len(), 2);
    assert!(redaction_is_authorised(&v.entries[1], &persons, 0));
    // A question about the erased payload is UNKNOWN, so DEFER for every use.
    let f = judge::about_payload(store.get(&c), |_| true);
    assert_eq!(f, Finding::Unknown(Unknown::PayloadAbsent));
    assert_eq!(judge::gate(Use::Clear, &f), Verdict::Defer);
    assert_eq!(judge::gate(Use::DenyRight, &f), Verdict::Defer);
}

#[test]
fn redaction_is_write_ahead_and_tampering_is_detected() {
    struct Down;
    impl AuditSink for Down {
        fn append(&self, _: &[u8]) -> Result<AuditReceipt, StoreError> {
            Err(StoreError::Unavailable)
        }
    }
    let d = dir("payload-wal");
    let store = PayloadStore::open(d.join("p")).unwrap();
    let owner = SigningKey::from_bytes(&VICTIM);
    let c = store.put(&owner.kid().to_hex(), b"x").unwrap();
    let sig = sign_redaction(&owner, &c).unwrap();
    let persons = Keys::of(&[VICTIM]);
    assert_eq!(
        store.redact(&Down, &persons, 0, &c, &owner.kid().to_hex(), &sig),
        Err(PayloadError::Unavailable)
    );
    assert!(store.get(&c).is_ok(), "deleted without a durable redaction entry");
    // A changed payload file no longer opens the commitment.
    let f = d.join("p").join(format!("{c}.payload"));
    let mut b = std::fs::read(&f).unwrap();
    *b.last_mut().unwrap() ^= 1;
    std::fs::write(&f, b).unwrap();
    assert_eq!(store.get(&c), Err(PayloadError::Corrupt));
    assert_eq!(store.get("../../etc"), Err(PayloadError::InvalidInput));
    // Two puts of the same bytes get different commitments (random salt).
    assert_ne!(store.put("o", b"same").unwrap(), store.put("o", b"same").unwrap());
}

// ---- 3. selective disclosure, owner-held replicas ------------------------------------------

fn log_of(n: u32, tag: &str) -> (PathBuf, FileSink) {
    let d = dir(tag);
    let log = d.join("audit.log");
    let s = FileSink::open(&log, &LOG).unwrap();
    for i in 0..n {
        put(&s, &format!(r#"{{"kind":"note","n":{i},"secret":"s{i}"}}"#));
    }
    (log, s)
}

#[test]
fn a_subset_is_provable_without_the_rest() {
    let (log, _s) = log_of(11, "disc");
    let keys = Keys::of(&[LOG]);
    let v = read(&log, &keys).unwrap();
    let t = LogTree::new(&v).unwrap();
    let lk = SigningKey::from_bytes(&LOG);
    let th = t.tree_head(11, &lk).unwrap();
    assert_eq!(th.head_hash, v.head.clone().unwrap().entry_hash);
    let d = t.disclose(&th, &[2, 7, 10]).unwrap();
    let got = d.verify(&keys, 0).unwrap();
    assert_eq!(got.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![2, 7, 10]);
    let wire = d.to_jcs().unwrap();
    let text = String::from_utf8(wire.clone()).unwrap();
    for i in [0u32, 1, 3, 4, 5, 6, 8, 9] {
        assert!(!text.contains(&format!("\"s{i}\"")), "entry {i} leaked");
    }
    let back = Disclosure::from_jcs(&wire).unwrap();
    assert_eq!(back, d);
    assert_eq!(back.verify(&keys, 0).unwrap(), got);

    // Tampering.
    let mut x = d.clone();
    x.items[0].line = x.items[0].line.replace("\"s2\"", "\"s9\"");
    assert_eq!(x.verify(&keys, 0), Err(DisclosureError::BadEntry(0)));
    let mut x = d.clone();
    x.items[0].index = 3;
    assert!(x.verify(&keys, 0).is_err());
    let mut x = d.clone();
    x.items[1].proof.swap(0, 1);
    assert_eq!(x.verify(&keys, 0), Err(DisclosureError::NotIncluded(1)));
    let mut x = d.clone();
    x.items.push(x.items[0].clone());
    assert_eq!(x.verify(&keys, 0), Err(DisclosureError::BadIndex(3)));
    let mut x = d.clone();
    x.tree_head.size = 12;
    assert!(matches!(x.verify(&keys, 0), Err(DisclosureError::BadTreeHead(_))));
    // A head signed by another key is refused.
    let other = SigningKey::from_bytes(&OTHER);
    let forged = t.tree_head(11, &other).unwrap();
    assert!(d.verify(&keys, 0).is_ok());
    let mut x = d.clone();
    x.tree_head = forged;
    assert!(matches!(x.verify(&keys, 0), Err(DisclosureError::BadTreeHead(ClaimError::UnknownKey))));
    // A head over a prefix that does not match this log cannot be used to disclose.
    let th5 = t.tree_head(5, &lk).unwrap();
    assert!(t.disclose(&th5, &[5]).is_none());
}

#[test]
fn owner_replica_follows_heads_and_catches_a_rewrite() {
    let (log, s) = log_of(5, "rep");
    let keys = Keys::of(&[LOG]);
    let lk = SigningKey::from_bytes(&LOG);
    let v5 = read(&log, &keys).unwrap();
    let t5 = LogTree::new(&v5).unwrap();
    let h5 = t5.tree_head(5, &lk).unwrap();
    let mut r = Replica::start(h5.clone(), &keys, 0).unwrap();
    r.keep(t5.disclose(&h5, &[1]).unwrap(), &keys, 0).unwrap();
    for i in 5..9 {
        put(&s, &format!(r#"{{"kind":"note","n":{i}}}"#));
    }
    let v9 = read(&log, &keys).unwrap();
    let t9 = LogTree::new(&v9).unwrap();
    let h9 = t9.tree_head(9, &lk).unwrap();
    // A wrong proof is refused and the replica is unchanged.
    assert_eq!(
        r.advance(h9.clone(), &[], &keys, 0),
        Err(ReplicaError::Inconsistent)
    );
    r.advance(h9.clone(), &t9.consistency(5, 9).unwrap(), &keys, 0)
        .unwrap();
    assert_eq!(r.head(), Some(&h9));
    // Rollback to an older head is refused.
    assert_eq!(
        r.advance(h5.clone(), &[], &keys, 0),
        Err(ReplicaError::Inconsistent)
    );
    // Stored and reloaded: fully re-checked.
    let stored = r.to_jcs().unwrap();
    let back = Replica::from_jcs(&stored, &keys, 0).unwrap();
    assert_eq!(back, r);
    assert_eq!(back.entries(&keys, 0).unwrap().len(), 1);
    let bad = String::from_utf8(stored).unwrap().replacen("\"size\":9", "\"size\":8", 1);
    assert!(Replica::from_jcs(bad.as_bytes(), &keys, 0).is_err());

    // The operator rewrites history: another log of the same size under the same key.
    let (log2, _s2) = log_of(9, "rep-fork");
    let v2 = read(&log2, &keys).unwrap();
    let h9b = LogTree::new(&v2).unwrap().tree_head(9, &lk).unwrap();
    let Err(ReplicaError::Fork(ev)) = r.advance(h9b, &[], &keys, 0) else {
        panic!("fork not detected");
    };
    assert!(ev.holds(&keys, 0), "fork evidence must convince a third party");
    // And a longer rewritten log cannot be shown consistent with the held head.
    let (log3, s3) = log_of(9, "rep-fork2");
    put(&s3, r#"{"kind":"note","n":99}"#);
    let t3 = LogTree::new(&read(&log3, &keys).unwrap()).unwrap();
    let h10 = t3.tree_head(10, &lk).unwrap();
    assert_eq!(
        r.advance(h10, &t3.consistency(9, 10).unwrap(), &keys, 0),
        Err(ReplicaError::Inconsistent)
    );
}

// ---- 4, 5. reversal, remedy, victim-only closure -------------------------------------------

#[test]
fn reversals_and_remedies_append_and_link_never_rewrite() {
    let d = dir("rev");
    let log = d.join("audit.log");
    let s = FileSink::open(&log, &LOG).unwrap();
    let a = intent(&s, 1);
    outcome(&s, &a.entry_hash, true);
    let before = std::fs::read(&log).unwrap();
    let r = s.append(&reversal_entry(&a.entry_hash, "wrong_recipient").unwrap()).unwrap();
    let m = s.append(&remedy_entry(&a.entry_hash, "refund", None).unwrap()).unwrap();
    let after = std::fs::read(&log).unwrap();
    assert_eq!(&after[..before.len()], &before[..], "an existing entry changed");
    let keys = Keys::of(&[LOG]);
    let v = read(&log, &keys).unwrap();
    let l = Ledger::build(&v, &keys, 0).unwrap();
    assert_eq!(l.reversals_of(&a.entry_hash), &[r.seq]);
    assert_eq!(l.remedies_of(&a.entry_hash), &[m.seq]);
    // Builders refuse malformed links and free text.
    assert!(reversal_entry("nothex", "x").is_none());
    assert!(reversal_entry(&a.entry_hash, "Free Text").is_none());
    // A link to a record not in the log: the ledger is an error, so every answer is UNKNOWN.
    s.append(&reversal_entry(&"cd".repeat(32), "x").unwrap()).unwrap();
    let v = read(&log, &keys).unwrap();
    assert!(matches!(Ledger::build(&v, &keys, 0), Err(LedgerError::DanglingLink { .. })));
    let f = judge::no_open_incident(&judge::trusted(Ok(v)), &keys, 0, &[&a.entry_hash]);
    assert_eq!(f, Finding::Unknown(Unknown::DanglingLink));
}

#[test]
fn only_the_victim_closes_an_incident() {
    let d = dir("inc");
    let log = d.join("audit.log");
    let s = FileSink::open(&log, &LOG).unwrap();
    let persons = Keys::of(&[LOG, VICTIM, OTHER]);
    let victim = SigningKey::from_bytes(&VICTIM);
    let a = intent(&s, 1);
    outcome(&s, &a.entry_hash, true);
    let summary = "ef".repeat(32);
    let inc = s
        .append(&incident_open_entry(&victim, &a.entry_hash, &summary).unwrap())
        .unwrap();
    let status = |s: &FileSink| {
        let _ = s;
        let v = read(&log, &persons).unwrap();
        Ledger::build(&v, &persons, 0).unwrap().incident_status(&inc.entry_hash)
    };
    assert_eq!(status(&s), IncidentStatus::Open);
    // The operator closes with its own key, with another person's key, with the victim's kid
    // but its own signature, and with a victim signature made for another incident.
    let op = SigningKey::from_bytes(&LOG);
    let oth = SigningKey::from_bytes(&OTHER);
    let vk = victim.kid().to_hex();
    for (kid, sig) in [
        (op.kid().to_hex(), sign_incident_close(&op, &inc.entry_hash).unwrap()),
        (oth.kid().to_hex(), sign_incident_close(&oth, &inc.entry_hash).unwrap()),
        (vk.clone(), sign_incident_close(&op, &inc.entry_hash).unwrap()),
        (vk.clone(), sign_incident_close(&victim, &a.entry_hash).unwrap()),
    ] {
        s.append(&incident_close_entry(&inc.entry_hash, &kid, &sig).unwrap())
            .unwrap();
        assert_eq!(status(&s), IncidentStatus::Open);
    }
    let v = read(&log, &persons).unwrap();
    assert_eq!(Ledger::build(&v, &persons, 0).unwrap().rejected_closures.len(), 4);
    let trusted = judge::trusted(Ok(v));
    let f = judge::no_open_incident(&trusted, &persons, 0, &[&a.entry_hash]);
    assert_eq!(f, Finding::DoesNotHold);
    assert_eq!(judge::gate(Use::Clear, &f), Verdict::Defer);

    // The victim closes it.
    let sig = sign_incident_close(&victim, &inc.entry_hash).unwrap();
    s.append(&incident_close_entry(&inc.entry_hash, &vk, &sig).unwrap())
        .unwrap();
    assert_eq!(status(&s), IncidentStatus::Closed);
    let f = judge::no_open_incident(&judge::trusted(read(&log, &persons)), &persons, 0, &[&a.entry_hash]);
    assert_eq!(judge::gate(Use::Clear, &f), Verdict::Allow);

    // An incident whose victim key is not known is UNKNOWN, never closed.
    let nobody = Keys::of(&[LOG]);
    let v = read(&log, &nobody).unwrap();
    assert_eq!(
        Ledger::build(&v, &nobody, 0).unwrap().incident_status(&inc.entry_hash),
        IncidentStatus::Unknown
    );
    let f = judge::no_open_incident(&judge::trusted(Ok(v)), &nobody, 0, &[&a.entry_hash]);
    assert_eq!(judge::gate(Use::Clear, &f), Verdict::Defer);
}

#[test]
fn expunging_the_incident_makes_everything_unknown() {
    let d = dir("expunge");
    let log = d.join("audit.log");
    let s = FileSink::open(&log, &LOG).unwrap();
    let persons = Keys::of(&[LOG, VICTIM]);
    let victim = SigningKey::from_bytes(&VICTIM);
    let a = intent(&s, 1);
    outcome(&s, &a.entry_hash, true);
    s.append(&incident_open_entry(&victim, &a.entry_hash, &"ef".repeat(32)).unwrap())
        .unwrap();
    intent(&s, 2);
    // The operator deletes the incident line (and anything after it, and also the tail).
    let text = std::fs::read_to_string(&log).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    let without = format!("{}\n{}\n{}\n", lines[0], lines[1], lines[3]);
    std::fs::write(&log, &without).unwrap();
    let f = judge::no_open_incident(&judge::trusted(read(&log, &persons)), &persons, 0, &[&a.entry_hash]);
    assert!(matches!(f, Finding::Unknown(Unknown::LogUnverified(_))));
    assert_eq!(judge::gate(Use::Clear, &f), Verdict::Defer);
    let cut = format!("{}\n{}\n", lines[0], lines[1]);
    std::fs::write(&log, &cut).unwrap();
    let f = judge::no_open_incident(&judge::trusted(read(&log, &persons)), &persons, 0, &[&a.entry_hash]);
    assert!(matches!(f, Finding::Unknown(Unknown::LogUnverified(VerifyErrorKind::Truncated))));
    assert_eq!(judge::gate(Use::Clear, &f), Verdict::Defer);
    // Without the anchor (deleted), the same short log is UNKNOWN too.
    std::fs::remove_file(anchor_of(&log)).unwrap();
    let opts = VerifyOptions {
        keys: &persons,
        now_unix_ms: 0,
        python_compat: false,
        anchor: None,
    };
    let unanchored = read_verified(&std::fs::read(&log).unwrap(), &opts);
    let f = judge::no_open_incident(&judge::trusted(unanchored), &persons, 0, &[&a.entry_hash]);
    assert_eq!(f, Finding::Unknown(Unknown::Unanchored));
    assert_eq!(judge::gate(Use::Clear, &f), Verdict::Defer);
}

// ---- 6. UNKNOWN => DEFER --------------------------------------------------------------------

#[test]
fn gate_table() {
    use Finding::*;
    let u = Unknown(dos_audit::judge::Unknown::RecordMissing);
    assert_eq!(judge::gate(Use::Clear, &Holds), Verdict::Allow);
    assert_eq!(judge::gate(Use::Clear, &DoesNotHold), Verdict::Defer);
    assert_eq!(judge::gate(Use::Clear, &u), Verdict::Defer);
    assert_eq!(judge::gate(Use::DenyRight, &Holds), Verdict::Deny);
    assert_eq!(judge::gate(Use::DenyRight, &DoesNotHold), Verdict::Allow);
    assert_eq!(judge::gate(Use::DenyRight, &u), Verdict::Defer);
}

#[test]
fn effect_released_needs_the_records() {
    let d = dir("released");
    let log = d.join("audit.log");
    let s = FileSink::open(&log, &LOG).unwrap();
    let keys = Keys::of(&[LOG]);
    let a = intent(&s, 1);
    let t = judge::trusted(read(&log, &keys));
    assert_eq!(judge::effect_released(&t, &a.entry_hash), Finding::Unknown(Unknown::OutcomeMissing));
    assert_eq!(judge::effect_released(&t, &"00".repeat(32)), Finding::Unknown(Unknown::RecordMissing));
    outcome(&s, &a.entry_hash, true);
    let t = judge::trusted(read(&log, &keys));
    assert_eq!(judge::effect_released(&t, &a.entry_hash), Finding::Holds);
    let b = intent(&s, 2);
    outcome(&s, &b.entry_hash, false);
    let t = judge::trusted(read(&log, &keys));
    assert_eq!(judge::effect_released(&t, &b.entry_hash), Finding::DoesNotHold);
    // A log breaking the write-ahead rule answers nothing.
    outcome(&s, &"ab".repeat(32), true);
    let t = judge::trusted(read(&log, &keys));
    assert_eq!(t.clone().err(), Some(Unknown::WriteAheadBroken));
    assert_eq!(
        judge::effect_released(&t, &a.entry_hash),
        Finding::Unknown(Unknown::WriteAheadBroken)
    );
}

fn any_unknown() -> impl Strategy<Value = Unknown> {
    prop_oneof![
        Just(Unknown::Unanchored),
        Just(Unknown::WriteAheadBroken),
        Just(Unknown::DanglingLink),
        Just(Unknown::RecordMissing),
        Just(Unknown::IncidentUnverifiable),
        Just(Unknown::OutcomeMissing),
        Just(Unknown::PayloadAbsent),
        Just(Unknown::PayloadUnreadable),
        Just(Unknown::LogUnverified(VerifyErrorKind::Truncated)),
    ]
}

proptest! {
    #[test]
    fn unknown_is_always_defer(u in any_unknown(), clear in any::<bool>()) {
        let use_ = if clear { Use::Clear } else { Use::DenyRight };
        prop_assert_eq!(judge::gate(use_, &Finding::Unknown(u)), Verdict::Defer);
    }

    /// Any byte flip in a verified log makes every question UNKNOWN (never a clearance).
    #[test]
    fn any_corruption_never_clears(pos in any::<prop::sample::Index>(), bit in 0u8..8) {
        let d = dir("pt");
        let log = d.join("audit.log");
        let s = FileSink::open(&log, &LOG).unwrap();
        let a = intent(&s, 1);
        outcome(&s, &a.entry_hash, true);
        let keys = Keys::of(&[LOG]);
        let mut b = std::fs::read(&log).unwrap();
        let i = pos.index(b.len());
        b[i] ^= 1 << bit;
        std::fs::write(&log, &b).unwrap();
        let f = judge::no_open_incident(&judge::trusted(read(&log, &keys)), &keys, 0, &[&a.entry_hash]);
        prop_assert_ne!(judge::gate(Use::Clear, &f), Verdict::Allow);
        prop_assert_ne!(judge::gate(Use::DenyRight, &f), Verdict::Deny);
    }
}
