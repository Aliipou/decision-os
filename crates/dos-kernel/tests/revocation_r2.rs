//! Review round 2 fixes (workstream A, revocation), kernel side: the registry's trusted
//! clock bounds determinations (RV2-1) and is used by holder and anchor revocations; the
//! sync clamp is coalesced and fails closed; anchor revocations need a registry anchor key.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use dos_authority::cap::{Right, RightSet, SignedCapability};
use dos_authority::mint::{Grant, delegate, issue_root};
use dos_authority::{
    Accepted, Attestors, Determination, DisqualificationNotice, Record, SignedDisqualification,
    SignedRevocation,
};
use dos_core::sign::SigningKey;
use dos_core::store::{AuditReceipt, AuditSink, KeyStore, RevocationSource, StoreError};
use dos_kernel::{RegistryError, RevocationRegistry};

const NOW: i64 = 1_700_000_000_000;
const FAR: i64 = NOW + 86_400_000;
const SKEW: i64 = 300_000;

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

fn chain() -> Vec<SignedCapability> {
    let g = |s: &str, r: &[Right]| Grant {
        subject: s.into(),
        resources: vec!["tool:*".into()],
        rights: RightSet::of(r),
        expires_at_ms: FAR,
        epoch: 1,
    };
    let dx = [Right::Delegate, Right::Execute];
    let c0 = issue_root(&root(), &g(&kid(&key(1)), &dx)).unwrap();
    let c1 = delegate(&c0, &key(1), &g("agent:x", &[Right::Execute]), NOW).unwrap();
    vec![c0, c1]
}

/// Trusts `0` (by kid) only while `now < until`.
struct Window(SigningKey, i64);
impl KeyStore for Window {
    fn verifying_key(&self, k: &str, now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok((k == kid(&self.0) && now < self.1).then(|| self.0.verifying_key().to_bytes()))
    }
}
fn root_keys() -> Window {
    Window(root(), i64::MAX)
}

#[derive(Default)]
struct Sink {
    entries: Mutex<Vec<String>>,
    fail: AtomicBool,
}
impl AuditSink for Sink {
    fn append(&self, e: &[u8]) -> Result<AuditReceipt, StoreError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(StoreError::Unavailable);
        }
        let mut l = self.entries.lock().unwrap();
        l.push(String::from_utf8(e.to_vec()).unwrap());
        Ok(AuditReceipt {
            seq: l.len() as u64,
            entry_hash: format!("{:064x}", l.len()),
        })
    }
}

fn det(d: Determination, who: &SigningKey, at: i64) -> SignedDisqualification {
    SignedDisqualification::issue(
        DisqualificationNotice {
            determination: d,
            subject: who.kid(),
            evidence: [4; 32],
            at_ms: at,
        },
        &[&att(1), &att(2)],
    )
    .unwrap()
}

// ---- RV2-1 in the registry: the bound is the trusted clock, audited, sequence kept ----

#[test]
fn a_determination_ahead_of_the_trusted_clock_is_refused_audited_and_keeps_the_sequence() {
    let sink = Arc::new(Sink::default());
    let reg = RevocationRegistry::in_memory(Some(attestors()), Some(sink.clone()));
    reg.observe_now(NOW);
    let k = key(7);
    reg.attest(det(Determination::Disqualify, &k, NOW - 10))
        .unwrap();
    // Ten minutes ahead of the trusted clock: refused, whatever the signatures.
    let far = reg.attest(det(Determination::Reinstate, &k, NOW + 2 * SKEW));
    assert!(matches!(far, Err(RegistryError::Refused(_))), "{far:?}");
    assert_eq!(reg.any_disqualified(&[kid(&k)], NOW), Ok(true));
    let audit = sink.entries.lock().unwrap().clone();
    assert_eq!(audit.len(), 2, "{audit:?}");
    assert!(audit[1].contains("revocation_refused"), "{}", audit[1]);
    assert!(audit[1].contains("determination_in_future"), "{}", audit[1]);
    // The refused record did not advance the sequence: a realistic later one is taken.
    assert!(matches!(
        reg.attest(det(Determination::Reinstate, &k, NOW + 1)),
        Ok(Accepted::Appended(2))
    ));
    assert_eq!(reg.any_disqualified(&[kid(&k)], NOW), Ok(false));
}

#[test]
fn the_skew_bound_is_exact() {
    let reg = RevocationRegistry::in_memory(Some(attestors()), None);
    reg.observe_now(NOW);
    assert!(
        reg.attest(det(Determination::Disqualify, &key(3), NOW + SKEW + 1))
            .is_err()
    );
    assert!(
        reg.attest(det(Determination::Disqualify, &key(3), NOW + SKEW))
            .is_ok()
    );
    // The same bound on the replica path.
    let replica = RevocationRegistry::in_memory(Some(attestors()), None);
    replica.observe_now(NOW);
    let rec = |at| Record::Attested {
        determination: det(Determination::Disqualify, &key(4), at),
    };
    assert!(replica.ingest(rec(NOW + SKEW + 1)).is_err());
    assert!(replica.ingest(rec(NOW + SKEW)).is_ok());
}

/// Fails only the audit entries whose text contains `0`.
struct FailOn(&'static str);
impl AuditSink for FailOn {
    fn append(&self, e: &[u8]) -> Result<AuditReceipt, StoreError> {
        if String::from_utf8_lossy(e).contains(self.0) {
            return Err(StoreError::Unavailable);
        }
        Ok(AuditReceipt {
            seq: 1,
            entry_hash: format!("{:064x}", 1),
        })
    }
}

#[test]
fn a_failing_audit_of_a_refusal_poisons() {
    let sink = Arc::new(FailOn("revocation_refused"));
    let reg = RevocationRegistry::in_memory(Some(attestors()), Some(sink));
    reg.observe_now(NOW);
    assert_eq!(
        reg.attest(det(Determination::Disqualify, &key(3), NOW + 2 * SKEW)),
        Err(RegistryError::Audit)
    );
    assert!(reg.is_poisoned());
}

#[test]
fn a_determination_accepted_under_the_clock_replays_after_a_restart() {
    let dir = std::env::temp_dir().join(format!("dos-rev-r2-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("revocations.jsonl");
    {
        let reg = RevocationRegistry::open(&p, Some(attestors()), None).unwrap();
        reg.observe_now(NOW);
        reg.attest(det(Determination::Disqualify, &key(5), NOW + SKEW))
            .unwrap();
        reg.observe_now(NOW + 1_000);
        reg.attest(det(Determination::Reinstate, &key(5), NOW + SKEW + 1))
            .unwrap();
    }
    let reg = RevocationRegistry::open(&p, Some(attestors()), None).unwrap();
    assert_eq!(reg.revocation_epoch(), Ok(2));
    assert_eq!(reg.any_disqualified(&[kid(&key(5))], NOW), Ok(false));
}

// ---- holder and anchor revocations use the trusted clock ----

#[test]
fn holder_and_anchor_revocations_use_the_trusted_clock_not_the_callers() {
    let c = chain();
    // The root key is trusted only before NOW + 1_000.
    let keys = Arc::new(Window(root(), NOW + 1_000));
    let reg = RevocationRegistry::in_memory(None, None).with_keys(keys.clone());
    reg.observe_now(NOW + 10_000);
    // A caller with a rolled-back clock cannot use the expired anchor key.
    let n = SignedRevocation::issue(&root(), c[1].id(), NOW).unwrap();
    assert!(reg.revoke_holder(n, &c, keys.as_ref(), NOW).is_err());
    let n = SignedRevocation::issue(&root(), c[1].id(), NOW).unwrap();
    assert!(reg.revoke_anchor(n, keys.as_ref(), NOW).is_err());
    assert_eq!(reg.revocation_epoch(), Ok(0));
    // The entry is stamped with the trusted time, not the caller's.
    let reg = RevocationRegistry::in_memory(None, None).with_keys(Arc::new(root_keys()));
    reg.observe_now(NOW + 5_000);
    let n = SignedRevocation::issue(&key(1), c[1].id(), NOW).unwrap();
    reg.revoke_holder(n, &c, &root_keys(), NOW).unwrap();
    assert_eq!(reg.entries().unwrap()[0].accepted_at_ms(), NOW + 5_000);
}

#[test]
fn an_out_of_range_caller_time_cannot_block_a_revocation() {
    let c = chain();
    let reg = RevocationRegistry::in_memory(None, None);
    reg.observe_now(NOW);
    let n = SignedRevocation::issue(&key(1), c[1].id(), NOW).unwrap();
    assert!(matches!(
        reg.revoke_holder(n, &c, &root_keys(), i64::MAX),
        Ok(Accepted::Appended(1))
    ));
    assert_eq!(reg.entries().unwrap()[0].accepted_at_ms(), NOW);
}

// ---- anchor revocations need a registry anchor key ----

#[test]
fn an_anchor_revocation_needs_a_registry_anchor_key() {
    let c = chain();
    let operator = key(9);
    let trusts_operator = Window(key(9), i64::MAX);
    let reg = RevocationRegistry::in_memory(None, None).with_keys(Arc::new(root_keys()));
    reg.observe_now(NOW);
    // A key the caller's store trusts (the operator, a kernel key) is not an anchor.
    let n = SignedRevocation::issue(&operator, c[1].id(), NOW).unwrap();
    assert!(matches!(
        reg.revoke_anchor(n, &trusts_operator, NOW),
        Err(RegistryError::Refused(_))
    ));
    // Without configured anchor keys, no anchor revocation at all.
    let bare = RevocationRegistry::in_memory(None, None);
    bare.observe_now(NOW);
    let n = SignedRevocation::issue(&root(), c[1].id(), NOW).unwrap();
    assert!(bare.revoke_anchor(n, &root_keys(), NOW).is_err());
    // The configured anchor may.
    let n = SignedRevocation::issue(&root(), c[1].id(), NOW).unwrap();
    assert!(matches!(
        reg.revoke_anchor(n, &root_keys(), NOW),
        Ok(Accepted::Appended(1))
    ));
    assert_eq!(reg.revocation_epoch(), Ok(1));
}

// ---- the sync clamp: coalesced, and fails closed ----

#[test]
fn repeated_sync_clamps_are_audited_once_then_counted() {
    let sink = Arc::new(Sink::default());
    let reg = RevocationRegistry::in_memory(None, Some(sink.clone()));
    reg.observe_now(NOW);
    for i in 1..=5 {
        reg.mark_synced(NOW + i);
    }
    assert_eq!(sink.entries.lock().unwrap().len(), 1);
    // The run ends with an honest sync: one summary entry with the count.
    reg.mark_synced(NOW);
    let audit = sink.entries.lock().unwrap().clone();
    assert_eq!(audit.len(), 2, "{audit:?}");
    assert!(audit[0].contains("revocation_sync_clamped"), "{}", audit[0]);
    assert!(
        audit[1].contains("revocation_sync_clamp_run"),
        "{}",
        audit[1]
    );
    assert!(audit[1].contains(r#""count":"5""#), "{}", audit[1]);
    // A new run is audited again.
    reg.mark_synced(NOW + 7);
    assert_eq!(sink.entries.lock().unwrap().len(), 3);
    assert!(!reg.is_poisoned());
}

#[test]
fn a_failing_clamp_audit_poisons_the_registry() {
    let sink = Arc::new(Sink::default());
    sink.fail.store(true, Ordering::SeqCst);
    let reg = RevocationRegistry::in_memory(None, Some(sink));
    reg.observe_now(NOW);
    reg.mark_synced(NOW + 1);
    assert!(reg.is_poisoned());
    assert!(reg.any_revoked(&["x".into()], NOW).is_err());
}

// ---- mutant killers (round-2 cargo-mutants survivors) ----

#[test]
fn a_far_future_determination_over_ingest_is_audited_too() {
    let sink = Arc::new(Sink::default());
    let replica = RevocationRegistry::in_memory(Some(attestors()), Some(sink.clone()));
    replica.observe_now(NOW);
    let rec = Record::Attested {
        determination: det(Determination::Disqualify, &key(6), NOW + 2 * SKEW),
    };
    assert!(replica.ingest(rec).is_err());
    let audit = sink.entries.lock().unwrap().clone();
    assert_eq!(audit.len(), 1, "{audit:?}");
    assert!(audit[0].contains("revocation_refused"), "{}", audit[0]);
}

#[test]
fn a_single_clamp_writes_no_run_summary_and_the_count_is_exposed() {
    let sink = Arc::new(Sink::default());
    let reg = RevocationRegistry::in_memory(None, Some(sink.clone()));
    reg.observe_now(NOW);
    assert_eq!(reg.sync_clamps(), 0);
    reg.mark_synced(NOW + 1);
    reg.mark_synced(NOW + 2);
    assert_eq!(reg.sync_clamps(), 2);
    reg.mark_synced(NOW);
    assert_eq!(reg.sync_clamps(), 0);
    let before = sink.entries.lock().unwrap().len();
    // A run of one clamp ends: only the clamp itself is audited, no summary.
    reg.mark_synced(NOW + 3);
    reg.mark_synced(NOW);
    assert_eq!(sink.entries.lock().unwrap().len(), before + 1);
}

// ---- review round 3: no time from at_ms; the clock moves only on accepted records ----

struct NoKeys;
impl KeyStore for NoKeys {
    fn verifying_key(&self, _k: &str, _now: i64) -> Result<Option<[u8; 32]>, StoreError> {
        Ok(None)
    }
}

fn wall_ms() -> i64 {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    i64::try_from(d.as_millis()).unwrap()
}

#[test]
fn without_observe_now_a_determination_is_bounded_and_stamped_by_the_wall_clock() {
    let sink = Arc::new(Sink::default());
    let reg = RevocationRegistry::in_memory(Some(attestors()), Some(sink.clone()));
    let far = reg.attest(det(
        Determination::Disqualify,
        &key(3),
        wall_ms() + 3 * SKEW,
    ));
    assert!(matches!(far, Err(RegistryError::Refused(_))), "{far:?}");
    assert!(sink.entries.lock().unwrap()[0].contains("determination_in_future"));
    let before = wall_ms();
    reg.attest(det(Determination::Disqualify, &key(3), NOW))
        .unwrap();
    // The entry is stamped with a clock reading, never with the record's own at_ms.
    assert!(reg.entries().unwrap()[0].accepted_at_ms() >= before);
}

#[test]
fn a_caller_now_far_ahead_of_the_trusted_clock_is_refused() {
    let c = chain();
    let reg = RevocationRegistry::in_memory(None, None);
    reg.observe_now(NOW);
    let n = SignedRevocation::issue(&key(1), c[1].id(), NOW).unwrap();
    assert_eq!(
        reg.revoke_holder(n, &c, &root_keys(), NOW + 2 * SKEW),
        Err(RegistryError::Refused(
            dos_authority::AuthorityError::BadValue
        ))
    );
    // Within the bound it is taken, and only then does it move the clock.
    let n = SignedRevocation::issue(&key(1), c[1].id(), NOW).unwrap();
    assert!(reg.revoke_holder(n, &c, &root_keys(), NOW + 60_000).is_ok());
    reg.mark_synced(NOW + 60_000);
    assert_eq!(
        dos_core::store::RevocationFreshness::synced_at_ms(&reg),
        Ok(NOW + 60_000)
    );
}

#[test]
fn a_refused_revocation_within_the_bound_does_not_move_the_clock() {
    let c = chain();
    let reg = RevocationRegistry::in_memory(None, None).with_keys(Arc::new(root_keys()));
    reg.observe_now(NOW);
    let n = SignedRevocation::issue(&key(1), c[1].id(), NOW).unwrap();
    assert!(reg.revoke_holder(n, &c, &NoKeys, NOW + 60_000).is_err());
    let n = SignedRevocation::issue(&key(9), c[1].id(), NOW).unwrap();
    assert!(reg.revoke_anchor(n, &root_keys(), NOW + 60_000).is_err());
    reg.mark_synced(NOW + 60_000);
    assert_eq!(
        dos_core::store::RevocationFreshness::synced_at_ms(&reg),
        Ok(NOW)
    );
}
