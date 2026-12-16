//! Reversal, remedy and incident records (`design/audit-wal.md` sections 4 and 5).
//!
//! Nothing here edits an entry. A reversal or a remedy is a new entry that names the
//! original by its `entry_hash`; an incident is opened by an entry carrying the victim's
//! signature and closed only by an entry carrying the same victim's signature over the
//! incident's `entry_hash`. The operator writes the log but holds no victim key, so it cannot
//! close an incident; it cannot remove one either, because removing or rewriting an entry
//! breaks the chain or the anchor, and an unverifiable log makes every status UNKNOWN
//! (`judge`), which never clears anyone.
//!
//! Builders return the input JCS for [`dos_core::store::AuditSink::append`]; [`Ledger`] reads a
//! verified log.

use std::collections::HashMap;

use dos_core::canon::{self, Value};
use dos_core::sign::SigningKey;
use dos_core::store::KeyStore;

use crate::claim::{ClaimError, s, sign_claim, verify_claim};
use crate::record::VerifiedLog;

const MAX_CODE: usize = 128;

fn code_ok(c: &str) -> bool {
    !c.is_empty()
        && c.len() <= MAX_CODE
        && c.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn hash_ok(h: &str) -> bool {
    h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn obj(m: Vec<(&str, Value)>) -> Option<Vec<u8>> {
    canon::to_jcs(&Value::Object(
        m.into_iter().map(|(k, v)| (k.to_owned(), v)).collect(),
    ))
    .ok()
}

/// Entry reversing the effect recorded at `original` (an `entry_hash`). `reason` is a short
/// code (`[a-z0-9_-]`, at most 128 bytes); free text belongs in the payload store.
pub fn reversal_entry(original: &str, reason: &str) -> Option<Vec<u8>> {
    (hash_ok(original) && code_ok(reason)).then_some(())?;
    obj(vec![
        ("kind", s("reversal")),
        ("reverses", s(original)),
        ("reason", s(reason)),
    ])
}

/// Entry recording a remedy for the harm recorded at `original`. `remedy` is a short code;
/// `payload_commit` optionally commits to details held in the payload store.
pub fn remedy_entry(original: &str, remedy: &str, payload_commit: Option<&str>) -> Option<Vec<u8>> {
    (hash_ok(original) && code_ok(remedy) && payload_commit.is_none_or(hash_ok)).then_some(())?;
    let mut m = vec![
        ("kind", s("remedy")),
        ("remedies", s(original)),
        ("remedy", s(remedy)),
    ];
    if let Some(c) = payload_commit {
        m.push(("payload_commit", s(c)));
    }
    obj(m)
}

fn open_claim<'a>(about: &'a str, victim: &'a str, summary: &'a str) -> [(&'static str, Value); 4] {
    [
        ("kind", s("incident-open")),
        ("about", s(about)),
        ("victim_kid", s(victim)),
        ("summary_commit", s(summary)),
    ]
}

fn close_claim<'a>(incident: &'a str, victim: &'a str) -> [(&'static str, Value); 3] {
    [
        ("kind", s("incident-close")),
        ("incident", s(incident)),
        ("victim_kid", s(victim)),
    ]
}

/// The incident-open entry, signed by the victim: `about` is the `entry_hash` of the entry the
/// incident concerns; `summary_commit` commits to the complaint in the payload store.
pub fn incident_open_entry(victim: &SigningKey, about: &str, summary_commit: &str) -> Option<Vec<u8>> {
    (hash_ok(about) && hash_ok(summary_commit)).then_some(())?;
    let kid = victim.kid().to_hex();
    let sig = sign_claim(victim, &open_claim(about, &kid, summary_commit)).ok()?;
    obj(vec![
        ("kind", s("incident-open")),
        ("about", s(about)),
        ("victim_kid", s(&kid)),
        ("summary_commit", s(summary_commit)),
        ("victim_sig", s(&sig)),
    ])
}

/// The victim's signature closing the incident whose open entry has `incident_hash`.
pub fn sign_incident_close(victim: &SigningKey, incident_hash: &str) -> Result<String, ClaimError> {
    let kid = victim.kid().to_hex();
    sign_claim(victim, &close_claim(incident_hash, &kid))
}

/// The incident-close entry carrying the victim's signature (`sign_incident_close`).
pub fn incident_close_entry(incident_hash: &str, victim_kid: &str, victim_sig: &str) -> Option<Vec<u8>> {
    hash_ok(incident_hash).then_some(())?;
    obj(vec![
        ("kind", s("incident-close")),
        ("incident", s(incident_hash)),
        ("victim_kid", s(victim_kid)),
        ("victim_sig", s(victim_sig)),
    ])
}

/// Status of an incident in a verified log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum IncidentStatus {
    /// Opened with a victim signature that verifies, and no valid victim closure.
    Open,
    /// Closed by an entry with a valid signature of the same victim.
    Closed,
    /// Not in the log, or its victim signature cannot be verified (unknown key, key store
    /// down, bad signature). Never treated as closed.
    Unknown,
}

/// A record that names another entry that is not earlier in the chain.
#[derive(Clone, Debug, PartialEq, Eq)]
#[derive(Copy)]
pub enum LedgerError {
    /// A reversal, remedy or close at `seq` names a hash that is not an earlier entry (or, for
    /// a close, not an earlier incident-open entry), or is malformed.
    DanglingLink { seq: u64 },
}

struct Incident {
    about: String,
    victim_kid: String,
    verified: bool,
    closed: bool,
}

/// Reversals, remedies and incidents of a verified log.
pub struct Ledger {
    reversals: HashMap<String, Vec<u64>>,
    remedies: HashMap<String, Vec<u64>>,
    incidents: HashMap<String, Incident>,
    /// Close entries whose signature is not the victim's: attempted operator expunges.
    pub rejected_closures: Vec<u64>,
}

impl Ledger {
    /// Reads `log`; victim keys are resolved in `persons` at `now`. A dangling link makes the
    /// whole ledger an error (the caller then has UNKNOWN for every question).
    pub fn build(log: &VerifiedLog, persons: &dyn KeyStore, now_unix_ms: i64) -> Result<Ledger, LedgerError> {
        let mut seen: HashMap<&str, u64> = HashMap::new();
        let mut l = Ledger {
            reversals: HashMap::new(),
            remedies: HashMap::new(),
            incidents: HashMap::new(),
            rejected_closures: Vec::new(),
        };
        for e in &log.entries {
            let dangling = LedgerError::DanglingLink { seq: e.seq };
            let earlier = |h: Option<&str>| h.filter(|h| seen.contains_key(h)).map(str::to_owned);
            match e.kind() {
                Some("reversal") => {
                    let t = earlier(e.str("reverses")).ok_or(dangling)?;
                    l.reversals.entry(t).or_default().push(e.seq);
                }
                Some("remedy") => {
                    let t = earlier(e.str("remedies")).ok_or(dangling)?;
                    l.remedies.entry(t).or_default().push(e.seq);
                }
                Some("incident-open") => {
                    let about = earlier(e.str("about")).ok_or(dangling)?;
                    let (Some(victim), Some(summary), Some(sig)) =
                        (e.str("victim_kid"), e.str("summary_commit"), e.str("victim_sig"))
                    else {
                        return Err(dangling);
                    };
                    let verified = verify_claim(persons, now_unix_ms, victim, &open_claim(&about, victim, summary), sig).is_ok();
                    l.incidents.insert(
                        e.entry_hash.clone(),
                        Incident {
                            about,
                            victim_kid: victim.to_owned(),
                            verified,
                            closed: false,
                        },
                    );
                }
                Some("incident-close") => {
                    let target = e.str("incident").ok_or(dangling)?;
                    let inc = l.incidents.get_mut(target).ok_or(dangling)?;
                    let valid = match (e.str("victim_kid"), e.str("victim_sig")) {
                        (Some(k), Some(sig)) => {
                            k == inc.victim_kid
                                && inc.verified
                                && verify_claim(persons, now_unix_ms, k, &close_claim(target, k), sig).is_ok()
                        }
                        _ => false,
                    };
                    if valid {
                        inc.closed = true;
                    } else {
                        l.rejected_closures.push(e.seq);
                    }
                }
                _ => {}
            }
            seen.insert(e.entry_hash.as_str(), e.seq);
        }
        Ok(l)
    }

    /// Entries (by seq) that reverse the entry `hash`, in log order.
    pub fn reversals_of(&self, hash: &str) -> &[u64] {
        self.reversals.get(hash).map_or(&[], Vec::as_slice)
    }

    /// Entries (by seq) that record a remedy for the entry `hash`, in log order.
    pub fn remedies_of(&self, hash: &str) -> &[u64] {
        self.remedies.get(hash).map_or(&[], Vec::as_slice)
    }

    pub fn incident_status(&self, incident_hash: &str) -> IncidentStatus {
        match self.incidents.get(incident_hash) {
            Some(i) if !i.verified => IncidentStatus::Unknown,
            Some(i) if i.closed => IncidentStatus::Closed,
            Some(_) => IncidentStatus::Open,
            None => IncidentStatus::Unknown,
        }
    }

    /// Incidents about any of `entries`, by incident hash and status.
    pub fn incidents_about(&self, entries: &[&str]) -> Vec<(String, IncidentStatus)> {
        let mut v: Vec<(String, IncidentStatus)> = self
            .incidents
            .iter()
            .filter(|(_, i)| entries.contains(&i.about.as_str()))
            .map(|(h, _)| (h.clone(), self.incident_status(h)))
            .collect();
        v.sort();
        v
    }
}
