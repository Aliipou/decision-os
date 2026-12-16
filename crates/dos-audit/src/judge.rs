//! A missing or unverifiable record never clears an actor and never denies a right
//! (`design/audit-wal.md` section 6, decisions E36 and E38).
//!
//! Every question asked of the audit trail has three answers: the fact holds, it does not, or
//! UNKNOWN (the log does not verify, is not anchored, breaks the write-ahead rule, a linked
//! record or payload is missing, a signature cannot be checked). [`gate`] maps the answer to a
//! verdict for the use the caller makes of it, and UNKNOWN is DEFER for every use: it never
//! becomes ALLOW (clearing someone) and never becomes DENY (taking a right away on the
//! strength of a record nobody can check).

use dos_core::store::KeyStore;
use dos_core::verdict::Verdict;

use crate::payload::PayloadError;
use crate::record::VerifiedLog;
use crate::remedy::{IncidentStatus, Ledger};
use crate::verify::{VerifyError, VerifyErrorKind};
use crate::wal::check_write_ahead;

/// Why the trail cannot answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unknown {
    /// Verification failed (tampered, truncated, unknown key, I/O).
    LogUnverified(VerifyErrorKind),
    /// The log verified without an anchor: its tail may have been cut undetectably.
    Unanchored,
    /// An outcome without a prior intent, or two outcomes for one intent.
    WriteAheadBroken,
    /// A reversal, remedy or closure names a record that is not earlier in the chain.
    DanglingLink,
    /// A record the question names is not in the log.
    RecordMissing,
    /// An incident whose victim signature cannot be verified.
    IncidentUnverifiable,
    /// An effect whose outcome entry is missing (crash between effect and outcome).
    OutcomeMissing,
    /// A payload the question needs was redacted, deleted, or never stored.
    PayloadAbsent,
    /// A payload does not open its commitment, or cannot be read.
    PayloadUnreadable,
}

/// The answer to one question asked of the trail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Finding {
    Holds,
    DoesNotHold,
    Unknown(Unknown),
}

/// What the caller will do with the answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Use {
    /// The fact clears an actor (e.g. "no open incident about these actions"). Holds: ALLOW.
    /// Does not hold: DEFER to the affected owners or their appointed arbiters (E38); the
    /// audit trail itself never punishes.
    Clear,
    /// The fact is the ground for refusing someone a right (e.g. "consent was withdrawn on
    /// record"). Holds: DENY. Does not hold: ALLOW (the trail raises no objection).
    DenyRight,
}

/// UNKNOWN is DEFER for every use.
pub fn gate(use_: Use, finding: &Finding) -> Verdict {
    match (use_, finding) {
        (_, Finding::Unknown(_)) => Verdict::Defer,
        (Use::Clear, Finding::Holds) => Verdict::Allow,
        (Use::Clear, Finding::DoesNotHold) => Verdict::Defer,
        (Use::DenyRight, Finding::Holds) => Verdict::Deny,
        (Use::DenyRight, Finding::DoesNotHold) => Verdict::Allow,
    }
}

/// A log that may be used to answer questions: verified, anchored, and keeping the
/// write-ahead rule. Anything else is UNKNOWN.
pub fn trusted(result: Result<VerifiedLog, VerifyError>) -> Result<VerifiedLog, Unknown> {
    let log = result.map_err(|e| Unknown::LogUnverified(e.kind))?;
    if !log.anchored {
        return Err(Unknown::Unanchored);
    }
    check_write_ahead(&log.entries).map_err(|_| Unknown::WriteAheadBroken)?;
    Ok(log)
}

/// "No incident about any of `entries` is open." Every named entry must be in the log; an
/// incident whose victim signature cannot be checked is UNKNOWN, not closed.
pub fn no_open_incident(
    log: &Result<VerifiedLog, Unknown>,
    persons: &dyn KeyStore,
    now_unix_ms: i64,
    entries: &[&str],
) -> Finding {
    let log = match log {
        Ok(l) => l,
        Err(u) => return Finding::Unknown(u.clone()),
    };
    if entries.iter().any(|h| log.by_hash(h).is_none()) {
        return Finding::Unknown(Unknown::RecordMissing);
    }
    let Ok(ledger) = Ledger::build(log, persons, now_unix_ms) else {
        return Finding::Unknown(Unknown::DanglingLink);
    };
    let mut open = false;
    for (_, st) in ledger.incidents_about(entries) {
        match st {
            IncidentStatus::Unknown => return Finding::Unknown(Unknown::IncidentUnverifiable),
            IncidentStatus::Open => open = true,
            IncidentStatus::Closed => {}
        }
    }
    if open { Finding::DoesNotHold } else { Finding::Holds }
}

/// "The effect of the intent `intent_hash` was released." Holds for an outcome with
/// `executed: true`, does not hold for `executed: false`; no intent or no outcome is UNKNOWN.
pub fn effect_released(log: &Result<VerifiedLog, Unknown>, intent_hash: &str) -> Finding {
    let log = match log {
        Ok(l) => l,
        Err(u) => return Finding::Unknown(u.clone()),
    };
    match log.by_hash(intent_hash) {
        Some(e) if e.kind() == Some("intent") => {}
        _ => return Finding::Unknown(Unknown::RecordMissing),
    }
    let outcome = log
        .entries
        .iter()
        .find(|e| e.kind() == Some("outcome") && e.str("intent_hash") == Some(intent_hash));
    match outcome.and_then(|o| o.bool("executed")) {
        Some(true) => Finding::Holds,
        Some(false) => Finding::DoesNotHold,
        None => Finding::Unknown(Unknown::OutcomeMissing),
    }
}

/// A question about a payload's content, answered by `test` when the payload can be read.
pub fn about_payload(
    read: Result<crate::payload::Payload, PayloadError>,
    test: impl FnOnce(&[u8]) -> bool,
) -> Finding {
    match read {
        Ok(p) if test(&p.bytes) => Finding::Holds,
        Ok(_) => Finding::DoesNotHold,
        Err(PayloadError::Absent) => Finding::Unknown(Unknown::PayloadAbsent),
        Err(_) => Finding::Unknown(Unknown::PayloadUnreadable),
    }
}
