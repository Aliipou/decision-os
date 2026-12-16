//! A verified log as parsed entries, for the analyses built on the chain (write-ahead check,
//! ledger of reversals and incidents, Merkle tree, disclosure). Design: `design/audit-wal.md`.
//!
//! Entries are only ever read from bytes that `verify_bytes` accepted first, so every
//! `LogEntry` here is a member of a verified chain (and of the anchored history when an
//! anchor was given).

use dos_core::canon::{self, Value};

use crate::anchor::Head;
use crate::entry::{seq_field, str_field};
use crate::verify::{VerifyError, VerifyErrorKind, VerifyOptions, verify_bytes};

/// One entry of a verified log.
#[derive(Clone, Debug, PartialEq)]
pub struct LogEntry {
    pub seq: u64,
    pub entry_hash: String,
    /// The exact line bytes, without the newline.
    pub line: Vec<u8>,
    /// The parsed members, in line order.
    pub members: Vec<(String, Value)>,
}

impl LogEntry {
    /// A string member, `None` if absent or not a string.
    pub fn str(&self, name: &str) -> Option<&str> {
        str_field(&self.members, name)
    }

    /// The `kind` member.
    pub fn kind(&self) -> Option<&str> {
        self.str("kind")
    }

    /// A boolean member.
    pub fn bool(&self, name: &str) -> Option<bool> {
        match crate::entry::field(&self.members, name) {
            Some(Value::Bool(b)) => Some(*b),
            _ => None,
        }
    }
}

/// A log that verified: chain, hashes, signatures and (if given) the anchor.
#[derive(Clone, Debug, PartialEq)]
pub struct VerifiedLog {
    pub head: Option<Head>,
    pub entries: Vec<LogEntry>,
    /// True when verification checked the log against an anchored head. An unanchored log can
    /// have lost its tail undetectably, so the analyses treat "absent" as unknown for it.
    pub anchored: bool,
}

impl VerifiedLog {
    /// The entry with this `entry_hash`.
    pub fn by_hash(&self, hash: &str) -> Option<&LogEntry> {
        self.entries.iter().find(|e| e.entry_hash == hash)
    }
}

/// Verifies `bytes` with `opts`, then returns the parsed entries. Fails exactly when
/// `verify_bytes` fails.
pub fn read_verified(bytes: &[u8], opts: &VerifyOptions<'_>) -> Result<VerifiedLog, VerifyError> {
    let verified = verify_bytes(bytes, opts)?;
    let mut entries = Vec::new();
    for (n, line) in bytes.split(|b| *b == b'\n').enumerate() {
        if line.iter().all(u8::is_ascii_whitespace) {
            continue; // the final split piece, or a blank line `verify_bytes` allowed (compat)
        }
        let bad = || VerifyError {
            line: Some(n),
            kind: VerifyErrorKind::Malformed,
        };
        let Ok(Value::Object(members)) = canon::parse_strict(line) else {
            return Err(bad());
        };
        let seq = seq_field(&members).ok_or_else(bad)?;
        let entry_hash = str_field(&members, "entry_hash").ok_or_else(bad)?.to_owned();
        entries.push(LogEntry {
            seq,
            entry_hash,
            line: line.to_vec(),
            members,
        });
    }
    if entries.len() as u64 != verified.entries {
        return Err(VerifyError {
            line: None,
            kind: VerifyErrorKind::Malformed,
        });
    }
    Ok(VerifiedLog {
        head: verified.head,
        entries,
        anchored: opts.anchor.is_some(),
    })
}
