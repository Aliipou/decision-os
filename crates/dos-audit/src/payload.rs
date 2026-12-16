//! Data minimisation (`design/audit-wal.md` section 2): the chain holds only a salted
//! commitment to a payload; the payload itself lives in a separate store, one file per
//! payload, and its owner can have it deleted without touching the chain.
//!
//! `commit = SHA-256("decision-os/v1/audit-payload" 0x00 || salt(32) || u64be(len(owner)) ||
//! owner || payload)`. The salt is 32 random bytes, so a deleted low-entropy payload (an
//! amount, a yes/no) cannot be recovered by hashing guesses against the commitment.
//!
//! Redaction is itself a log entry (`kind: "redaction"`), written before the file is deleted
//! (write-ahead) and carrying the owner's signature, so the chain records who erased what and
//! when, and the operator cannot pass off a deletion as the owner's. A payload that is gone
//! (redacted, or deleted by anyone) reads as [`PayloadError::Absent`]: an analysis that needs
//! it gets UNKNOWN, never a default (`judge`).

use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

use dos_core::canon::{self, Value};
use dos_core::sign::{SigningKey, hex_decode_array, hex_encode};
use dos_core::store::{AuditSink, KeyStore, StoreError};
use sha2::{Digest, Sha256};

use crate::claim::{ClaimError, s, sign_claim, verify_claim};

const DOMAIN: &[u8] = b"decision-os/v1/audit-payload\0";
/// Largest payload the store accepts.
pub const MAX_PAYLOAD_BYTES: usize = 16 << 20;
const MAX_OWNER_BYTES: usize = 256;

/// The commitment the chain stores for a payload, lowercase hex.
pub fn payload_commitment(salt: &[u8; 32], owner: &str, payload: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(DOMAIN);
    h.update(salt);
    h.update((owner.len() as u64).to_be_bytes());
    h.update(owner.as_bytes());
    h.update(payload);
    hex_encode(&h.finalize())
}

/// Why a payload could not be read or redacted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayloadError {
    /// No payload under this commitment: redacted, deleted, or never stored. Unknown content.
    Absent,
    /// The stored bytes do not open the commitment, or the file is malformed.
    Corrupt,
    /// The redaction request is not signed by the payload's owner.
    NotOwner,
    /// The request is malformed (bad commitment string, oversized input).
    InvalidInput,
    /// I/O failed, or the audit sink refused the redaction entry (nothing was deleted).
    Unavailable,
}

/// A payload read back from the store, after its commitment was checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Payload {
    pub owner: String,
    pub bytes: Vec<u8>,
}

/// One directory of payload files, `<commit>.payload`.
pub struct PayloadStore {
    dir: PathBuf,
}

fn valid_commit(c: &str) -> bool {
    c.len() == 64 && c.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The claim the owner signs to have `commit` deleted.
fn redact_claim<'a>(commit: &'a str, owner: &'a str) -> [(&'static str, Value); 3] {
    [
        ("kind", s("redact")),
        ("commit", s(commit)),
        ("owner_kid", s(owner)),
    ]
}

/// The owner's signature (hex) asking for the payload under `commit` to be deleted.
pub fn sign_redaction(owner: &SigningKey, commit: &str) -> Result<String, ClaimError> {
    let kid = owner.kid().to_hex();
    sign_claim(owner, &redact_claim(commit, &kid))
}

#[cfg(unix)]
fn sync_dir(dir: &Path) -> Result<(), StoreError> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|_| StoreError::Unavailable)
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> Result<(), StoreError> {
    // NTFS journals directory entries; a directory handle cannot be flushed with std.
    Ok(())
}

impl PayloadStore {
    /// Opens (creating if needed) the store directory.
    pub fn open(dir: impl Into<PathBuf>) -> Result<PayloadStore, StoreError> {
        let dir = dir.into();
        fs::create_dir_all(&dir).map_err(|_| StoreError::Unavailable)?;
        Ok(PayloadStore { dir })
    }

    fn path(&self, commit: &str) -> PathBuf {
        self.dir.join(format!("{commit}.payload"))
    }

    /// Stores `payload` for `owner_kid` (durable before return) and returns its commitment,
    /// the only thing the chain should hold.
    pub fn put(&self, owner_kid: &str, payload: &[u8]) -> Result<String, StoreError> {
        if payload.len() > MAX_PAYLOAD_BYTES
            || owner_kid.is_empty()
            || owner_kid.len() > MAX_OWNER_BYTES
        {
            return Err(StoreError::InvalidInput);
        }
        let mut salt = [0u8; 32];
        getrandom::fill(&mut salt).map_err(|_| StoreError::Unavailable)?;
        let commit = payload_commitment(&salt, owner_kid, payload);
        let header = Value::Object(vec![
            ("owner".to_owned(), s(owner_kid)),
            ("salt".to_owned(), s(&hex_encode(&salt))),
        ]);
        let mut bytes = canon::to_jcs(&header).map_err(|_| StoreError::InvalidInput)?;
        bytes.push(b'\n');
        bytes.extend_from_slice(payload);
        let tmp = self.dir.join(format!("{commit}.tmp"));
        let written = (|| -> std::io::Result<()> {
            let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()
        })();
        if written.is_err() {
            let _ = fs::remove_file(&tmp);
            return Err(StoreError::Unavailable);
        }
        // A random salt makes a commitment collision with an existing file impossible in
        // practice; refuse rather than overwrite if one exists.
        let dest = self.path(&commit);
        if dest.exists() {
            let _ = fs::remove_file(&tmp);
            return Err(StoreError::Unavailable);
        }
        fs::rename(&tmp, &dest).map_err(|_| StoreError::Unavailable)?;
        sync_dir(&self.dir)?;
        Ok(commit)
    }

    /// Reads the payload under `commit` and checks that it opens the commitment.
    pub fn get(&self, commit: &str) -> Result<Payload, PayloadError> {
        if !valid_commit(commit) {
            return Err(PayloadError::InvalidInput);
        }
        let mut f = match File::open(self.path(commit)) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(PayloadError::Absent);
            }
            Err(_) => return Err(PayloadError::Unavailable),
        };
        let mut raw = Vec::new();
        std::io::Read::by_ref(&mut f)
            .take(MAX_PAYLOAD_BYTES as u64 + 4096)
            .read_to_end(&mut raw)
            .map_err(|_| PayloadError::Unavailable)?;
        let nl = raw
            .iter()
            .position(|b| *b == b'\n')
            .ok_or(PayloadError::Corrupt)?;
        let (head, rest) = raw.split_at(nl);
        let body = rest.get(1..).ok_or(PayloadError::Corrupt)?;
        let Ok(Value::Object(m)) = canon::parse_strict(head) else {
            return Err(PayloadError::Corrupt);
        };
        let owner = crate::entry::str_field(&m, "owner").ok_or(PayloadError::Corrupt)?;
        let salt = crate::entry::str_field(&m, "salt").ok_or(PayloadError::Corrupt)?;
        let salt: [u8; 32] = hex_decode_array(salt).map_err(|_| PayloadError::Corrupt)?;
        if payload_commitment(&salt, owner, body) != commit {
            return Err(PayloadError::Corrupt);
        }
        Ok(Payload {
            owner: owner.to_owned(),
            bytes: body.to_vec(),
        })
    }

    /// Deletes the payload under `commit` at its owner's request.
    ///
    /// Order: the owner's signature (over `{"kind":"redact","commit","owner_kid"}`, domain
    /// `audit-claim`, key resolved through `persons` at `now`) must verify and the owner must
    /// be the one recorded with the payload; then a `redaction` entry is appended to `sink`
    /// and is durable; only then is the file overwritten and removed. If the append fails,
    /// nothing is deleted. Redacting an already absent payload still appends the entry (the
    /// owner's request is recorded), provided the signature verifies.
    pub fn redact<A: AuditSink + ?Sized>(
        &self,
        sink: &A,
        persons: &dyn KeyStore,
        now_unix_ms: i64,
        commit: &str,
        owner_kid: &str,
        owner_sig: &str,
    ) -> Result<(), PayloadError> {
        if !valid_commit(commit) {
            return Err(PayloadError::InvalidInput);
        }
        verify_claim(
            persons,
            now_unix_ms,
            owner_kid,
            &redact_claim(commit, owner_kid),
            owner_sig,
        )
        .map_err(|e| match e {
            ClaimError::KeyStoreUnavailable => PayloadError::Unavailable,
            _ => PayloadError::NotOwner,
        })?;
        match self.get(commit) {
            Ok(p) if p.owner != owner_kid => return Err(PayloadError::NotOwner),
            Ok(_) | Err(PayloadError::Absent) => {}
            Err(e) => return Err(e),
        }
        let entry = Value::Object(vec![
            ("kind".to_owned(), s("redaction")),
            ("commit".to_owned(), s(commit)),
            ("owner_kid".to_owned(), s(owner_kid)),
            ("owner_sig".to_owned(), s(owner_sig)),
        ]);
        let entry = canon::to_jcs(&entry).map_err(|_| PayloadError::InvalidInput)?;
        sink.append(&entry).map_err(|_| PayloadError::Unavailable)?;
        let path = self.path(commit);
        match OpenOptions::new().write(true).open(&path) {
            Ok(f) => {
                // Overwrite before unlinking, so the bytes do not survive in the file's blocks
                // on a plain filesystem (no guarantee on copy-on-write or SSD remapping).
                let len = f.metadata().map(|m| m.len()).unwrap_or(0);
                let zeros = vec![0u8; usize::try_from(len).unwrap_or(0).min(MAX_PAYLOAD_BYTES + 4096)];
                let mut f = f;
                f.write_all(&zeros)
                    .and_then(|()| f.sync_all())
                    .map_err(|_| PayloadError::Unavailable)?;
                drop(f);
                fs::remove_file(&path).map_err(|_| PayloadError::Unavailable)?;
                sync_dir(&self.dir).map_err(|_| PayloadError::Unavailable)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(PayloadError::Unavailable),
        }
    }
}

/// Checks a `redaction` entry of a verified log: its owner signature verifies under `persons`.
pub fn redaction_is_authorised(
    e: &crate::record::LogEntry,
    persons: &dyn KeyStore,
    now_unix_ms: i64,
) -> bool {
    let (Some("redaction"), Some(commit), Some(owner), Some(sig)) = (
        e.kind(),
        e.str("commit"),
        e.str("owner_kid"),
        e.str("owner_sig"),
    ) else {
        return false;
    };
    verify_claim(persons, now_unix_ms, owner, &redact_claim(commit, owner), sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commitment_binds_salt_owner_and_payload() {
        let a = payload_commitment(&[1; 32], "o", b"p");
        assert_ne!(a, payload_commitment(&[2; 32], "o", b"p"));
        assert_ne!(a, payload_commitment(&[1; 32], "o2", b"p"));
        assert_ne!(a, payload_commitment(&[1; 32], "o", b"q"));
        // length prefix: ("ab","c") and ("a","bc") differ
        assert_ne!(
            payload_commitment(&[1; 32], "ab", b"c"),
            payload_commitment(&[1; 32], "a", b"bc")
        );
        assert!(valid_commit(&a));
        assert!(!valid_commit(&a.to_uppercase()));
        assert!(!valid_commit("../x"));
    }
}
