//! [`RevocationRegistry`]: the live revocation state shared by the minter and the PEP.
//!
//! A [`dos_authority::RevocationLog`] behind one lock, with:
//! * persistence: every record is appended to a file as one JCS line and synced to disk;
//!   at open, every line is replayed (a corrupt, non-canonical or effect-free line refuses
//!   the open: fail closed);
//! * an audit entry per record (`type: revocation`), through the configured sink;
//! * the revocation epoch ([`RevocationSource::revocation_epoch`]) the PEP reads before
//!   its check and after the spend (no check-to-use window);
//! * the sync time of a replica ([`RevocationFreshness`]), for
//!   [`dos_core::store::StalenessBound`].
//!
//! Nobody can block a revocation: the record takes effect in memory first, under the lock
//! the PEP reads through, before the file write and the audit entry. If either of those
//! fails the registry is poisoned: every read refuses (`Unavailable`), so every PEP and
//! the minter refuse everything until an owner restarts it from an intact file. A
//! failing disk or audit sink can stop all effects, never keep a revoked one alive.
//!
//! There is no API that removes a record or un-revokes an id. Design:
//! `design/revocation.md`.

use std::fs::{File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::Path;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use dos_authority::{
    Accepted, Attestors, AuthorityError, Record, RevocationLog, SignedCapability,
    SignedDisqualification, SignedRevocation,
};
use dos_core::canon::{Number, Value, to_jcs};
use dos_core::sign::hex_encode;
use dos_core::store::{AuditSink, KeyStore, RevocationFreshness, RevocationSource, StoreError};
use sha2::{Digest, Sha256};

/// Why a record was not accepted, or was accepted but not made durable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistryError {
    /// The record failed verification; nothing changed.
    Refused(AuthorityError),
    /// The registry is poisoned (an earlier write failed); nothing changed.
    Poisoned,
    /// The record IS in effect, but could not be written to the file; now poisoned.
    Persist,
    /// The record IS in effect and persisted, but its audit entry failed; now poisoned.
    Audit,
    /// The file at open is unreadable, corrupt or does not replay; nothing opened.
    Corrupt(String),
}

struct State {
    log: RevocationLog,
    file: Option<File>,
    poisoned: bool,
}

pub struct RevocationRegistry {
    state: Mutex<State>,
    attestors: Option<Attestors>,
    audit: Option<Arc<dyn AuditSink + Send + Sync>>,
    synced_at: AtomicI64,
}

fn sha_hex(b: &[u8]) -> String {
    hex_encode(&Sha256::digest(b))
}

impl RevocationRegistry {
    /// In memory only (tests, replicas rebuilt from their upstream).
    pub fn in_memory(
        attestors: Option<Attestors>,
        audit: Option<Arc<dyn AuditSink + Send + Sync>>,
    ) -> RevocationRegistry {
        RevocationRegistry {
            state: Mutex::new(State {
                log: RevocationLog::new(),
                file: None,
                poisoned: false,
            }),
            attestors,
            audit,
            synced_at: AtomicI64::new(i64::MIN),
        }
    }

    /// Opens (or creates) the append-only file at `path` and replays it.
    pub fn open(
        path: &Path,
        attestors: Option<Attestors>,
        audit: Option<Arc<dyn AuditSink + Send + Sync>>,
    ) -> Result<RevocationRegistry, RegistryError> {
        let mut file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(path)
            .map_err(|e| RegistryError::Corrupt(format!("open {}: {e}", path.display())))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|e| RegistryError::Corrupt(format!("read {}: {e}", path.display())))?;
        let mut log = RevocationLog::new();
        if !bytes.is_empty() {
            let Some(body) = bytes.strip_suffix(b"\n") else {
                return Err(RegistryError::Corrupt(
                    "last record is not terminated".into(),
                ));
            };
            for (n, line) in body.split(|b| *b == b'\n').enumerate() {
                let rec = Record::parse(line)
                    .map_err(|e| RegistryError::Corrupt(format!("record {n}: {e}")))?;
                log.replay(rec, attestors.as_ref())
                    .map_err(|e| RegistryError::Corrupt(format!("record {n}: {e}")))?;
            }
        }
        Ok(RevocationRegistry {
            state: Mutex::new(State {
                log,
                file: Some(file),
                poisoned: false,
            }),
            attestors,
            audit,
            synced_at: AtomicI64::new(i64::MIN),
        })
    }

    fn lock(&self) -> Result<MutexGuard<'_, State>, StoreError> {
        let g = self.state.lock().map_err(|_| StoreError::Unavailable)?;
        if g.poisoned {
            return Err(StoreError::Unavailable);
        }
        Ok(g)
    }

    /// Applies `f` to the log under the lock; on an append, persists and audits.
    fn accept(
        &self,
        f: impl FnOnce(&mut RevocationLog) -> Result<Accepted, AuthorityError>,
    ) -> Result<Accepted, RegistryError> {
        let mut st = self.lock().map_err(|_| RegistryError::Poisoned)?;
        let accepted = f(&mut st.log).map_err(RegistryError::Refused)?;
        let Accepted::Appended(epoch) = accepted else {
            return Ok(accepted);
        };
        // In effect from here (readers take the same lock). Now make it durable.
        let Some(rec) = st.log.records().last().cloned() else {
            st.poisoned = true;
            return Err(RegistryError::Persist);
        };
        let Ok(line) = rec.to_jcs() else {
            st.poisoned = true;
            return Err(RegistryError::Persist);
        };
        if let Some(file) = st.file.as_mut() {
            let mut buf = line.clone();
            buf.push(b'\n');
            if file
                .write_all(&buf)
                .and_then(|()| file.sync_data())
                .is_err()
            {
                st.poisoned = true;
                return Err(RegistryError::Persist);
            }
        }
        if let Some(sink) = &self.audit
            && audit_entry(sink.as_ref(), &rec, epoch, &line).is_err()
        {
            st.poisoned = true;
            return Err(RegistryError::Audit);
        }
        Ok(accepted)
    }

    /// A holder revocation (`SignedRevocation::verify_holder`).
    pub fn revoke_holder<K: KeyStore + ?Sized>(
        &self,
        notice: SignedRevocation,
        chain: &[SignedCapability],
        keys: &K,
        now_unix_ms: i64,
    ) -> Result<Accepted, RegistryError> {
        self.accept(|log| log.revoke_holder(notice, chain, keys, now_unix_ms))
    }

    /// A root-anchor revocation by id.
    pub fn revoke_anchor<K: KeyStore + ?Sized>(
        &self,
        notice: SignedRevocation,
        keys: &K,
        now_unix_ms: i64,
    ) -> Result<Accepted, RegistryError> {
        self.accept(|log| log.revoke_anchor(notice, keys, now_unix_ms))
    }

    /// A k-of-n determination. Refused when no attestor set is configured.
    pub fn attest(&self, d: SignedDisqualification) -> Result<Accepted, RegistryError> {
        let Some(a) = &self.attestors else {
            return Err(RegistryError::Refused(
                AuthorityError::AttestationInsufficient,
            ));
        };
        self.accept(|log| log.attest(d, a))
    }

    /// A replica takes a record from its upstream (same trust rule as replay).
    pub fn ingest(&self, rec: Record) -> Result<Accepted, RegistryError> {
        let a = self.attestors.as_ref();
        self.accept(|log| {
            log.replay(rec, a)
                .map(Accepted::Appended)
                .or_else(|e| match e {
                    // An upstream repeat of an applied record is not an error for a replica.
                    AuthorityError::BadValue => Ok(Accepted::AlreadyInEffect(log.epoch())),
                    e => Err(e),
                })
        })
    }

    /// A replica records that it held the upstream state at `at_ms` (never moves back).
    pub fn mark_synced(&self, at_ms: i64) {
        self.synced_at.fetch_max(at_ms, Ordering::SeqCst);
    }

    /// The records, in order (for export to replicas and owners).
    pub fn records(&self) -> Result<Vec<Record>, StoreError> {
        Ok(self.lock()?.log.records().to_vec())
    }

    pub fn is_poisoned(&self) -> bool {
        self.state.lock().map(|g| g.poisoned).unwrap_or(true)
    }
}

fn audit_entry(
    sink: &(dyn AuditSink + Send + Sync),
    rec: &Record,
    epoch: u64,
    line: &[u8],
) -> Result<(), StoreError> {
    let epoch = Number::new(epoch as f64)
        .map(Value::Number)
        .map_err(|_| StoreError::InvalidInput)?;
    let subject = match rec {
        Record::Holder { notice, .. } | Record::Anchor { notice } => {
            notice.notice().target.to_hex()
        }
        Record::Attested { determination } => determination.notice().subject.to_hex(),
    };
    let entry = Value::Object(vec![
        ("type".into(), Value::String("revocation".into())),
        ("record_kind".into(), Value::String(rec.kind().into())),
        ("revocation_epoch".into(), epoch),
        ("subject".into(), Value::String(subject)),
        ("record_sha256".into(), Value::String(sha_hex(line))),
    ]);
    let jcs = to_jcs(&entry).map_err(|_| StoreError::InvalidInput)?;
    sink.append(&jcs).map(|_| ())
}

impl RevocationSource for RevocationRegistry {
    fn any_revoked(&self, ids: &[String], now: i64) -> Result<bool, StoreError> {
        self.lock()?.log.any_revoked(ids, now)
    }
    fn min_epoch(&self, root_kid: &str) -> Result<u64, StoreError> {
        self.lock()?.log.min_epoch(root_kid)
    }
    fn any_disqualified(&self, kids: &[String], now: i64) -> Result<bool, StoreError> {
        self.lock()?.log.any_disqualified(kids, now)
    }
    fn revocation_epoch(&self) -> Result<u64, StoreError> {
        Ok(self.lock()?.log.epoch())
    }
}

impl RevocationFreshness for RevocationRegistry {
    fn synced_at_ms(&self) -> Result<i64, StoreError> {
        let _poison_check = self.lock()?;
        Ok(self.synced_at.load(Ordering::SeqCst))
    }
}
