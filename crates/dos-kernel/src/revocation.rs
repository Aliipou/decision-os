//! [`RevocationRegistry`]: the live revocation state shared by the minter and the PEP.
//!
//! A [`dos_authority::RevocationLog`] behind one lock, with:
//! * one verification rule for every path: live acceptance, replica [`ingest`] and the
//!   replay at open all go through the log's checks (holder chain under trusted keys,
//!   anchor key, k-of-n attestors valid at the record's position, per-subject sequence,
//!   rotation order). A record is never accepted because of how it arrived (RV-3);
//! * persistence: each entry (record + acceptance time + hash of the previous entry) is
//!   appended to a file as one JCS line and synced. At open every line is replayed; a
//!   torn, non-canonical, unchained or unverifiable line refuses the open (fail closed);
//! * an audit entry per record (`type: revocation`, `entry_sha256`, `prev_sha256`), so the
//!   head of the chain is held outside the file (deleting trailing lines is detectable
//!   against the audit log and owner replicas, not from the file alone);
//! * the revocation epoch the PEP reads before its check and after the spend;
//! * a trusted local clock ([`RevocationRegistry::observe_now`], high-water) that bounds
//!   any sync time a replica is told ([`RevocationRegistry::mark_synced`], RV-4).
//!
//! Nobody can block a revocation: the record takes effect in memory first, under the lock
//! the PEP reads through. If the file or the audit write then fails, the registry is
//! poisoned: every read refuses until an owner restarts it from an intact file.
//!
//! [`ingest`]: RevocationRegistry::ingest

use std::fs::{File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::Path;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use dos_authority::{
    Accepted, Attestors, AuthorityError, Entry, Record, RevocationLog, SignedCapability,
    SignedDisqualification, SignedRevocation, SignedRotation,
};
use dos_core::canon::{Number, Value, to_jcs};
use dos_core::sign::hex_encode;
use dos_core::store::{AuditSink, KeyStore, RevocationFreshness, RevocationSource, StoreError};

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

type Keys = Arc<dyn KeyStore + Send + Sync>;
type Sink = Arc<dyn AuditSink + Send + Sync>;

struct State {
    log: RevocationLog,
    file: Option<File>,
    poisoned: bool,
}

pub struct RevocationRegistry {
    state: Mutex<State>,
    keys: Option<Keys>,
    audit: Option<Sink>,
    synced_at: AtomicI64,
    /// High-water of the trusted local clock (`observe_now`).
    clock: AtomicI64,
}

impl RevocationRegistry {
    /// In memory only. `attestors` is the owner-configured genesis set.
    pub fn in_memory(attestors: Option<Attestors>, audit: Option<Sink>) -> RevocationRegistry {
        RevocationRegistry {
            state: Mutex::new(State {
                log: RevocationLog::with_attestors(attestors),
                file: None,
                poisoned: false,
            }),
            keys: None,
            audit,
            synced_at: AtomicI64::new(i64::MIN),
            clock: AtomicI64::new(i64::MIN),
        }
    }

    /// The trusted anchor keys used to verify holder and anchor records on the replica
    /// path. Without them, `ingest` refuses those records.
    pub fn with_keys(mut self, keys: Keys) -> RevocationRegistry {
        self.keys = Some(keys);
        self
    }

    /// Opens (or creates) the append-only file at `path` and replays it, with no anchor
    /// keys: a file holding holder or anchor records then refuses to open.
    pub fn open(
        path: &Path,
        attestors: Option<Attestors>,
        audit: Option<Sink>,
    ) -> Result<RevocationRegistry, RegistryError> {
        RevocationRegistry::open_with(path, attestors, None, audit)
    }

    /// Opens and replays `path`. Every entry must chain to the previous one and pass the
    /// checks it passed when it was accepted: `keys` at its acceptance time, the attestor
    /// set at its position (from the genesis `attestors`, through every rotation in the
    /// file). Anything else refuses the open.
    pub fn open_with(
        path: &Path,
        attestors: Option<Attestors>,
        keys: Option<Keys>,
        audit: Option<Sink>,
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
        let mut log = RevocationLog::with_attestors(attestors);
        if !bytes.is_empty() {
            let Some(body) = bytes.strip_suffix(b"\n") else {
                return Err(RegistryError::Corrupt(
                    "last record is not terminated".into(),
                ));
            };
            for (n, line) in body.split(|b| *b == b'\n').enumerate() {
                let entry = Entry::parse(line)
                    .map_err(|e| RegistryError::Corrupt(format!("record {n}: {e}")))?;
                log.replay(entry, keys.as_deref())
                    .map_err(|e| RegistryError::Corrupt(format!("record {n}: {e}")))?;
            }
        }
        Ok(RevocationRegistry {
            state: Mutex::new(State {
                log,
                file: Some(file),
                poisoned: false,
            }),
            keys,
            audit,
            synced_at: AtomicI64::new(i64::MIN),
            clock: AtomicI64::new(i64::MIN),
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
        let Some(entry) = st.log.entries().last().cloned() else {
            st.poisoned = true;
            return Err(RegistryError::Persist);
        };
        if let Some(file) = st.file.as_mut() {
            let mut buf = entry.jcs().to_vec();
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
            && audit_entry(sink.as_ref(), &entry, epoch).is_err()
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

    /// A k-of-n determination, against the attestor set valid now.
    pub fn attest(&self, d: SignedDisqualification) -> Result<Accepted, RegistryError> {
        self.accept(|log| log.attest_current(d))
    }

    /// The next attestor set, signed by k of the current set.
    pub fn rotate(&self, r: SignedRotation) -> Result<Accepted, RegistryError> {
        self.accept(|log| log.rotate(r))
    }

    /// A replica takes a record from its upstream under the live rules, with this
    /// registry's anchor keys at its trusted clock ([`RevocationRegistry::observe_now`]).
    pub fn ingest(&self, rec: Record) -> Result<Accepted, RegistryError> {
        let now = self.clock.load(Ordering::SeqCst).max(0);
        let keys = self.keys.clone();
        self.accept(|log| log.accept(rec, keys.as_deref(), now))
    }

    /// The deployment's trusted local clock (never moves back).
    pub fn observe_now(&self, now_ms: i64) {
        self.clock.fetch_max(now_ms, Ordering::SeqCst);
    }

    /// A replica records that it held the upstream state at `at_ms`. A time ahead of the
    /// trusted local clock is clamped to it (and audited as `revocation_sync_clamped`): a
    /// feed cannot make the replica look fresh beyond what the local clock has seen
    /// (RV-4). Never moves back.
    pub fn mark_synced(&self, at_ms: i64) {
        let clock = self.clock.load(Ordering::SeqCst);
        let at = at_ms.min(clock);
        if at_ms > clock
            && let Some(sink) = &self.audit
        {
            let _ = audit_clamp(sink.as_ref(), at_ms, clock);
        }
        self.synced_at.fetch_max(at, Ordering::SeqCst);
    }

    /// The entries, in order (export to replicas and owners).
    pub fn entries(&self) -> Result<Vec<Entry>, StoreError> {
        Ok(self.lock()?.log.entries().to_vec())
    }

    /// The records, in order.
    pub fn records(&self) -> Result<Vec<Record>, StoreError> {
        Ok(self
            .lock()?
            .log
            .entries()
            .iter()
            .map(|e| e.record().clone())
            .collect())
    }

    /// Hash of the last entry (compare with the audit log and owner replicas).
    pub fn head(&self) -> Result<[u8; 32], StoreError> {
        Ok(self.lock()?.log.head())
    }

    pub fn is_poisoned(&self) -> bool {
        self.state.lock().map(|g| g.poisoned).unwrap_or(true)
    }
}

fn int(i: i64) -> Result<Value, StoreError> {
    Number::new(i as f64)
        .map(Value::Number)
        .map_err(|_| StoreError::InvalidInput)
}

fn audit_entry(
    sink: &(dyn AuditSink + Send + Sync),
    entry: &Entry,
    epoch: u64,
) -> Result<(), StoreError> {
    let epoch = i64::try_from(epoch).map_err(|_| StoreError::InvalidInput)?;
    let subject = match entry.record() {
        Record::Holder { notice, .. } | Record::Anchor { notice } => {
            notice.notice().target.to_hex()
        }
        Record::Attested { determination } => determination.notice().subject.to_hex(),
        Record::Rotation { rotation } => format!("attestors#{}", rotation.seq()),
    };
    let v = Value::Object(vec![
        ("type".into(), Value::String("revocation".into())),
        (
            "record_kind".into(),
            Value::String(entry.record().kind().into()),
        ),
        ("revocation_epoch".into(), int(epoch)?),
        ("subject".into(), Value::String(subject)),
        (
            "entry_sha256".into(),
            Value::String(hex_encode(entry.hash())),
        ),
        (
            "prev_sha256".into(),
            Value::String(hex_encode(entry.prev())),
        ),
    ]);
    let jcs = to_jcs(&v).map_err(|_| StoreError::InvalidInput)?;
    sink.append(&jcs).map(|_| ())
}

fn audit_clamp(
    sink: &(dyn AuditSink + Send + Sync),
    asked: i64,
    clock: i64,
) -> Result<(), StoreError> {
    let v = Value::Object(vec![
        (
            "type".into(),
            Value::String("revocation_sync_clamped".into()),
        ),
        ("asked_ms".into(), Value::String(asked.to_string())),
        ("clock_ms".into(), Value::String(clock.to_string())),
    ]);
    let jcs = to_jcs(&v).map_err(|_| StoreError::InvalidInput)?;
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
