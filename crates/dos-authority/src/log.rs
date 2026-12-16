//! [`RevocationLog`]: the append-only, hash-chained revocation state (E41, workstream A).
//!
//! Four kinds of record. Each is verified before it is appended, by the same rules on
//! every path (live acceptance, replica ingest and replay after a restart):
//! * `holder`: a [`SignedRevocation`] by the issuer of the target or of an ancestor,
//!   stored with the chain prefix that proves it ([`SignedRevocation::verify_holder`],
//!   root trusted by the key store at the record's acceptance time);
//! * `anchor`: a [`SignedRevocation`] by the root anchor, by id alone
//!   ([`SignedRevocation::verify`], same time rule);
//! * `attested`: a k-of-n disqualification or reinstatement of a principal key, verified
//!   against the attestor set valid at its position, and newer (per subject `at_ms`) than
//!   every earlier determination for that subject (no replay, RV-1/RV-2);
//! * `rotation`: the next attestor set, signed by k of the current set, numbered in order.
//!
//! Every record is stored in an [`Entry`] that commits to the hash of the previous entry
//! (genesis: 32 zero bytes). Removing or reordering a record breaks the chain; cutting
//! the tail leaves a shorter valid chain, detectable only against an external copy of the
//! head (the audit entries' `entry_sha256`, owner replicas): see `design/revocation.md`.
//!
//! Semantics:
//! * Append-only. No operation removes a record or un-revokes an id. A reinstatement
//!   lifts a disqualification for the future and never revives an id a holder or an
//!   anchor revoked.
//! * Immediate and future-only. A revocation is effective from the moment it is
//!   appended, whatever its `revoked_at_ms` says. Past decisions and audit entries stay.
//! * Cascade by construction: chain verification asks about every link id and every
//!   principal of the chain.
//! * Unbounded on purpose: a size cap would let a full log refuse (block) a revocation.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use dos_core::canon::{self, Value};
use dos_core::sign::hex_encode;
use dos_core::store::{KeyStore, RevocationSource, StoreError};
use sha2::{Digest, Sha256};

use crate::attest::{Attestors, Determination, SignedDisqualification, SignedRotation};
use crate::cap::{
    CapId, MAX_SAFE_INTEGER, SignedCapability, as_str, as_uint, chain_from_value, uint_value,
};
use crate::error::AuthorityError;
use crate::revocation::SignedRevocation;

/// Largest accepted encoding of one entry.
pub const MAX_ENTRY_BYTES: usize = 1024 * 1024;

/// How far a determination's `at_ms` may be ahead of the trusted time (5 minutes, the
/// clock bound of E13.3). Beyond it the determination is refused
/// (`DeterminationInFuture`, RV2-1): otherwise one genuine record with a far-future
/// `at_ms` would raise the subject's sequence so far that no later genuine determination
/// could ever pass the sequence rule.
pub const MAX_DETERMINATION_SKEW_MS: i64 = 300_000;

/// Largest time a log accepts as a clock reading (2^53 - 1 ms, the encodable range).
const MAX_TIME_MS: i64 = 9_007_199_254_740_991;

/// `t` if it is a valid time (`0..=2^53-1`), else nothing.
fn valid_time(t: i64) -> Option<i64> {
    (0..=MAX_TIME_MS).contains(&t).then_some(t)
}

/// One record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Record {
    Holder {
        notice: SignedRevocation,
        /// The chain from the root to the target, inclusive.
        chain: Vec<SignedCapability>,
    },
    Anchor {
        notice: SignedRevocation,
    },
    Attested {
        determination: SignedDisqualification,
    },
    Rotation {
        rotation: SignedRotation,
    },
}

fn get<'a>(m: &'a [(String, Value)], name: &str) -> Result<&'a Value, AuthorityError> {
    m.iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v)
        .ok_or(AuthorityError::BadShape)
}

impl Record {
    pub fn kind(&self) -> &'static str {
        match self {
            Record::Holder { .. } => "holder",
            Record::Anchor { .. } => "anchor",
            Record::Attested { .. } => "attested",
            Record::Rotation { .. } => "rotation",
        }
    }

    pub fn to_value(&self) -> Result<Value, AuthorityError> {
        let kind = ("kind".to_string(), Value::String(self.kind().to_string()));
        Ok(Value::Object(match self {
            Record::Holder { notice, chain } => {
                let links = chain
                    .iter()
                    .map(SignedCapability::to_value)
                    .collect::<Result<Vec<_>, _>>()?;
                alloc::vec![
                    ("chain".to_string(), Value::Array(links)),
                    kind,
                    ("notice".to_string(), notice.to_value()?),
                ]
            }
            Record::Anchor { notice } => {
                alloc::vec![kind, ("notice".to_string(), notice.to_value()?)]
            }
            Record::Attested { determination } => {
                alloc::vec![kind, ("notice".to_string(), determination.to_value()?)]
            }
            Record::Rotation { rotation } => {
                alloc::vec![kind, ("notice".to_string(), rotation.to_value()?)]
            }
        }))
    }

    pub fn to_jcs(&self) -> Result<Vec<u8>, AuthorityError> {
        canon::to_jcs(&self.to_value()?).map_err(|_| AuthorityError::BadValue)
    }

    fn from_value(v: &Value) -> Result<Record, AuthorityError> {
        let Value::Object(m) = v else {
            return Err(AuthorityError::BadShape);
        };
        let Value::String(kind) = get(m, "kind")? else {
            return Err(AuthorityError::BadShape);
        };
        let expect = |n: usize| {
            if m.len() == n {
                Ok(())
            } else {
                Err(AuthorityError::BadShape)
            }
        };
        Ok(match kind.as_str() {
            "holder" => {
                expect(3)?;
                let notice = SignedRevocation::from_value(get(m, "notice")?)?;
                let chain = chain_from_value(get(m, "chain")?)?;
                if chain.last().map(SignedCapability::id) != Some(&notice.notice().target) {
                    return Err(AuthorityError::TargetNotInChain);
                }
                Record::Holder { notice, chain }
            }
            "anchor" => {
                expect(2)?;
                Record::Anchor {
                    notice: SignedRevocation::from_value(get(m, "notice")?)?,
                }
            }
            "attested" => {
                expect(2)?;
                Record::Attested {
                    determination: SignedDisqualification::from_value(get(m, "notice")?)?,
                }
            }
            "rotation" => {
                expect(2)?;
                Record::Rotation {
                    rotation: SignedRotation::from_value(get(m, "notice")?)?,
                }
            }
            _ => return Err(AuthorityError::BadValue),
        })
    }

    /// Strict decode (shape only; trust is checked when the record is accepted).
    pub fn parse(bytes: &[u8]) -> Result<Record, AuthorityError> {
        if bytes.len() > MAX_ENTRY_BYTES {
            return Err(AuthorityError::TooLarge);
        }
        let v = canon::parse_strict(bytes).map_err(|_| AuthorityError::BadEncoding)?;
        let rec = Record::from_value(&v)?;
        if rec.to_jcs()? != bytes {
            return Err(AuthorityError::BadEncoding);
        }
        Ok(rec)
    }
}

/// A record in the log: its acceptance time and the hash of the previous entry.
/// `hash` is SHA-256 of the entry's JCS bytes (`{"accepted_at_ms","prev","record"}`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    record: Record,
    accepted_at_ms: i64,
    prev: [u8; 32],
    hash: [u8; 32],
    jcs: Vec<u8>,
}

fn entry_jcs(
    record: &Record,
    accepted_at_ms: i64,
    prev: &[u8; 32],
) -> Result<Vec<u8>, AuthorityError> {
    let at = u64::try_from(accepted_at_ms).map_err(|_| AuthorityError::BadValue)?;
    if at > MAX_SAFE_INTEGER {
        return Err(AuthorityError::BadValue);
    }
    let v = Value::Object(alloc::vec![
        ("accepted_at_ms".to_string(), uint_value(at)?),
        ("prev".to_string(), Value::String(hex_encode(prev))),
        ("record".to_string(), record.to_value()?),
    ]);
    canon::to_jcs(&v).map_err(|_| AuthorityError::BadValue)
}

impl Entry {
    fn new(record: Record, accepted_at_ms: i64, prev: [u8; 32]) -> Result<Entry, AuthorityError> {
        let jcs = entry_jcs(&record, accepted_at_ms, &prev)?;
        let hash: [u8; 32] = Sha256::digest(&jcs).into();
        Ok(Entry {
            record,
            accepted_at_ms,
            prev,
            hash,
            jcs,
        })
    }

    /// Strict decode of a stored entry (canonical bytes only). Linkage and trust are
    /// checked by [`RevocationLog::replay`].
    pub fn parse(bytes: &[u8]) -> Result<Entry, AuthorityError> {
        if bytes.len() > MAX_ENTRY_BYTES {
            return Err(AuthorityError::TooLarge);
        }
        let v = canon::parse_strict(bytes).map_err(|_| AuthorityError::BadEncoding)?;
        let Value::Object(m) = &v else {
            return Err(AuthorityError::BadShape);
        };
        if m.len() != 3 {
            return Err(AuthorityError::BadShape);
        }
        let at = as_uint(get(m, "accepted_at_ms")?)?;
        if at > MAX_SAFE_INTEGER {
            return Err(AuthorityError::BadValue);
        }
        let accepted_at_ms = i64::try_from(at).map_err(|_| AuthorityError::BadValue)?;
        let prev = CapId::from_hex(as_str(get(m, "prev")?)?)?.0;
        let record = Record::from_value(get(m, "record")?)?;
        let e = Entry::new(record, accepted_at_ms, prev)?;
        if e.jcs != bytes {
            return Err(AuthorityError::BadEncoding);
        }
        Ok(e)
    }

    pub fn record(&self) -> &Record {
        &self.record
    }
    pub fn accepted_at_ms(&self) -> i64 {
        self.accepted_at_ms
    }
    pub fn prev(&self) -> &[u8; 32] {
        &self.prev
    }
    pub fn hash(&self) -> &[u8; 32] {
        &self.hash
    }
    /// The bytes to store (one line of the registry file).
    pub fn jcs(&self) -> &[u8] {
        &self.jcs
    }
}

/// What an accepted record changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Accepted {
    /// Appended; the new revocation epoch.
    Appended(u64),
    /// A revocation already in effect (the same id already revoked): nothing appended;
    /// the current epoch.
    AlreadyInEffect(u64),
}

/// The revocation state.
#[derive(Clone, Debug, Default)]
pub struct RevocationLog {
    entries: Vec<Entry>,
    revoked: BTreeSet<String>,
    disqualified: BTreeSet<String>,
    /// Per subject: `at_ms` of the last accepted determination (its sequence number).
    last_determination: BTreeMap<String, i64>,
    /// The attestor set valid now: the genesis set, then each accepted rotation.
    attestors: Option<Attestors>,
    rotations: u64,
    /// The log's trusted time: the highest acceptance time of a holder, anchor or
    /// determination entry (each taken from the caller's trusted clock when it has one).
    /// Bounds the `at_ms` of the next determination. Rebuilt by `replay`.
    time: Option<i64>,
}

impl RevocationLog {
    /// A log with no attestor set (determinations need [`RevocationLog::attest`] with an
    /// explicit set).
    pub fn new() -> RevocationLog {
        RevocationLog::default()
    }

    /// A log whose genesis attestor set is `attestors` (owner-configured).
    pub fn with_attestors(attestors: Option<Attestors>) -> RevocationLog {
        RevocationLog {
            attestors,
            ..RevocationLog::default()
        }
    }

    /// The revocation epoch: the number of entries. Never decreases.
    pub fn epoch(&self) -> u64 {
        u64::try_from(self.entries.len()).unwrap_or(u64::MAX)
    }

    /// Hash of the last entry (32 zero bytes when empty).
    pub fn head(&self) -> [u8; 32] {
        self.entries.last().map_or([0; 32], |e| e.hash)
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The attestor set valid now.
    pub fn attestors(&self) -> Option<&Attestors> {
        self.attestors.as_ref()
    }

    pub fn is_revoked(&self, id_hex: &str) -> bool {
        self.revoked.contains(id_hex)
    }

    pub fn is_disqualified(&self, kid_hex: &str) -> bool {
        self.disqualified.contains(kid_hex)
    }

    fn last_accepted_at(&self) -> i64 {
        self.entries.last().map_or(0, |e| e.accepted_at_ms)
    }

    fn push(&mut self, record: Record, accepted_at_ms: i64) -> Result<u64, AuthorityError> {
        let e = Entry::new(record, accepted_at_ms, self.head())?;
        self.entries.push(e);
        Ok(self.epoch())
    }

    fn revoke_target(
        &mut self,
        record: Record,
        target: &CapId,
        at: i64,
    ) -> Result<Accepted, AuthorityError> {
        let id = target.to_hex();
        if self.revoked.contains(&id) {
            return Ok(Accepted::AlreadyInEffect(self.epoch()));
        }
        let epoch = self.push(record, at)?;
        self.revoked.insert(id);
        self.raise_time(at);
        Ok(Accepted::Appended(epoch))
    }

    fn raise_time(&mut self, at: i64) {
        if let Some(at) = valid_time(at) {
            self.time = Some(self.time.map_or(at, |t| t.max(at)));
        }
    }

    /// The trusted time for a determination: the higher of a valid `clock` and the log's
    /// own time; nothing when there is neither (an empty log with no clock).
    fn trusted_time(&self, clock: Option<i64>) -> Option<i64> {
        match (clock.and_then(valid_time), self.time) {
            (Some(c), Some(t)) => Some(c.max(t)),
            (c, t) => c.or(t),
        }
    }

    /// A holder revocation: `notice` verified against `chain` (which contains the target)
    /// under a root trusted by `keys` at `now_unix_ms`. The stored chain is cut at the
    /// target. Every failure refuses and changes nothing.
    pub fn revoke_holder<K: KeyStore + ?Sized>(
        &mut self,
        notice: SignedRevocation,
        chain: &[SignedCapability],
        keys: &K,
        now_unix_ms: i64,
    ) -> Result<Accepted, AuthorityError> {
        let target = notice.verify_holder(chain, keys, now_unix_ms)?;
        let prefix = chain
            .get(..=target)
            .ok_or(AuthorityError::TargetNotInChain)?
            .to_vec();
        let id = notice.notice().target;
        self.revoke_target(
            Record::Holder {
                notice,
                chain: prefix,
            },
            &id,
            now_unix_ms,
        )
    }

    /// A root-anchor revocation by id (no chain needed).
    pub fn revoke_anchor<K: KeyStore + ?Sized>(
        &mut self,
        notice: SignedRevocation,
        keys: &K,
        now_unix_ms: i64,
    ) -> Result<Accepted, AuthorityError> {
        notice.verify(keys, now_unix_ms)?;
        let id = notice.notice().target;
        self.revoke_target(Record::Anchor { notice }, &id, now_unix_ms)
    }

    /// A k-of-n determination verified against `attestors`, with no clock: the log's own
    /// time bounds it (see [`RevocationLog::attest_at`]).
    pub fn attest(
        &mut self,
        determination: SignedDisqualification,
        attestors: &Attestors,
    ) -> Result<Accepted, AuthorityError> {
        self.attest_at(determination, attestors, None)
    }

    /// A k-of-n determination verified against `attestors` at the trusted `clock`.
    ///
    /// * Its `at_ms` must be strictly greater than that of every earlier determination for
    ///   the same subject, and than 0 for the first one (`StaleDetermination`: a replay).
    ///   This is the Lean gate `step` (`lastSeq [] = 0 < q`).
    /// * Its `at_ms` must not exceed the trusted time plus [`MAX_DETERMINATION_SKEW_MS`]
    ///   (`DeterminationInFuture`, RV2-1). The trusted time is the higher of a valid
    ///   `clock` and the log's own time (the newest acceptance time). With neither (an empty
    ///   log and no clock) there is no bound: callers with a clock must pass it.
    ///
    /// A refusal changes nothing (in particular not the subject's sequence). The entry is
    /// stamped with the trusted time, or with `at_ms` when there is none, never later than
    /// the previous entry, so accepting a record never moves the log time ahead of the
    /// clock.
    pub fn attest_at(
        &mut self,
        determination: SignedDisqualification,
        attestors: &Attestors,
        clock: Option<i64>,
    ) -> Result<Accepted, AuthorityError> {
        determination.verify(attestors)?;
        let n = determination.notice();
        let kid = n.subject.to_hex();
        let now = self.trusted_time(clock);
        if now.is_some_and(|now| n.at_ms > now.saturating_add(MAX_DETERMINATION_SKEW_MS)) {
            return Err(AuthorityError::DeterminationInFuture);
        }
        let last = self.last_determination.get(&kid).copied().unwrap_or(0);
        if n.at_ms <= last {
            return Err(AuthorityError::StaleDetermination);
        }
        let (at, kind) = (n.at_ms, n.determination);
        let at_accept = now.unwrap_or(at).max(self.last_accepted_at());
        let epoch = self.push(Record::Attested { determination }, at_accept)?;
        self.last_determination.insert(kid.clone(), at);
        self.raise_time(at_accept);
        match kind {
            Determination::Disqualify => self.disqualified.insert(kid),
            Determination::Reinstate => self.disqualified.remove(&kid),
        };
        Ok(Accepted::Appended(epoch))
    }

    /// A determination verified against the attestor set valid now, with no clock.
    pub fn attest_current(
        &mut self,
        determination: SignedDisqualification,
    ) -> Result<Accepted, AuthorityError> {
        self.attest_current_at(determination, None)
    }

    /// A determination verified against the attestor set valid now, at `clock`.
    pub fn attest_current_at(
        &mut self,
        determination: SignedDisqualification,
        clock: Option<i64>,
    ) -> Result<Accepted, AuthorityError> {
        let a = self
            .attestors
            .clone()
            .ok_or(AuthorityError::AttestationInsufficient)?;
        self.attest_at(determination, &a, clock)
    }

    /// The next attestor set, signed by k of the current set, numbered `rotations + 1`.
    pub fn rotate(&mut self, rotation: SignedRotation) -> Result<Accepted, AuthorityError> {
        let current = self
            .attestors
            .as_ref()
            .ok_or(AuthorityError::AttestationInsufficient)?;
        let expected = self.rotations.saturating_add(1);
        let next = rotation.verify(current, expected)?.clone();
        let epoch = self.push(Record::Rotation { rotation }, self.last_accepted_at())?;
        self.attestors = Some(next);
        self.rotations = expected;
        Ok(Accepted::Appended(epoch))
    }

    /// Accepts any record under the live rules at the trusted clock `now_unix_ms`: `keys`
    /// trusted at that time for holder and anchor records (no clock, or no keys, refuses
    /// them: a root cannot be judged without a time); the current attestor set and the
    /// time bound of [`RevocationLog::attest_at`] for determinations; the current set for
    /// rotations. This is the replica path: acceptance never depends on the transport.
    pub fn accept<K: KeyStore + ?Sized>(
        &mut self,
        record: Record,
        keys: Option<&K>,
        now_unix_ms: Option<i64>,
    ) -> Result<Accepted, AuthorityError> {
        match record {
            Record::Holder { notice, chain } => {
                let keys = keys.ok_or(AuthorityError::UntrustedRoot)?;
                let now = now_unix_ms.ok_or(AuthorityError::UntrustedRoot)?;
                self.revoke_holder(notice, &chain, keys, now)
            }
            Record::Anchor { notice } => {
                let keys = keys.ok_or(AuthorityError::UntrustedRoot)?;
                let now = now_unix_ms.ok_or(AuthorityError::UntrustedRoot)?;
                self.revoke_anchor(notice, keys, now)
            }
            Record::Attested { determination } => {
                self.attest_current_at(determination, now_unix_ms)
            }
            Record::Rotation { rotation } => self.rotate(rotation),
        }
    }

    /// Re-applies a stored entry after a restart: it must chain to the current head and its
    /// record must pass the same checks as at acceptance (keys at the entry's acceptance
    /// time, the attestor set valid at its position, the sequence rules), and append.
    /// Anything else refuses: the caller fails closed.
    pub fn replay<K: KeyStore + ?Sized>(
        &mut self,
        entry: Entry,
        keys: Option<&K>,
    ) -> Result<u64, AuthorityError> {
        if entry.prev != self.head() {
            return Err(AuthorityError::StaleDetermination);
        }
        let before = self.epoch();
        let at = entry.accepted_at_ms;
        let accepted = self.accept(entry.record.clone(), keys, Some(at))?;
        let (Accepted::Appended(e), Some(last)) = (accepted, self.entries.last_mut()) else {
            return Err(AuthorityError::BadValue);
        };
        if e != before.saturating_add(1) {
            return Err(AuthorityError::BadValue);
        }
        // Keep the stored acceptance time (the live path may have taken a later one).
        if last.accepted_at_ms != at {
            *last = Entry::new(last.record.clone(), at, last.prev)?;
        }
        if last.hash != entry.hash {
            return Err(AuthorityError::BadEncoding);
        }
        Ok(e)
    }
}

impl RevocationSource for RevocationLog {
    fn any_revoked(&self, capability_ids: &[String], _now: i64) -> Result<bool, StoreError> {
        Ok(capability_ids.iter().any(|i| self.revoked.contains(i)))
    }
    /// The log raises no epochs (epoch floors stay with the anchor's key store).
    fn min_epoch(&self, _root_kid: &str) -> Result<u64, StoreError> {
        Ok(0)
    }
    fn any_disqualified(&self, kids: &[String], _now: i64) -> Result<bool, StoreError> {
        Ok(kids.iter().any(|k| self.disqualified.contains(k)))
    }
    fn revocation_epoch(&self) -> Result<u64, StoreError> {
        Ok(self.epoch())
    }
}
