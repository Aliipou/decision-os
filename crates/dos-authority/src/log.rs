//! [`RevocationLog`]: the append-only revocation state (E41, workstream A).
//!
//! Three kinds of record, each verified before it is appended:
//! * `holder`: a [`SignedRevocation`] by the issuer of the target or of an ancestor,
//!   stored with the chain prefix that proves it ([`SignedRevocation::verify_holder`]);
//! * `anchor`: a [`SignedRevocation`] by the root anchor, by id alone
//!   ([`SignedRevocation::verify`]);
//! * `attested`: a k-of-n disqualification or reinstatement of a principal key
//!   ([`SignedDisqualification::verify`]).
//!
//! Semantics:
//! * Append-only. There is no operation that removes a record or un-revokes an id; a
//!   reinstatement is a new record that lifts a disqualification for the future and never
//!   revives an id revoked by a holder or an anchor.
//! * Immediate and future-only. A revocation is effective from the moment it is appended,
//!   whatever its `revoked_at_ms` says (a back-dated notice cannot reach into the past, a
//!   future-dated one cannot delay itself). Past audit records are untouched.
//! * Cascade by construction. Chain verification asks about every link id and every
//!   principal of the chain, so revoking a link (or disqualifying a key) kills every
//!   descendant (`formal/core-v2/Revocation.lean`, `cascade_covers_descendants`).
//! * Unbounded on purpose. A size cap would let a full log refuse a revocation (block it).
//!   Growth is bounded by what holders can sign: a holder can only revoke links of chains
//!   it issued into, and a repeat of an applied revocation appends nothing.
//!
//! The revocation epoch ([`RevocationLog::epoch`]) is the number of records; it only
//! grows. No I/O here: `dos_kernel::RevocationRegistry` adds the lock, persistence and
//! audit entries.

use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use dos_core::canon::{self, Value};
use dos_core::store::{KeyStore, RevocationSource, StoreError};

use crate::attest::{Attestors, Determination, SignedDisqualification};
use crate::cap::{SignedCapability, chain_from_value};
use crate::error::AuthorityError;
use crate::revocation::SignedRevocation;

/// One appended record.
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
}

impl Record {
    pub fn kind(&self) -> &'static str {
        match self {
            Record::Holder { .. } => "holder",
            Record::Anchor { .. } => "anchor",
            Record::Attested { .. } => "attested",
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
        }))
    }

    pub fn to_jcs(&self) -> Result<Vec<u8>, AuthorityError> {
        canon::to_jcs(&self.to_value()?).map_err(|_| AuthorityError::BadValue)
    }

    /// Strict decode (shape only; trust is the caller's: see [`RevocationLog::replay`]).
    pub fn parse(bytes: &[u8]) -> Result<Record, AuthorityError> {
        let v = canon::parse_strict(bytes).map_err(|_| AuthorityError::BadEncoding)?;
        let Value::Object(m) = &v else {
            return Err(AuthorityError::BadShape);
        };
        let get = |name: &str| {
            m.iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v)
                .ok_or(AuthorityError::BadShape)
        };
        let Value::String(kind) = get("kind")? else {
            return Err(AuthorityError::BadShape);
        };
        let expect = |n: usize| {
            if m.len() == n {
                Ok(())
            } else {
                Err(AuthorityError::BadShape)
            }
        };
        let rec = match kind.as_str() {
            "holder" => {
                expect(3)?;
                let notice = SignedRevocation::from_value(get("notice")?)?;
                let chain = chain_from_value(get("chain")?)?;
                if chain.last().map(SignedCapability::id) != Some(&notice.notice().target) {
                    return Err(AuthorityError::TargetNotInChain);
                }
                Record::Holder { notice, chain }
            }
            "anchor" => {
                expect(2)?;
                Record::Anchor {
                    notice: SignedRevocation::from_value(get("notice")?)?,
                }
            }
            "attested" => {
                expect(2)?;
                Record::Attested {
                    determination: SignedDisqualification::from_value(get("notice")?)?,
                }
            }
            _ => return Err(AuthorityError::BadValue),
        };
        // The stored bytes are canonical: a record re-encodes to exactly what was read.
        if rec.to_jcs()? != bytes {
            return Err(AuthorityError::BadEncoding);
        }
        Ok(rec)
    }
}

/// What an accepted record changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Accepted {
    /// Appended; the new revocation epoch.
    Appended(u64),
    /// Valid, but already in effect (the same id already revoked, the key already in the
    /// requested state): nothing appended; the current epoch.
    AlreadyInEffect(u64),
}

/// The revocation state.
#[derive(Clone, Debug, Default)]
pub struct RevocationLog {
    records: Vec<Record>,
    revoked: BTreeSet<String>,
    disqualified: BTreeSet<String>,
}

impl RevocationLog {
    pub fn new() -> RevocationLog {
        RevocationLog::default()
    }

    /// The revocation epoch: the number of records. Never decreases.
    pub fn epoch(&self) -> u64 {
        u64::try_from(self.records.len()).unwrap_or(u64::MAX)
    }

    pub fn records(&self) -> &[Record] {
        &self.records
    }

    pub fn is_revoked(&self, id_hex: &str) -> bool {
        self.revoked.contains(id_hex)
    }

    pub fn is_disqualified(&self, kid_hex: &str) -> bool {
        self.disqualified.contains(kid_hex)
    }

    /// Effect of `rec` on the state; true if it changed anything.
    fn effect(&mut self, rec: &Record) -> bool {
        match rec {
            Record::Holder { notice, .. } | Record::Anchor { notice } => {
                self.revoked.insert(notice.notice().target.to_hex())
            }
            Record::Attested { determination } => {
                let n = determination.notice();
                let kid = n.subject.to_hex();
                match n.determination {
                    Determination::Disqualify => self.disqualified.insert(kid),
                    Determination::Reinstate => self.disqualified.remove(&kid),
                }
            }
        }
    }

    fn append(&mut self, rec: Record) -> Accepted {
        if self.effect(&rec) {
            self.records.push(rec);
            Accepted::Appended(self.epoch())
        } else {
            Accepted::AlreadyInEffect(self.epoch())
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
        Ok(self.append(Record::Holder {
            notice,
            chain: prefix,
        }))
    }

    /// A root-anchor revocation by id (no chain needed).
    pub fn revoke_anchor<K: KeyStore + ?Sized>(
        &mut self,
        notice: SignedRevocation,
        keys: &K,
        now_unix_ms: i64,
    ) -> Result<Accepted, AuthorityError> {
        notice.verify(keys, now_unix_ms)?;
        Ok(self.append(Record::Anchor { notice }))
    }

    /// A k-of-n attested disqualification or reinstatement.
    pub fn attest(
        &mut self,
        determination: SignedDisqualification,
        attestors: &Attestors,
    ) -> Result<Accepted, AuthorityError> {
        determination.verify(attestors)?;
        Ok(self.append(Record::Attested { determination }))
    }

    /// Re-applies a stored record after a restart. Revocations and disqualifications are
    /// applied without re-checking trust (they can only refuse more; an anchor rotated
    /// since must not resurrect what it revoked). A reinstatement is re-verified against
    /// `attestors`, because it is the one record that can lift a refusal: if it no longer
    /// verifies, replay refuses (the caller fails closed).
    pub fn replay(
        &mut self,
        rec: Record,
        attestors: Option<&Attestors>,
    ) -> Result<u64, AuthorityError> {
        if let Record::Attested { determination } = &rec
            && determination.notice().determination == Determination::Reinstate
        {
            let a = attestors.ok_or(AuthorityError::AttestationInsufficient)?;
            determination.verify(a)?;
        }
        match self.append(rec) {
            Accepted::Appended(e) => Ok(e),
            // A stored log never holds a record without effect: the file was altered.
            Accepted::AlreadyInEffect(_) => Err(AuthorityError::BadValue),
        }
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
