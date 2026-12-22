//! Store contracts used by the enforcement point. No I/O here: implementations live
//! in `dos-store` and `dos-audit`. Every method returns a `Result`; an error means
//! "could not establish the fact", and the PEP treats it as a refusal (fail closed).
//!
//! Time is always a parameter (`now_unix_ms`), never read from a clock in the core.

use alloc::string::String;

/// Why a store could not answer. The PEP refuses on every variant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// The backing store is missing, locked past its timeout, full, read-only or corrupt.
    Unavailable,
    /// The input is outside the store's contract (empty or oversized id, bad length).
    InvalidInput,
}

impl StoreError {
    /// Stable code used in audit reasons and conformance vectors.
    pub fn code(&self) -> &'static str {
        match self {
            StoreError::Unavailable => "store_unavailable",
            StoreError::InvalidInput => "store_invalid_input",
        }
    }
}

/// Outcome of trying to spend a one-time token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Spend {
    /// This call spent the token. Exactly one call ever returns this for a token id,
    /// across threads, processes, restarts and every instance sharing the store.
    First,
    /// The token was already spent (a replay).
    AlreadySpent,
}

/// Durable, atomic, one-time spend of token ids (U-ONCE).
///
/// `expires_at_unix_ms` lets a store drop records after expiry, because an expired
/// token is refused by the PEP before it reaches the store; a store must never drop a
/// record before that time.
pub trait SpentStore {
    fn try_spend(&self, token_id: &str, expires_at_unix_ms: i64) -> Result<Spend, StoreError>;
}

/// Receipt for an appended audit entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditReceipt {
    /// Position of the entry in the chain, from 0.
    pub seq: u64,
    /// Lowercase hex SHA-256 of the entry, chained to the previous one.
    pub entry_hash: String,
}

/// Append-only, hash-chained audit log (U-AUDIT, U-CHAIN-LOG). `append` returns only
/// after the entry is durable. An error means the entry may not be durable: the PEP
/// must not run the effect.
pub trait AuditSink {
    /// `entry_jcs` is the JCS bytes of the entry without `seq`, `prev_hash` and
    /// `entry_hash`; the sink assigns those under its lock.
    fn append(&self, entry_jcs: &[u8]) -> Result<AuditReceipt, StoreError>;
}

/// Trusted verifying keys by key id (U-SIG). Unknown kid means not trusted.
pub trait KeyStore {
    /// The 32-byte Ed25519 public key for `kid`, or `None` if it is not trusted at
    /// `now_unix_ms` (unknown, revoked or outside its validity window).
    fn verifying_key(&self, kid: &str, now_unix_ms: i64) -> Result<Option<[u8; 32]>, StoreError>;
}

/// Authoritative revocation state (U-REVOKE, U-EPOCH). Never taken from the request.
pub trait RevocationSource {
    /// True if any of `capability_ids` (kernel-computed ids) is revoked at `now_unix_ms`.
    fn any_revoked(&self, capability_ids: &[String], now_unix_ms: i64) -> Result<bool, StoreError>;
    /// The minimum acceptable epoch for capabilities rooted at `root_kid`.
    fn min_epoch(&self, root_kid: &str) -> Result<u64, StoreError>;

    /// True if any of `principal_kids` (issuer and subject key ids of a chain) is
    /// disqualified at `now_unix_ms` (cascade: every capability issued by, or held by, a
    /// disqualified key is dead, and so is every descendant, because a descendant's chain
    /// contains that link).
    ///
    /// Default (a source with no disqualification feed): it can only answer for the empty
    /// list. Asked about any key it refuses (`Unavailable`), so a caller that needs the
    /// answer fails closed instead of reading "not disqualified" from a source that cannot
    /// know.
    fn any_disqualified(
        &self,
        principal_kids: &[String],
        _now_unix_ms: i64,
    ) -> Result<bool, StoreError> {
        if principal_kids.is_empty() {
            Ok(false)
        } else {
            Err(StoreError::Unavailable)
        }
    }

    /// The revocation epoch: a counter that increases with every accepted revocation or
    /// disqualification record and never decreases. The PEP reads it before its
    /// revocation check and again after the one-time spend; if it moved, it checks again
    /// before releasing the effect (no time-of-check to time-of-use window).
    ///
    /// Default `Ok(0)`: correct only for a source whose state cannot change while a call
    /// is in flight (a fixed list). Every live source (`dos_kernel::RevocationRegistry`)
    /// overrides it. Making it required is owner item E-A1 in `ESCALATION.md`.
    fn revocation_epoch(&self) -> Result<u64, StoreError> {
        Ok(0)
    }
}

/// A shared reference answers as the source it points to (every method forwarded, so a
/// live source's epoch and disqualification feed are never replaced by the defaults).
impl<T: RevocationSource + ?Sized> RevocationSource for &T {
    fn any_revoked(&self, capability_ids: &[String], now_unix_ms: i64) -> Result<bool, StoreError> {
        (**self).any_revoked(capability_ids, now_unix_ms)
    }
    fn min_epoch(&self, root_kid: &str) -> Result<u64, StoreError> {
        (**self).min_epoch(root_kid)
    }
    fn any_disqualified(
        &self,
        principal_kids: &[String],
        now_unix_ms: i64,
    ) -> Result<bool, StoreError> {
        (**self).any_disqualified(principal_kids, now_unix_ms)
    }
    fn revocation_epoch(&self) -> Result<u64, StoreError> {
        (**self).revocation_epoch()
    }
}

impl<T: RevocationFreshness + ?Sized> RevocationFreshness for &T {
    fn synced_at_ms(&self) -> Result<i64, StoreError> {
        (**self).synced_at_ms()
    }
}

/// A revocation source fed from elsewhere (a replica of the holder-facing registry).
pub trait RevocationFreshness {
    /// The time (ms) at which this copy last held the authoritative state.
    fn synced_at_ms(&self) -> Result<i64, StoreError>;
}

/// Fail closed on stale revocation state: wraps a replica and refuses (`Unavailable`) any
/// question asked at a time more than `max_staleness_ms` after the replica's last sync.
/// A sync time in the future of `now` (the reader's clock runs behind) is accepted: the
/// state is at least as fresh as `now` needs.
///
/// Bound: a revocation committed upstream at `t` reaches every decision made through this
/// wrapper at `now >= t + max_staleness_ms` (the replica either synced after `t`, so it
/// holds the record, or is refused as stale). `formal/core-v2/Revocation.lean`,
/// `revoked_no_allow_after_bound`.
pub struct StalenessBound<R> {
    inner: R,
    max_staleness_ms: i64,
}

impl<R> StalenessBound<R> {
    /// `max_staleness_ms` below 0 is clamped to 0 (every read must be current).
    pub fn new(inner: R, max_staleness_ms: i64) -> StalenessBound<R> {
        StalenessBound {
            inner,
            max_staleness_ms: max_staleness_ms.max(0),
        }
    }

    pub fn inner(&self) -> &R {
        &self.inner
    }

    pub fn max_staleness_ms(&self) -> i64 {
        self.max_staleness_ms
    }
}

/// True when state synced at `synced` may answer a question asked at `now`.
pub fn fresh_enough(synced: i64, now: i64, max_staleness_ms: i64) -> bool {
    match now.checked_sub(synced) {
        Some(age) => age <= max_staleness_ms,
        None => false,
    }
}

impl<R: RevocationSource + RevocationFreshness> StalenessBound<R> {
    fn fresh(&self, now: i64) -> Result<(), StoreError> {
        let synced = self.inner.synced_at_ms()?;
        if fresh_enough(synced, now, self.max_staleness_ms) {
            Ok(())
        } else {
            Err(StoreError::Unavailable)
        }
    }
}

impl<R: RevocationSource + RevocationFreshness> RevocationSource for StalenessBound<R> {
    fn any_revoked(&self, capability_ids: &[String], now_unix_ms: i64) -> Result<bool, StoreError> {
        self.fresh(now_unix_ms)?;
        self.inner.any_revoked(capability_ids, now_unix_ms)
    }
    fn min_epoch(&self, root_kid: &str) -> Result<u64, StoreError> {
        self.inner.min_epoch(root_kid)
    }
    fn any_disqualified(
        &self,
        principal_kids: &[String],
        now_unix_ms: i64,
    ) -> Result<bool, StoreError> {
        self.fresh(now_unix_ms)?;
        self.inner.any_disqualified(principal_kids, now_unix_ms)
    }
    fn revocation_epoch(&self) -> Result<u64, StoreError> {
        self.inner.revocation_epoch()
    }
}
