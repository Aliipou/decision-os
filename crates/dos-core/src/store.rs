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

    /// The store's durable high-water mark: the highest time it has accepted (from a
    /// spend's `now` or a purge). `None` if it has none yet. The PEP never checks a
    /// request against an earlier time (U-EXPIRY across restarts, RT-4). An unreadable
    /// mark is an error (fail closed).
    ///
    /// The default has no durable mark; durable stores must override it together with
    /// [`SpentStore::try_spend_at`] (design/pep-durable-clock.md).
    fn high_water(&self) -> Result<Option<i64>, StoreError> {
        Ok(None)
    }

    /// Raise the durable mark to `max(mark, now_unix_ms)` and return it, durably, before
    /// the caller checks anything at that time (so a refused call's time also survives a
    /// restart, F1 round 6). Default: no durable mark (`max(high_water, now)`).
    ///
    /// `now_unix_ms` is unauthenticated here (it runs before the signature check). A
    /// store that knows the host wall clock persists it only up to that clock (dos-store
    /// does), so a forged request cannot leave a durable mark ahead of real time (RV46).
    /// Wrappers must forward this method; the default drops the durable mark.
    fn raise_high_water(&self, now_unix_ms: i64) -> Result<i64, StoreError> {
        Ok(self
            .high_water()?
            .map_or(now_unix_ms, |m| m.max(now_unix_ms)))
    }

    /// The earliest time a caller's `now` may be (the trusted host clock, E-A8), or
    /// `None` for no floor. The PEP raises a lower `now` to it. Default: `None`.
    /// Wrappers must forward this method; the default drops the floor.
    fn time_floor(&self) -> Result<Option<i64>, StoreError> {
        Ok(None)
    }

    /// The latest time the store accepts as a mark (for a durable store: the host wall
    /// clock plus its skew allowance), or `None` for no bound. The PEP refuses a request
    /// `now` above it before that `now` can raise any mark (RV42-1). Default: `None`.
    fn time_ceiling(&self) -> Result<Option<i64>, StoreError> {
        Ok(None)
    }

    /// Spend at time `now_unix_ms`, in one atomic step with the mark: raise the mark to
    /// `max(mark, now)`; if the result is at or after `expires_at_unix_ms` the token is
    /// expired and nothing is created or extended; else spend as [`SpentStore::try_spend`].
    /// A purge must take part in the same atomicity and raise the mark above every
    /// expiry it deletes before deleting it.
    ///
    /// Returns the spend outcome and the mark after the call; the caller must refuse as
    /// expired when that mark is at or after `expires_at_unix_ms`, whatever the outcome.
    fn try_spend_at(
        &self,
        token_id: &str,
        expires_at_unix_ms: i64,
        now_unix_ms: i64,
    ) -> Result<SpendAt, StoreError> {
        let spend = self.try_spend(token_id, expires_at_unix_ms)?;
        Ok(SpendAt {
            spend,
            high_water: now_unix_ms,
        })
    }
}

/// Outcome of [`SpentStore::try_spend_at`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpendAt {
    pub spend: Spend,
    /// The store's high-water mark after the call (at least the `now` passed in).
    pub high_water: i64,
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
}
