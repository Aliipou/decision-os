//! Signed statements about the log (domain `audit-claim`): signed tree heads, incident
//! openings and closures by the victim, redactions by the payload owner.
//!
//! A claim is a JCS object whose first-class `kind` member says what it is; the signature is
//! over the JCS bytes in the `AuditClaim` domain, so a claim of one kind never verifies as
//! another kind or as a log entry (`AuditHead`) or a decision.

use dos_core::canon::{self, Value};
use dos_core::sign::{Domain, Kid, Signature, SigningKey, VerifyingKey};
use dos_core::store::KeyStore;

/// Why a claim did not verify.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimError {
    /// The signer's key id is not trusted at the given time (unknown, revoked, expired).
    UnknownKey,
    /// The key store could not answer.
    KeyStoreUnavailable,
    /// The signature, key id or claim bytes are malformed, or the signature does not verify.
    BadSignature,
}

pub(crate) fn s(v: &str) -> Value {
    Value::String(v.to_owned())
}

pub(crate) fn claim_bytes(members: &[(&str, Value)]) -> Result<Vec<u8>, ClaimError> {
    let obj = Value::Object(
        members
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.clone()))
            .collect(),
    );
    canon::to_jcs(&obj).map_err(|_| ClaimError::BadSignature)
}

/// Signs the claim; returns the signature as lowercase hex.
pub(crate) fn sign_claim(key: &SigningKey, members: &[(&str, Value)]) -> Result<String, ClaimError> {
    let bytes = claim_bytes(members)?;
    Ok(key.sign(Domain::AuditClaim, &bytes).to_hex())
}

/// Verifies `sig_hex` over the claim with the key `kid_hex` resolves to in `keys` at `now`.
pub(crate) fn verify_claim(
    keys: &dyn KeyStore,
    now_unix_ms: i64,
    kid_hex: &str,
    members: &[(&str, Value)],
    sig_hex: &str,
) -> Result<(), ClaimError> {
    let key = keys
        .verifying_key(kid_hex, now_unix_ms)
        .map_err(|_| ClaimError::KeyStoreUnavailable)?
        .ok_or(ClaimError::UnknownKey)?;
    let key = VerifyingKey::from_bytes(&key).map_err(|_| ClaimError::BadSignature)?;
    let kid = Kid::from_hex(kid_hex).map_err(|_| ClaimError::BadSignature)?;
    let sig = Signature::from_hex(sig_hex).map_err(|_| ClaimError::BadSignature)?;
    let bytes = claim_bytes(members)?;
    key.verify_with_kid(Domain::AuditClaim, &bytes, &sig, &kid)
        .map_err(|_| ClaimError::BadSignature)
}
