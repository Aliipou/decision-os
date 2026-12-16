//! Owner-installed, owner-revocable policy (workstream D, `design/nosuper.md`, J4-26).
//!
//! The policy that restricts agents acts on the owner's behalf only. A [`PolicyRegistry`]
//! belongs to one owner key, fixed when the owner sets it up. A policy becomes active only
//! with an install record signed by that key and naming the SHA-256 of the exact policy
//! text; the owner removes it with a revoke record. Records carry a strictly increasing
//! `seq`, so an old install cannot be replayed after a revoke (rollback). A record signed by
//! any other key (operator, gateway admin, model vendor, a state) is refused: nobody but the
//! owner can push, replace or remove the owner's policy, and there is no freeze operation at
//! all (an owner's own assets cannot be frozen through this path).
//!
//! Wire: JCS `{"type":"policy-install/v1"|"policy-revoke/v1","owner","policy_sha256","seq",
//! "issued_at_ms"}` signed in domain `consent` (installing a policy is the owner's standing
//! instruction to its agents; the `type` member separates it from consent records).

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use dos_core::canon::{Number, Value, parse_strict, to_jcs};
use dos_core::sign::{Domain, Kid, Signature, VerifyingKey, hex_encode};
use sha2::{Digest, Sha256};

use crate::policy::{GatewayPolicy, parse_policy};

pub const INSTALL_TYPE: &str = "policy-install/v1";
pub const REVOKE_TYPE: &str = "policy-revoke/v1";
pub const MAX_RECORD_BYTES: usize = 2048;
const MAX_SAFE: f64 = 9_007_199_254_740_991.0;
const FIELDS: [&str; 5] = ["type", "owner", "policy_sha256", "seq", "issued_at_ms"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstallError {
    TooLarge,
    Malformed,
    WrongType,
    BadSignature,
    /// Signed by a key that is not the registry's owner.
    NotOwner,
    /// `seq` not above every record already applied (replay or rollback).
    StaleSeq,
    /// The policy text does not hash to the signed digest.
    DigestMismatch,
    /// The revoke names a policy that is not the installed one.
    NotInstalled,
    /// The owner key is not a usable key.
    BadOwnerKey,
    /// The policy text does not parse.
    BadPolicy(String),
}

impl InstallError {
    pub fn code(&self) -> &'static str {
        match self {
            InstallError::TooLarge => "record_too_large",
            InstallError::Malformed => "record_malformed",
            InstallError::WrongType => "record_wrong_type",
            InstallError::BadSignature => "record_bad_signature",
            InstallError::NotOwner => "not_owner",
            InstallError::StaleSeq => "stale_seq",
            InstallError::DigestMismatch => "digest_mismatch",
            InstallError::NotInstalled => "not_installed",
            InstallError::BadOwnerKey => "bad_owner_key",
            InstallError::BadPolicy(_) => "bad_policy",
        }
    }
}

/// SHA-256 of the policy text, lowercase hex.
pub fn policy_digest(text: &str) -> String {
    hex_encode(&Sha256::digest(text.as_bytes()))
}

/// The bytes the owner signs (for the owner's tooling and tests).
pub fn record_bytes(
    kind: &str,
    owner_kid_hex: &str,
    digest: &str,
    seq: u64,
    issued_at_ms: i64,
) -> Option<Vec<u8>> {
    let n = |x: f64| Number::new(x).ok().map(Value::Number);
    let v = Value::Object(alloc::vec![
        ("type".to_string(), Value::String(kind.to_string())),
        (
            "owner".to_string(),
            Value::String(owner_kid_hex.to_string())
        ),
        (
            "policy_sha256".to_string(),
            Value::String(digest.to_string())
        ),
        ("seq".to_string(), n(seq as f64)?),
        ("issued_at_ms".to_string(), n(issued_at_ms as f64)?),
    ]);
    to_jcs(&v).ok()
}

struct Record {
    kind: String,
    digest: String,
    seq: u64,
}

/// One owner's policy slot.
pub struct PolicyRegistry {
    owner: VerifyingKey,
    owner_kid: Kid,
    last_seq: Option<u64>,
    installed: Option<(String, GatewayPolicy)>,
}

impl PolicyRegistry {
    /// A registry owned by `owner_key`. Nothing is installed.
    pub fn for_owner(owner_key: &[u8; 32]) -> Result<PolicyRegistry, InstallError> {
        let owner = VerifyingKey::from_bytes(owner_key).map_err(|_| InstallError::BadOwnerKey)?;
        if owner.is_conformance_test_key() {
            return Err(InstallError::BadOwnerKey);
        }
        Ok(PolicyRegistry {
            owner_kid: owner.kid(),
            owner,
            last_seq: None,
            installed: None,
        })
    }

    pub fn owner_kid_hex(&self) -> String {
        self.owner_kid.to_hex()
    }

    /// The active policy and its digest, if the owner installed one and has not revoked it.
    pub fn active(&self) -> Option<(&str, &GatewayPolicy)> {
        self.installed.as_ref().map(|(d, p)| (d.as_str(), p))
    }

    fn verify(&self, bytes: &[u8], sig_hex: &str) -> Result<Record, InstallError> {
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(InstallError::TooLarge);
        }
        let v = parse_strict(bytes).map_err(|_| InstallError::Malformed)?;
        let Value::Object(m) = &v else {
            return Err(InstallError::Malformed);
        };
        if m.len() != FIELDS.len() || !m.iter().all(|(k, _)| FIELDS.contains(&k.as_str())) {
            return Err(InstallError::Malformed);
        }
        let st = |k: &str| match m.iter().find(|(n, _)| n == k) {
            Some((_, Value::String(s))) => Ok(s.clone()),
            _ => Err(InstallError::Malformed),
        };
        let num = |k: &str| match m.iter().find(|(n, _)| n == k) {
            Some((_, Value::Number(n)))
                if n.get() >= 0.0 && n.get().fract() == 0.0 && n.get() <= MAX_SAFE =>
            {
                Ok(n.get() as u64)
            }
            _ => Err(InstallError::Malformed),
        };
        let kind = st("type")?;
        let owner = st("owner")?;
        let digest = st("policy_sha256")?;
        let seq = num("seq")?;
        num("issued_at_ms")?;
        // Only the owner's key: the record must name it and be signed by it.
        let kid = Kid::from_hex(&owner).map_err(|_| InstallError::Malformed)?;
        if kid != self.owner_kid {
            return Err(InstallError::NotOwner);
        }
        let sig = Signature::from_hex(sig_hex).map_err(|_| InstallError::BadSignature)?;
        let jcs = to_jcs(&v).map_err(|_| InstallError::Malformed)?;
        self.owner
            .verify_with_kid(Domain::Consent, &jcs, &sig, &self.owner_kid)
            .map_err(|_| InstallError::BadSignature)?;
        if self.last_seq.is_some_and(|l| seq <= l) {
            return Err(InstallError::StaleSeq);
        }
        Ok(Record { kind, digest, seq })
    }

    /// Installs `policy_text` under an owner-signed install record. Replaces the previous
    /// policy only if every check passes; on any error nothing changes.
    pub fn install(
        &mut self,
        record: &[u8],
        sig_hex: &str,
        policy_text: &str,
    ) -> Result<(), InstallError> {
        let r = self.verify(record, sig_hex)?;
        if r.kind != INSTALL_TYPE {
            return Err(InstallError::WrongType);
        }
        if policy_digest(policy_text) != r.digest {
            return Err(InstallError::DigestMismatch);
        }
        let p = parse_policy(policy_text, "owner-installed")
            .map_err(|e| InstallError::BadPolicy(e.0))?;
        self.last_seq = Some(r.seq);
        self.installed = Some((r.digest, p));
        Ok(())
    }

    /// Removes the installed policy under an owner-signed revoke record naming it.
    pub fn revoke(&mut self, record: &[u8], sig_hex: &str) -> Result<(), InstallError> {
        let r = self.verify(record, sig_hex)?;
        if r.kind != REVOKE_TYPE {
            return Err(InstallError::WrongType);
        }
        if self.installed.as_ref().map(|(d, _)| d) != Some(&r.digest) {
            return Err(InstallError::NotInstalled);
        }
        self.last_seq = Some(r.seq);
        self.installed = None;
        Ok(())
    }
}
