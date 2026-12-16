//! k-of-n attested disqualification of a principal key (J7-14, E37).
//!
//! Whether an issuer violated a core right is decided outside the kernel, by `k` of `n`
//! independent attestors configured by the owner (E37). The kernel only enforces the
//! recorded determination: every chain with the disqualified key as an issuer or subject
//! is refused, so every capability it issued and every descendant of those dies
//! (cascade). The determination is reversible by the same threshold (`Reinstate`, E37);
//! a reinstatement never revives a capability a holder revoked (holder revocations are
//! permanent, `RevocationLog`). No operator, delegate or single attestor can do either.
//!
//! Body (domain `revocation`, disjoint member set from a revocation notice):
//! `{"v":1,"type":"disqualify"|"reinstate","subject":<kid>,"evidence":<64 hex>,"at_ms":<int>}`.
//! Signed: `{"notice": <body>, "sigs": [{"by": <kid>, "sig": <hex>}, ...]}` (at most
//! [`MAX_ATTESTORS`] signatures, each by a distinct configured attestor, all valid).

use alloc::string::ToString;
use alloc::vec::Vec;

use dos_core::canon::{self, Value};
use dos_core::sign::{Domain, Kid, SignError, Signature, SigningKey, VerifyingKey};

use crate::cap::{CapId, MAX_SAFE_INTEGER, VERSION, as_str, as_uint, uint_value};
use crate::error::AuthorityError;

/// Most attestors in a set (and signatures on one notice).
pub const MAX_ATTESTORS: usize = 32;
/// Smallest threshold: one attestor alone never decides (E37 "k-of-n independent").
pub const MIN_THRESHOLD: usize = 2;
/// Largest accepted encoding of a signed determination.
pub const MAX_ATTESTED_BYTES: usize = 16 * 1024;

/// What the determination does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Determination {
    Disqualify,
    Reinstate,
}

impl Determination {
    fn as_str(self) -> &'static str {
        match self {
            Determination::Disqualify => "disqualify",
            Determination::Reinstate => "reinstate",
        }
    }
}

/// The owner-configured attestor set and threshold.
#[derive(Clone, Debug)]
pub struct Attestors {
    keys: Vec<VerifyingKey>,
    threshold: usize,
}

impl Attestors {
    /// Refuses (`AttestationInsufficient`) a set with repeated keys, more than
    /// [`MAX_ATTESTORS`] keys, a threshold below [`MIN_THRESHOLD`] or above the set size.
    pub fn new(keys: Vec<VerifyingKey>, threshold: usize) -> Result<Attestors, AuthorityError> {
        if keys.len() > MAX_ATTESTORS || threshold < MIN_THRESHOLD || threshold > keys.len() {
            return Err(AuthorityError::AttestationInsufficient);
        }
        for (i, a) in keys.iter().enumerate() {
            if keys
                .iter()
                .skip(i.saturating_add(1))
                .any(|b| b.kid() == a.kid())
            {
                return Err(AuthorityError::AttestationInsufficient);
            }
        }
        Ok(Attestors { keys, threshold })
    }

    pub fn threshold(&self) -> usize {
        self.threshold
    }

    fn key(&self, kid: &Kid) -> Option<&VerifyingKey> {
        self.keys.iter().find(|k| &k.kid() == kid)
    }
}

/// The determination body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisqualificationNotice {
    pub determination: Determination,
    /// The principal key id the determination is about.
    pub subject: Kid,
    /// SHA-256 of the evidence the attestors relied on (the evidence stays outside).
    pub evidence: [u8; 32],
    pub at_ms: i64,
}

impl DisqualificationNotice {
    fn to_value(&self) -> Result<Value, AuthorityError> {
        let at = u64::try_from(self.at_ms).map_err(|_| AuthorityError::BadValue)?;
        if at > MAX_SAFE_INTEGER {
            return Err(AuthorityError::BadValue);
        }
        Ok(Value::Object(alloc::vec![
            ("v".to_string(), uint_value(VERSION)?),
            (
                "type".to_string(),
                Value::String(self.determination.as_str().to_string())
            ),
            ("subject".to_string(), Value::String(self.subject.to_hex())),
            (
                "evidence".to_string(),
                Value::String(CapId(self.evidence).to_hex())
            ),
            ("at_ms".to_string(), uint_value(at)?),
        ]))
    }

    fn from_value(v: &Value) -> Result<DisqualificationNotice, AuthorityError> {
        let Value::Object(m) = v else {
            return Err(AuthorityError::BadShape);
        };
        let known = ["v", "type", "subject", "evidence", "at_ms"];
        if m.len() != known.len() || m.iter().any(|(k, _)| !known.contains(&k.as_str())) {
            return Err(AuthorityError::BadShape);
        }
        let get = |name: &str| {
            m.iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v)
                .ok_or(AuthorityError::BadShape)
        };
        if as_uint(get("v")?).map_err(|_| AuthorityError::BadVersion)? != VERSION {
            return Err(AuthorityError::BadVersion);
        }
        let determination = match as_str(get("type")?)? {
            "disqualify" => Determination::Disqualify,
            "reinstate" => Determination::Reinstate,
            _ => return Err(AuthorityError::BadValue),
        };
        let subject =
            Kid::from_hex(as_str(get("subject")?)?).map_err(|_| AuthorityError::BadValue)?;
        let evidence = CapId::from_hex(as_str(get("evidence")?)?)?.0;
        let at = as_uint(get("at_ms")?)?;
        if at > MAX_SAFE_INTEGER {
            return Err(AuthorityError::BadValue);
        }
        let at_ms = i64::try_from(at).map_err(|_| AuthorityError::BadValue)?;
        Ok(DisqualificationNotice {
            determination,
            subject,
            evidence,
            at_ms,
        })
    }
}

/// A determination with its attestor signatures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedDisqualification {
    notice: DisqualificationNotice,
    body_jcs: Vec<u8>,
    sigs: Vec<(Kid, Signature)>,
}

impl SignedDisqualification {
    /// The determination signed by every key in `signers`, in order.
    pub fn issue(
        notice: DisqualificationNotice,
        signers: &[&SigningKey],
    ) -> Result<SignedDisqualification, AuthorityError> {
        if signers.len() > MAX_ATTESTORS {
            return Err(AuthorityError::TooLarge);
        }
        let body_jcs = canon::to_jcs(&notice.to_value()?).map_err(|_| AuthorityError::BadValue)?;
        let sigs = signers
            .iter()
            .map(|k| (k.kid(), k.sign(Domain::Revocation, &body_jcs)))
            .collect();
        Ok(SignedDisqualification {
            notice,
            body_jcs,
            sigs,
        })
    }

    pub fn notice(&self) -> &DisqualificationNotice {
        &self.notice
    }

    pub fn to_value(&self) -> Result<Value, AuthorityError> {
        let sigs = self
            .sigs
            .iter()
            .map(|(kid, sig)| {
                Value::Object(alloc::vec![
                    ("by".to_string(), Value::String(kid.to_hex())),
                    ("sig".to_string(), Value::String(sig.to_hex())),
                ])
            })
            .collect();
        Ok(Value::Object(alloc::vec![
            ("notice".to_string(), self.notice.to_value()?),
            ("sigs".to_string(), Value::Array(sigs)),
        ]))
    }

    pub fn to_jcs(&self) -> Result<Vec<u8>, AuthorityError> {
        canon::to_jcs(&self.to_value()?).map_err(|_| AuthorityError::BadValue)
    }

    pub fn from_value(v: &Value) -> Result<SignedDisqualification, AuthorityError> {
        let Value::Object(m) = v else {
            return Err(AuthorityError::BadShape);
        };
        if m.len() != 2 || m.iter().any(|(k, _)| k != "notice" && k != "sigs") {
            return Err(AuthorityError::BadShape);
        }
        let get = |name: &str| {
            m.iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v)
                .ok_or(AuthorityError::BadShape)
        };
        let raw = get("notice")?;
        let notice = DisqualificationNotice::from_value(raw)?;
        let body_jcs = canon::to_jcs(&notice.to_value()?).map_err(|_| AuthorityError::BadValue)?;
        if canon::to_jcs(raw).map_err(|_| AuthorityError::BadEncoding)? != body_jcs {
            return Err(AuthorityError::BadValue);
        }
        let Value::Array(items) = get("sigs")? else {
            return Err(AuthorityError::BadShape);
        };
        if items.len() > MAX_ATTESTORS {
            return Err(AuthorityError::TooLarge);
        }
        let mut sigs = Vec::with_capacity(items.len());
        for it in items {
            let Value::Object(s) = it else {
                return Err(AuthorityError::BadShape);
            };
            if s.len() != 2 || s.iter().any(|(k, _)| k != "by" && k != "sig") {
                return Err(AuthorityError::BadShape);
            }
            let field = |name: &str| {
                s.iter()
                    .find(|(k, _)| k == name)
                    .map(|(_, v)| v)
                    .ok_or(AuthorityError::BadShape)
            };
            let kid = Kid::from_hex(as_str(field("by")?)?).map_err(|_| AuthorityError::BadValue)?;
            let sig = Signature::from_hex(as_str(field("sig")?)?)
                .map_err(|_| AuthorityError::BadSignature)?;
            sigs.push((kid, sig));
        }
        Ok(SignedDisqualification {
            notice,
            body_jcs,
            sigs,
        })
    }

    /// Strict decode; verification is [`SignedDisqualification::verify`].
    pub fn parse(bytes: &[u8]) -> Result<SignedDisqualification, AuthorityError> {
        if bytes.len() > MAX_ATTESTED_BYTES {
            return Err(AuthorityError::TooLarge);
        }
        let v = canon::parse_strict(bytes).map_err(|_| AuthorityError::BadEncoding)?;
        SignedDisqualification::from_value(&v)
    }

    /// Every signature must be by a distinct configured attestor and verify strictly, and
    /// there must be at least `threshold` of them. Any bad, unknown or repeated signature
    /// refuses the whole determination.
    pub fn verify(&self, attestors: &Attestors) -> Result<&DisqualificationNotice, AuthorityError> {
        for (i, (kid, sig)) in self.sigs.iter().enumerate() {
            if self
                .sigs
                .iter()
                .skip(i.saturating_add(1))
                .any(|(k, _)| k == kid)
            {
                return Err(AuthorityError::AttestationInsufficient);
            }
            let key = attestors
                .key(kid)
                .ok_or(AuthorityError::AttestationInsufficient)?;
            key.verify_with_kid(Domain::Revocation, &self.body_jcs, sig, kid)
                .map_err(|e| match e {
                    SignError::KidMismatch => AuthorityError::KidMismatch,
                    _ => AuthorityError::BadSignature,
                })?;
        }
        if self.sigs.len() < attestors.threshold {
            return Err(AuthorityError::AttestationInsufficient);
        }
        Ok(&self.notice)
    }
}
