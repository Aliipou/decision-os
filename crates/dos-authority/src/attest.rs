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
    /// Signed time of the determination, also its per-subject sequence number: it must be
    /// strictly greater than the last accepted determination for the same subject.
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

/// Signatures of attestors over one body: encoding and the strict k-of-n check shared by
/// determinations and rotations.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Sigs(Vec<(Kid, Signature)>);

impl Sigs {
    fn sign(body_jcs: &[u8], signers: &[&SigningKey]) -> Result<Sigs, AuthorityError> {
        if signers.len() > MAX_ATTESTORS {
            return Err(AuthorityError::TooLarge);
        }
        Ok(Sigs(
            signers
                .iter()
                .map(|k| (k.kid(), k.sign(Domain::Revocation, body_jcs)))
                .collect(),
        ))
    }

    fn to_value(&self) -> Value {
        Value::Array(
            self.0
                .iter()
                .map(|(kid, sig)| {
                    Value::Object(alloc::vec![
                        ("by".to_string(), Value::String(kid.to_hex())),
                        ("sig".to_string(), Value::String(sig.to_hex())),
                    ])
                })
                .collect(),
        )
    }

    fn from_value(v: &Value) -> Result<Sigs, AuthorityError> {
        let Value::Array(items) = v else {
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
            let kid =
                Kid::from_hex(as_str(member(s, "by")?)?).map_err(|_| AuthorityError::BadValue)?;
            let sig = Signature::from_hex(as_str(member(s, "sig")?)?)
                .map_err(|_| AuthorityError::BadSignature)?;
            sigs.push((kid, sig));
        }
        Ok(Sigs(sigs))
    }

    /// Every signature is by a distinct attestor of `attestors` and verifies strictly, and
    /// there are at least `threshold` of them. Any bad, unknown or repeated signature
    /// refuses the whole object.
    fn verify(&self, body_jcs: &[u8], attestors: &Attestors) -> Result<(), AuthorityError> {
        for (i, (kid, sig)) in self.0.iter().enumerate() {
            if self
                .0
                .iter()
                .skip(i.saturating_add(1))
                .any(|(k, _)| k == kid)
            {
                return Err(AuthorityError::AttestationInsufficient);
            }
            let key = attestors
                .key(kid)
                .ok_or(AuthorityError::AttestationInsufficient)?;
            key.verify_with_kid(Domain::Revocation, body_jcs, sig, kid)
                .map_err(|e| match e {
                    SignError::KidMismatch => AuthorityError::KidMismatch,
                    _ => AuthorityError::BadSignature,
                })?;
        }
        if self.0.len() < attestors.threshold {
            return Err(AuthorityError::AttestationInsufficient);
        }
        Ok(())
    }
}

fn member<'a>(
    m: &'a [(alloc::string::String, Value)],
    name: &str,
) -> Result<&'a Value, AuthorityError> {
    m.iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v)
        .ok_or(AuthorityError::BadShape)
}

/// `{"notice": <body>, "sigs": [...]}` split into the canonical body bytes and the sigs.
fn split_signed(v: &Value) -> Result<(&Value, Vec<u8>, Sigs), AuthorityError> {
    let Value::Object(m) = v else {
        return Err(AuthorityError::BadShape);
    };
    if m.len() != 2 || m.iter().any(|(k, _)| k != "notice" && k != "sigs") {
        return Err(AuthorityError::BadShape);
    }
    let raw = member(m, "notice")?;
    let raw_jcs = canon::to_jcs(raw).map_err(|_| AuthorityError::BadEncoding)?;
    Ok((raw, raw_jcs, Sigs::from_value(member(m, "sigs")?)?))
}

/// A determination with its attestor signatures.
///
/// Replay rule (RV-1, RV-2): `at_ms` is the per-subject sequence number of determinations.
/// The log accepts a determination for a subject only if its `at_ms` is strictly greater
/// than that of the last accepted determination for the same subject
/// (`AuthorityError::StaleDetermination` otherwise). An old, validly signed determination
/// replayed later is therefore refused, whatever it would do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedDisqualification {
    notice: DisqualificationNotice,
    body_jcs: Vec<u8>,
    sigs: Sigs,
}

impl SignedDisqualification {
    /// The determination signed by every key in `signers`, in order.
    pub fn issue(
        notice: DisqualificationNotice,
        signers: &[&SigningKey],
    ) -> Result<SignedDisqualification, AuthorityError> {
        let body_jcs = canon::to_jcs(&notice.to_value()?).map_err(|_| AuthorityError::BadValue)?;
        let sigs = Sigs::sign(&body_jcs, signers)?;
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
        Ok(Value::Object(alloc::vec![
            ("notice".to_string(), self.notice.to_value()?),
            ("sigs".to_string(), self.sigs.to_value()),
        ]))
    }

    pub fn to_jcs(&self) -> Result<Vec<u8>, AuthorityError> {
        canon::to_jcs(&self.to_value()?).map_err(|_| AuthorityError::BadValue)
    }

    pub fn from_value(v: &Value) -> Result<SignedDisqualification, AuthorityError> {
        let (raw, raw_jcs, sigs) = split_signed(v)?;
        let notice = DisqualificationNotice::from_value(raw)?;
        let body_jcs = canon::to_jcs(&notice.to_value()?).map_err(|_| AuthorityError::BadValue)?;
        if raw_jcs != body_jcs {
            return Err(AuthorityError::BadValue);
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

    /// k-of-n check against `attestors` (the set valid at this record's position in the
    /// log). The sequence rule is the log's (it needs the subject's history).
    pub fn verify(&self, attestors: &Attestors) -> Result<&DisqualificationNotice, AuthorityError> {
        self.sigs.verify(&self.body_jcs, attestors)?;
        Ok(&self.notice)
    }
}

/// A rotation of the attestor set, signed by `k` of the CURRENT set. `seq` is the number of
/// rotations before it plus one: a rotation is accepted only as the next one, so an old
/// rotation cannot be replayed. The log keeps every rotation, so each determination is
/// verified against the set that was valid at its position (a restart replays the history
/// from the owner-configured genesis set; rotating never locks the registry).
///
/// Body: `{"v":1,"type":"rotate","seq":<int>,"threshold":<int>,"keys":[<hex key>, ...]}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedRotation {
    next: Attestors,
    seq: u64,
    body_jcs: Vec<u8>,
    sigs: Sigs,
}

impl PartialEq for Attestors {
    fn eq(&self, other: &Attestors) -> bool {
        self.threshold == other.threshold
            && self.keys.len() == other.keys.len()
            && self
                .keys
                .iter()
                .zip(other.keys.iter())
                .all(|(a, b)| a.to_bytes() == b.to_bytes())
    }
}
impl Eq for Attestors {}

fn rotation_value(next: &Attestors, seq: u64) -> Result<Value, AuthorityError> {
    let threshold = u64::try_from(next.threshold).map_err(|_| AuthorityError::BadValue)?;
    Ok(Value::Object(alloc::vec![
        ("v".to_string(), uint_value(VERSION)?),
        ("type".to_string(), Value::String("rotate".to_string())),
        ("seq".to_string(), uint_value(seq)?),
        ("threshold".to_string(), uint_value(threshold)?),
        (
            "keys".to_string(),
            Value::Array(
                next.keys
                    .iter()
                    .map(|k| Value::String(k.to_hex()))
                    .collect()
            )
        ),
    ]))
}

impl SignedRotation {
    pub fn issue(
        next: Attestors,
        seq: u64,
        signers: &[&SigningKey],
    ) -> Result<SignedRotation, AuthorityError> {
        let body_jcs =
            canon::to_jcs(&rotation_value(&next, seq)?).map_err(|_| AuthorityError::BadValue)?;
        let sigs = Sigs::sign(&body_jcs, signers)?;
        Ok(SignedRotation {
            next,
            seq,
            body_jcs,
            sigs,
        })
    }

    pub fn next(&self) -> &Attestors {
        &self.next
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn to_value(&self) -> Result<Value, AuthorityError> {
        Ok(Value::Object(alloc::vec![
            ("notice".to_string(), rotation_value(&self.next, self.seq)?),
            ("sigs".to_string(), self.sigs.to_value()),
        ]))
    }

    pub fn from_value(v: &Value) -> Result<SignedRotation, AuthorityError> {
        let (raw, raw_jcs, sigs) = split_signed(v)?;
        let Value::Object(m) = raw else {
            return Err(AuthorityError::BadShape);
        };
        let known = ["v", "type", "seq", "threshold", "keys"];
        if m.len() != known.len() || m.iter().any(|(k, _)| !known.contains(&k.as_str())) {
            return Err(AuthorityError::BadShape);
        }
        if as_uint(member(m, "v")?).map_err(|_| AuthorityError::BadVersion)? != VERSION {
            return Err(AuthorityError::BadVersion);
        }
        if as_str(member(m, "type")?)? != "rotate" {
            return Err(AuthorityError::BadValue);
        }
        let seq = as_uint(member(m, "seq")?)?;
        let threshold = usize::try_from(as_uint(member(m, "threshold")?)?)
            .map_err(|_| AuthorityError::BadValue)?;
        let Value::Array(items) = member(m, "keys")? else {
            return Err(AuthorityError::BadShape);
        };
        if items.len() > MAX_ATTESTORS {
            return Err(AuthorityError::TooLarge);
        }
        let keys = items
            .iter()
            .map(|k| VerifyingKey::from_hex(as_str(k)?).map_err(|_| AuthorityError::BadIssuerKey))
            .collect::<Result<Vec<_>, _>>()?;
        let next = Attestors::new(keys, threshold)?;
        let body_jcs =
            canon::to_jcs(&rotation_value(&next, seq)?).map_err(|_| AuthorityError::BadValue)?;
        if raw_jcs != body_jcs {
            return Err(AuthorityError::BadValue);
        }
        Ok(SignedRotation {
            next,
            seq,
            body_jcs,
            sigs,
        })
    }

    /// k-of-n check against the current set, and `seq` must be the next rotation number.
    pub fn verify(
        &self,
        current: &Attestors,
        expected_seq: u64,
    ) -> Result<&Attestors, AuthorityError> {
        if self.seq != expected_seq {
            return Err(AuthorityError::StaleDetermination);
        }
        self.sigs.verify(&self.body_jcs, current)?;
        Ok(&self.next)
    }
}
