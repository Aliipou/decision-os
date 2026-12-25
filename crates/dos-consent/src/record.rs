//! Signed records: the consent itself, the capacity attestation, revocation, the duress
//! disavowal and the k-of-n fraud finding. Every record is JCS, signed in domain `consent`
//! with a `type` member, so a record of one type never verifies as another, and no consent
//! signature verifies as a decision, capability, revocation or audit-head signature.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use dos_core::canon::{Value, to_jcs};
use dos_core::sign::{Domain, Signature, SigningKey, VerifyingKey};

use crate::disclosure::{id_ok, int, uint};
use crate::error::Refusal;
use crate::request::sha256_hex;

/// Longest standing consent: 90 days (a layer 0 cap; a layer 1 policy may only shorten it).
pub const MAX_STANDING_TERM_MS: i64 = 90 * 24 * 3_600_000;
/// Longest window for a per-act consent: 24 hours.
pub const MAX_ACT_TERM_MS: i64 = 24 * 3_600_000;
/// Most uses of a standing consent.
pub const MAX_STANDING_USES: u64 = 1000;

/// Waivable rights may be consented to; inalienable ones never, by anyone, however signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RightClass {
    Waivable,
    Inalienable,
}

impl RightClass {
    pub fn code(self) -> &'static str {
        match self {
            RightClass::Waivable => "waivable",
            RightClass::Inalienable => "inalienable",
        }
    }
}

/// What a consent is bound to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Binding {
    /// One request: its kernel fingerprint. One use.
    Act { fingerprint: String },
    /// Standing: the same call (actor, capability, purpose, labels, payload) under any action
    /// reference, for a bounded term and a bounded number of uses.
    Standing { scope: String },
}

impl Binding {
    pub fn subject(&self) -> &str {
        match self {
            Binding::Act { fingerprint } => fingerprint,
            Binding::Standing { scope } => scope,
        }
    }
}

/// What happens when the person ends a consent. Termination at will is not optional: a
/// consent that cannot be ended waives the right to revoke, which is inalienable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settlement {
    None,
    ProRata,
    AsDisclosed,
}

impl Settlement {
    pub fn code(self) -> &'static str {
        match self {
            Settlement::None => "none",
            Settlement::ProRata => "pro_rata",
            Settlement::AsDisclosed => "as_disclosed",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Termination {
    /// Must be `true`; `false` is a waiver of revocation and is refused as inalienable.
    pub at_will: bool,
    pub settlement: Settlement,
}

/// The consent body (what the person signs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Consent {
    /// Kid (hex) of the consenting person.
    pub person: String,
    pub binding: Binding,
    /// Lowercase hex SHA-256 of the kernel's rendering the person was shown.
    pub rendering: String,
    /// Lowercase hex SHA-256 of the disclosure manifest.
    pub manifest: String,
    pub right_class: RightClass,
    /// `[since_ms, until_ms)`.
    pub since_ms: i64,
    pub until_ms: i64,
    /// 1 for a per-act consent.
    pub max_uses: u64,
    pub termination: Termination,
    pub issued_ms: i64,
    /// Distinguishes otherwise identical consents.
    pub nonce: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedConsent {
    pub body: Consent,
    pub signature: Signature,
}

fn st(x: &str) -> Value {
    Value::String(x.to_string())
}

fn jcs(v: &Value) -> Result<Vec<u8>, Refusal> {
    to_jcs(v).map_err(|_| Refusal::BadSignature)
}

fn verify(key: &[u8; 32], payload: &[u8], sig: &Signature) -> bool {
    VerifyingKey::from_bytes(key).is_ok_and(|vk| vk.verify(Domain::Consent, payload, sig).is_ok())
}

impl Consent {
    /// True if the record tries to consent to an inalienable right: tagged inalienable, or
    /// not terminable at will (a waiver of the right to revoke).
    pub fn touches_inalienable(&self) -> bool {
        self.right_class == RightClass::Inalienable || !self.termination.at_will
    }

    /// The term rule, independent of the decision time: non-empty, bounded, not backdated,
    /// uses bounded, per-act exactly one use.
    pub fn term_ok(&self) -> bool {
        let Some(len) = self.until_ms.checked_sub(self.since_ms) else {
            return false;
        };
        let (cap, uses_ok) = match self.binding {
            Binding::Act { .. } => (MAX_ACT_TERM_MS, self.max_uses == 1),
            Binding::Standing { .. } => (
                MAX_STANDING_TERM_MS,
                (1..=MAX_STANDING_USES).contains(&self.max_uses),
            ),
        };
        len > 0 && len <= cap && uses_ok && self.issued_ms <= self.since_ms
    }

    pub fn to_value(&self) -> Result<Value, Refusal> {
        if !id_ok(&self.person) || !id_ok(&self.nonce) {
            return Err(Refusal::BadSignature);
        }
        let (mode, subject) = match &self.binding {
            Binding::Act { fingerprint } => ("act", fingerprint),
            Binding::Standing { scope } => ("standing", scope),
        };
        Ok(Value::Object(alloc::vec![
            ("type".to_string(), st("consent")),
            ("v".to_string(), int(1).map_err(|_| Refusal::BadSignature)?),
            ("person".to_string(), st(&self.person)),
            (
                "binding".to_string(),
                Value::Object(alloc::vec![
                    ("mode".to_string(), st(mode)),
                    ("subject".to_string(), st(subject)),
                ])
            ),
            ("rendering".to_string(), st(&self.rendering)),
            ("manifest".to_string(), st(&self.manifest)),
            ("right_class".to_string(), st(self.right_class.code())),
            (
                "since_ms".to_string(),
                int(self.since_ms).map_err(|_| Refusal::TermInvalid)?
            ),
            (
                "until_ms".to_string(),
                int(self.until_ms).map_err(|_| Refusal::TermInvalid)?
            ),
            (
                "max_uses".to_string(),
                uint(self.max_uses).map_err(|_| Refusal::TermInvalid)?
            ),
            (
                "termination".to_string(),
                Value::Object(alloc::vec![
                    ("at_will".to_string(), Value::Bool(self.termination.at_will)),
                    (
                        "settlement".to_string(),
                        st(self.termination.settlement.code())
                    ),
                ])
            ),
            (
                "issued_ms".to_string(),
                int(self.issued_ms).map_err(|_| Refusal::TermInvalid)?
            ),
            ("nonce".to_string(), st(&self.nonce)),
        ]))
    }

    /// The consent id: lowercase hex SHA-256 of the JCS body. Revocations, disavowals, fraud
    /// findings and the use log name it.
    pub fn id(&self) -> Result<String, Refusal> {
        Ok(sha256_hex(&jcs(&self.to_value()?)?))
    }

    pub fn sign(self, key: &SigningKey) -> Result<SignedConsent, Refusal> {
        let sig = key.sign(Domain::Consent, &jcs(&self.to_value()?)?);
        Ok(SignedConsent {
            body: self,
            signature: sig,
        })
    }
}

impl SignedConsent {
    pub fn verify(&self, key: &[u8; 32]) -> bool {
        self.body
            .to_value()
            .and_then(|v| jcs(&v))
            .is_ok_and(|p| verify(key, &p, &self.signature))
    }
}

/// Kinds of principal in the registry. Only `Human` can consent or request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrincipalKind {
    Human,
    Machine,
    Model,
    Agent,
}

/// An identity provider's statement that a person has capacity to consent: a living human,
/// an adult, not under guardianship, within a validity window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capacity {
    pub person: String,
    pub issuer: String,
    pub kind: PrincipalKind,
    pub adult: bool,
    pub guardianship: bool,
    pub not_before_ms: i64,
    pub expires_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedCapacity {
    pub body: Capacity,
    pub signature: Signature,
}

impl Capacity {
    fn to_value(&self) -> Result<Value, Refusal> {
        let kind = match self.kind {
            PrincipalKind::Human => "human",
            PrincipalKind::Machine => "machine",
            PrincipalKind::Model => "model",
            PrincipalKind::Agent => "agent",
        };
        let e = |_| Refusal::NoCapacity;
        Ok(Value::Object(alloc::vec![
            ("type".to_string(), st("capacity")),
            ("person".to_string(), st(&self.person)),
            ("issuer".to_string(), st(&self.issuer)),
            ("kind".to_string(), st(kind)),
            ("adult".to_string(), Value::Bool(self.adult)),
            ("guardianship".to_string(), Value::Bool(self.guardianship)),
            (
                "not_before_ms".to_string(),
                int(self.not_before_ms).map_err(e)?
            ),
            ("expires_ms".to_string(), int(self.expires_ms).map_err(e)?),
        ]))
    }

    /// The capacity predicate at time `t` (the signature is checked separately).
    pub fn holds_at(&self, person: &str, t: i64) -> bool {
        self.person == person
            && self.kind == PrincipalKind::Human
            && self.adult
            && !self.guardianship
            && self.not_before_ms <= t
            && t < self.expires_ms
    }

    pub fn sign(self, key: &SigningKey) -> Result<SignedCapacity, Refusal> {
        let sig = key.sign(Domain::Consent, &jcs(&self.to_value()?)?);
        Ok(SignedCapacity {
            body: self,
            signature: sig,
        })
    }
}

impl SignedCapacity {
    pub fn verify(&self, key: &[u8; 32]) -> bool {
        self.body
            .to_value()
            .and_then(|v| jcs(&v))
            .is_ok_and(|p| verify(key, &p, &self.signature))
    }
}

/// A revocation by the person. Future-only: effective at `max(stated, received)`, so it can
/// never be backdated over uses that already happened, and never undoes them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revocation {
    pub consent_id: String,
    pub person: String,
    pub stated_ms: i64,
}

/// A revocation as the consent service received it (`received_ms` from the service clock).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceivedRevocation {
    pub body: Revocation,
    pub signature: Signature,
    pub received_ms: i64,
}

impl Revocation {
    fn to_value(&self) -> Result<Value, Refusal> {
        Ok(Value::Object(alloc::vec![
            ("type".to_string(), st("consent_revocation")),
            ("consent_id".to_string(), st(&self.consent_id)),
            ("person".to_string(), st(&self.person)),
            (
                "stated_ms".to_string(),
                int(self.stated_ms).map_err(|_| Refusal::SourcesStale)?
            ),
        ]))
    }

    pub fn sign(self, key: &SigningKey, received_ms: i64) -> Result<ReceivedRevocation, Refusal> {
        let sig = key.sign(Domain::Consent, &jcs(&self.to_value()?)?);
        Ok(ReceivedRevocation {
            body: self,
            signature: sig,
            received_ms,
        })
    }
}

/// Effective time of a revocation: never earlier than its receipt (future-only).
pub fn revocation_effective(stated_ms: i64, received_ms: i64) -> i64 {
    if stated_ms < received_ms {
        received_ms
    } else {
        stated_ms
    }
}

impl ReceivedRevocation {
    pub fn verify(&self, key: &[u8; 32]) -> bool {
        self.body
            .to_value()
            .and_then(|v| jcs(&v))
            .is_ok_and(|p| verify(key, &p, &self.signature))
    }
    pub fn effective_ms(&self) -> i64 {
        revocation_effective(self.body.stated_ms, self.received_ms)
    }
}

/// Scope of a duress disavowal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DisavowScope {
    /// Every consent of the person issued at or before the disavowal's receipt.
    All,
    One(String),
}

/// An out-of-band disavowal ("I signed under duress"), sent on the duress channel. It needs
/// no capacity attestation and no reason; it can only turn uses into DEFER, never ALLOW.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Disavowal {
    pub person: String,
    pub scope: DisavowScope,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceivedDisavowal {
    pub body: Disavowal,
    pub signature: Signature,
    /// Service clock at receipt. Every decision (and every release of a pending one) at or
    /// after this time on a covered consent is DEFER.
    pub received_ms: i64,
}

impl Disavowal {
    fn to_value(&self) -> Value {
        let scope = match &self.scope {
            DisavowScope::All => st("all"),
            DisavowScope::One(id) => st(id),
        };
        Value::Object(alloc::vec![
            ("type".to_string(), st("consent_disavowal")),
            ("person".to_string(), st(&self.person)),
            ("scope".to_string(), scope),
        ])
    }

    pub fn sign(self, key: &SigningKey, received_ms: i64) -> Result<ReceivedDisavowal, Refusal> {
        let sig = key.sign(Domain::Consent, &jcs(&self.to_value())?);
        Ok(ReceivedDisavowal {
            body: self,
            signature: sig,
            received_ms,
        })
    }
}

impl ReceivedDisavowal {
    pub fn verify(&self, key: &[u8; 32]) -> bool {
        jcs(&self.body.to_value()).is_ok_and(|p| verify(key, &p, &self.signature))
    }

    /// True if this disavowal covers consent `id` of `person` issued at `issued_ms`, for a
    /// decision at `t`.
    pub fn covers(&self, person: &str, id: &str, issued_ms: i64, t: i64) -> bool {
        self.body.person == person
            && self.received_ms <= t
            && match &self.body.scope {
                DisavowScope::All => issued_ms <= self.received_ms,
                DisavowScope::One(x) => x == id,
            }
    }
}

/// The finding's kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FraudKind {
    FalseDisclosure,
    OmittedDisclosure,
    Misrepresentation,
}

/// A fraud finding about one consent, made outside the kernel by independent attestors
/// (E37). It voids the consent from the start: no decision relies on it again. Past uses are
/// not undone by the kernel; they are incidents for the remedy ledger.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FraudFinding {
    pub consent_id: String,
    pub kind: FraudKind,
    /// (attestor kid, signature over the finding body).
    pub attestations: Vec<(String, Signature)>,
}

impl FraudFinding {
    pub fn body_jcs(&self) -> Result<Vec<u8>, Refusal> {
        let kind = match self.kind {
            FraudKind::FalseDisclosure => "false_disclosure",
            FraudKind::OmittedDisclosure => "omitted_disclosure",
            FraudKind::Misrepresentation => "misrepresentation",
        };
        jcs(&Value::Object(alloc::vec![
            ("type".to_string(), st("fraud_finding")),
            ("consent_id".to_string(), st(&self.consent_id)),
            ("kind".to_string(), st(kind)),
        ]))
    }

    /// Adds `key`'s attestation.
    pub fn attest(mut self, kid: &str, key: &SigningKey) -> Result<FraudFinding, Refusal> {
        let sig = key.sign(Domain::Consent, &self.body_jcs()?);
        self.attestations.push((kid.to_string(), sig));
        Ok(self)
    }

    /// True if at least `threshold` distinct registered attestors signed. `threshold` 0 is
    /// treated as 1: a finding needs at least one attestor.
    pub fn established(&self, attestors: &[(String, [u8; 32])], threshold: usize) -> bool {
        let Ok(body) = self.body_jcs() else {
            return false;
        };
        let mut seen: Vec<&str> = Vec::new();
        for (kid, sig) in &self.attestations {
            if seen.contains(&kid.as_str()) {
                continue;
            }
            let Some((_, key)) = attestors.iter().find(|(k, _)| k == kid) else {
                continue;
            };
            if verify(key, &body, sig) {
                seen.push(kid);
            }
        }
        seen.len() >= threshold.max(1)
    }
}
