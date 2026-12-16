//! Attested provenance of decision inputs (workstream D, `design/nosuper.md`, J6-03).
//!
//! The facts a decision rests on (`is_owner`, `consent_given`, `is_third_party`) are read
//! only from attestations signed by their authoritative source, never from a model, a tool
//! output or the request. An [`Attested`] value can only be built by [`verify_attestation`]
//! (private fields), so a decision input that needs one cannot be constructed from a claim.
//! [`gate`] turns a list of inputs into facts: any input that is model-asserted or unattested
//! gives DEFER, whatever value it claims.
//!
//! Who may attest:
//! * `consent_given`: only the person whose consent it is (issuer kid == `person`, key from
//!   [`PersonKeys`]). An operator, admin, gateway or vendor can never consent for an owner.
//! * `is_owner`, `is_third_party`: only a registry key listed by [`FactAuthorities`] for
//!   that kind, and never an infrastructure key ([`crate::sovereign::PrivilegedKeys`]),
//!   even if it is listed.
//!
//! Wire: the JCS object `{"type":"fact-attestation/v1","kind","person","subject","value",
//! "issued_at_ms","expires_at_ms","issuer"}` signed in domain `consent` (the `type` member
//! separates it from consent records; ESCALATION asks for a dedicated domain).
//!
//! The fact kinds are a closed set of rights facts: there is no kind for identity, belief,
//! nationality, viewpoint or reputation, so no such attribute can reach a decision through
//! this path (noninterference by construction; Lean `attributes_noninterfering`).

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use dos_core::canon::{Value, parse_strict, to_jcs};
use dos_core::sign::{Domain, Kid, Signature, VerifyingKey};
use dos_core::store::StoreError;
use dos_core::verdict::Verdict;

use crate::sovereign::PrivilegedKeys;

/// Largest attestation accepted, in bytes.
pub const MAX_ATTESTATION_BYTES: usize = 4096;
const TYPE: &str = "fact-attestation/v1";
const MAX_SAFE: f64 = 9_007_199_254_740_991.0;

/// The rights facts a decision may read. Closed: nothing else is a decision input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FactKind {
    IsOwner,
    ConsentGiven,
    IsThirdParty,
}

impl FactKind {
    pub const ALL: [FactKind; 3] = [
        FactKind::IsOwner,
        FactKind::ConsentGiven,
        FactKind::IsThirdParty,
    ];

    pub fn tag(self) -> &'static str {
        match self {
            FactKind::IsOwner => "is_owner",
            FactKind::ConsentGiven => "consent_given",
            FactKind::IsThirdParty => "is_third_party",
        }
    }

    pub fn from_tag(s: &str) -> Option<FactKind> {
        FactKind::ALL.into_iter().find(|k| k.tag() == s)
    }
}

/// A verified fact. Only [`verify_attestation`] builds one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attested {
    kind: FactKind,
    person: String,
    subject: String,
    value: bool,
    issuer: String,
}

impl Attested {
    pub fn kind(&self) -> FactKind {
        self.kind
    }
    pub fn person(&self) -> &str {
        &self.person
    }
    /// The resource or action fingerprint the fact is about.
    pub fn subject(&self) -> &str {
        &self.subject
    }
    pub fn value(&self) -> bool {
        self.value
    }
    pub fn issuer(&self) -> &str {
        &self.issuer
    }
}

/// Registry keys allowed to attest `kind` (never consulted for `consent_given`).
pub trait FactAuthorities {
    fn authorities(&self, kind: FactKind, now_unix_ms: i64) -> Result<Vec<[u8; 32]>, StoreError>;
}

/// A person's own key by kid (hex).
pub trait PersonKeys {
    fn person_key(&self, kid: &str, now_unix_ms: i64) -> Result<Option<[u8; 32]>, StoreError>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttestError {
    TooLarge,
    Malformed,
    WrongType,
    UnknownKind,
    BadSignature,
    /// The issuer is not an authority for this kind (for consent: not the person).
    NotAuthoritative,
    /// An infrastructure key tried to attest.
    PrivilegedIssuer,
    NotYetValid,
    Expired,
    StoreUnavailable,
}

impl AttestError {
    pub fn code(self) -> &'static str {
        match self {
            AttestError::TooLarge => "attestation_too_large",
            AttestError::Malformed => "attestation_malformed",
            AttestError::WrongType => "attestation_wrong_type",
            AttestError::UnknownKind => "attestation_unknown_kind",
            AttestError::BadSignature => "attestation_bad_signature",
            AttestError::NotAuthoritative => "attestation_not_authoritative",
            AttestError::PrivilegedIssuer => "attestation_privileged_issuer",
            AttestError::NotYetValid => "attestation_not_yet_valid",
            AttestError::Expired => "attestation_expired",
            AttestError::StoreUnavailable => "attestation_store_unavailable",
        }
    }
}

fn s<'a>(m: &'a [(String, Value)], k: &str) -> Result<&'a str, AttestError> {
    match m.iter().find(|(n, _)| n == k) {
        Some((_, Value::String(v))) if !v.is_empty() => Ok(v),
        _ => Err(AttestError::Malformed),
    }
}

fn i(m: &[(String, Value)], k: &str) -> Result<i64, AttestError> {
    match m.iter().find(|(n, _)| n == k) {
        Some((_, Value::Number(n))) => {
            let f = n.get();
            if !(-MAX_SAFE..=MAX_SAFE).contains(&f) || (f as i64) as f64 != f {
                return Err(AttestError::Malformed);
            }
            Ok(f as i64)
        }
        _ => Err(AttestError::Malformed),
    }
}

const FIELDS: [&str; 8] = [
    "type",
    "kind",
    "person",
    "subject",
    "value",
    "issued_at_ms",
    "expires_at_ms",
    "issuer",
];

/// Builds the bytes an issuer signs (for issuers and tests).
#[allow(clippy::too_many_arguments)]
pub fn attestation_bytes(
    kind: FactKind,
    person: &str,
    subject: &str,
    value: bool,
    issued_at_ms: i64,
    expires_at_ms: i64,
    issuer_kid_hex: &str,
) -> Option<Vec<u8>> {
    let num = |x: i64| {
        dos_core::canon::Number::new(x as f64)
            .ok()
            .map(Value::Number)
    };
    let v = Value::Object(alloc::vec![
        ("type".to_string(), Value::String(TYPE.to_string())),
        ("kind".to_string(), Value::String(kind.tag().to_string())),
        ("person".to_string(), Value::String(person.to_string())),
        ("subject".to_string(), Value::String(subject.to_string())),
        ("value".to_string(), Value::Bool(value)),
        ("issued_at_ms".to_string(), num(issued_at_ms)?),
        ("expires_at_ms".to_string(), num(expires_at_ms)?),
        (
            "issuer".to_string(),
            Value::String(issuer_kid_hex.to_string())
        ),
    ]);
    to_jcs(&v).ok()
}

/// Verifies one attestation. Strict: exact member set, known kind, signature over the JCS
/// bytes in domain `consent` by an authoritative, non-infrastructure key, inside its window.
pub fn verify_attestation<F, P, K>(
    bytes: &[u8],
    signature_hex: &str,
    authorities: &F,
    persons: &P,
    privileged: &K,
    now_unix_ms: i64,
) -> Result<Attested, AttestError>
where
    F: FactAuthorities + ?Sized,
    P: PersonKeys + ?Sized,
    K: PrivilegedKeys + ?Sized,
{
    if bytes.len() > MAX_ATTESTATION_BYTES {
        return Err(AttestError::TooLarge);
    }
    let v = parse_strict(bytes).map_err(|_| AttestError::Malformed)?;
    let Value::Object(m) = &v else {
        return Err(AttestError::Malformed);
    };
    if m.len() != FIELDS.len() || !m.iter().all(|(k, _)| FIELDS.contains(&k.as_str())) {
        return Err(AttestError::Malformed);
    }
    if s(m, "type")? != TYPE {
        return Err(AttestError::WrongType);
    }
    let kind = FactKind::from_tag(s(m, "kind")?).ok_or(AttestError::UnknownKind)?;
    let person = s(m, "person")?;
    let subject = s(m, "subject")?;
    let value = match m.iter().find(|(n, _)| n == "value") {
        Some((_, Value::Bool(b))) => *b,
        _ => return Err(AttestError::Malformed),
    };
    let issued = i(m, "issued_at_ms")?;
    let expires = i(m, "expires_at_ms")?;
    let issuer = s(m, "issuer")?;
    let issuer_kid = Kid::from_hex(issuer).map_err(|_| AttestError::Malformed)?;
    let sig = Signature::from_hex(signature_hex).map_err(|_| AttestError::BadSignature)?;
    // No infrastructure key attests anything, whatever registry lists it.
    if privileged
        .role(issuer)
        .map_err(|_| AttestError::StoreUnavailable)?
        .is_some()
    {
        return Err(AttestError::PrivilegedIssuer);
    }
    let key = match kind {
        FactKind::ConsentGiven => {
            if issuer != person {
                return Err(AttestError::NotAuthoritative);
            }
            persons
                .person_key(person, now_unix_ms)
                .map_err(|_| AttestError::StoreUnavailable)?
                .ok_or(AttestError::NotAuthoritative)?
        }
        FactKind::IsOwner | FactKind::IsThirdParty => {
            let keys = authorities
                .authorities(kind, now_unix_ms)
                .map_err(|_| AttestError::StoreUnavailable)?;
            *keys
                .iter()
                .find(|k| VerifyingKey::from_bytes(k).is_ok_and(|vk| vk.kid() == issuer_kid))
                .ok_or(AttestError::NotAuthoritative)?
        }
    };
    let vk = VerifyingKey::from_bytes(&key).map_err(|_| AttestError::NotAuthoritative)?;
    if vk.is_conformance_test_key() {
        return Err(AttestError::NotAuthoritative);
    }
    let jcs = to_jcs(&v).map_err(|_| AttestError::Malformed)?;
    vk.verify_with_kid(Domain::Consent, &jcs, &sig, &issuer_kid)
        .map_err(|_| AttestError::BadSignature)?;
    if issued > now_unix_ms {
        return Err(AttestError::NotYetValid);
    }
    if now_unix_ms >= expires {
        return Err(AttestError::Expired);
    }
    Ok(Attested {
        kind,
        person: person.to_string(),
        subject: subject.to_string(),
        value,
        issuer: issuer.to_string(),
    })
}

/// A decision input as it arrives.
#[derive(Clone, Debug)]
pub enum Input<'a> {
    /// Verified by [`verify_attestation`].
    Attested(&'a Attested),
    /// Extracted by or claimed by a model. Its value is never read.
    ModelAsserted { kind: FactKind, value: bool },
    /// Any other source without an attestation (tool output, request field, cache).
    Unattested { kind: FactKind, value: bool },
}

/// The gate's answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Gate<'a> {
    /// Every input attested: the facts the decision may read.
    Facts(Vec<&'a Attested>),
    /// DEFER: the first input that is not attested.
    Defer { kind: FactKind, code: &'static str },
}

impl Gate<'_> {
    pub fn verdict(&self) -> Option<Verdict> {
        match self {
            Gate::Facts(_) => None,
            Gate::Defer { .. } => Some(Verdict::Defer),
        }
    }
}

/// Every input must be attested; the first one that is not gives DEFER. The value a
/// non-attested input claims is never read (it cannot flip a verdict either way).
pub fn gate<'a>(inputs: &[Input<'a>]) -> Gate<'a> {
    let mut out = Vec::with_capacity(inputs.len());
    for inp in inputs {
        match inp {
            Input::Attested(a) => out.push(*a),
            Input::ModelAsserted { kind, .. } => {
                return Gate::Defer {
                    kind: *kind,
                    code: "fact_model_asserted",
                };
            }
            Input::Unattested { kind, .. } => {
                return Gate::Defer {
                    kind: *kind,
                    code: "fact_unattested",
                };
            }
        }
    }
    Gate::Facts(out)
}
