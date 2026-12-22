//! Every reason a consent does not count. `code()` strings are stable (audit, vectors).

use dos_core::verdict::Verdict;

/// Why the consent gate did not allow, or why one record is not a valid consent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Refusal {
    // ---- outcomes of the gate ----
    /// The action has no fingerprint (the core refuses it too). DENY.
    MalformedRequest,
    /// The action, or a consent bound to it, touches an inalienable right. DENY, even signed.
    InalienableRight,
    /// Nobody can say whose consent the action needs (no attested effect typing). DEFER.
    NeedsUnknown,
    /// A blocking source (revocations, disavowals, fraud findings, uses) is unreachable or
    /// not current; its silence is never read as "nothing happened". DEFER.
    SourcesStale,
    /// An affected person has no valid consent record for this request. DEFER.
    ConsentMissing,
    /// The person disavowed the consent through the duress channel. DEFER.
    ConsentDisavowed,

    // ---- why one record is not a valid consent (detail of ConsentMissing) ----
    /// The record's signature does not verify under the person's registered consent key.
    BadSignature,
    /// The person is not in the principal registry.
    UnknownPerson,
    /// The person is a machine, a model or an agent. A model is never a principal.
    PrincipalNotHuman,
    /// The person is the acting agent itself.
    PersonIsActor,
    /// No capacity attestation covers the person at consent time and at decision time.
    NoCapacity,
    /// The record is bound to another request (fingerprint or standing scope).
    BindingMismatch,
    /// The record's rendering digest is not the digest of the kernel's own rendering.
    RenderingMismatch,
    /// The rendering would exceed the legibility bound; nothing illegible can be consented to.
    Illegible,
    /// The disclosure manifest the record names is not available.
    ManifestMissing,
    /// The manifest's digest is not the one in the record, or it is for another request.
    ManifestMismatch,
    /// The manifest is not signed by its requester, or the requester is not a human principal.
    ManifestUnsigned,
    /// The requester did not attest the manifest as complete.
    DisclosureIncomplete,
    /// A disclosure the attested effects require is absent from the manifest (omission).
    DisclosureOmitted,
    /// The term is malformed: empty, unbounded, longer than the cap, or backdated.
    TermInvalid,
    /// Decision time is before the consent's start.
    NotYetValid,
    /// Decision time is at or after the consent's end.
    Expired,
    /// A standing consent was offered for an irreversible action, which needs per-act consent.
    StandingNotAllowed,
    /// Every use the consent allows is spent.
    UsesExhausted,
    /// The person revoked the consent (effective at or before decision time).
    Revoked,
    /// A k-of-n fraud finding (false or omitted disclosure, misrepresentation) voids it.
    FraudVoided,
}

impl Refusal {
    pub fn code(self) -> &'static str {
        match self {
            Refusal::MalformedRequest => "malformed_request",
            Refusal::InalienableRight => "inalienable_right",
            Refusal::NeedsUnknown => "consent_needs_unknown",
            Refusal::SourcesStale => "consent_sources_stale",
            Refusal::ConsentMissing => "consent_missing",
            Refusal::ConsentDisavowed => "consent_disavowed",
            Refusal::BadSignature => "bad_signature",
            Refusal::UnknownPerson => "unknown_person",
            Refusal::PrincipalNotHuman => "principal_not_human",
            Refusal::PersonIsActor => "person_is_actor",
            Refusal::NoCapacity => "no_capacity",
            Refusal::BindingMismatch => "binding_mismatch",
            Refusal::RenderingMismatch => "rendering_mismatch",
            Refusal::Illegible => "illegible",
            Refusal::ManifestMissing => "manifest_missing",
            Refusal::ManifestMismatch => "manifest_mismatch",
            Refusal::ManifestUnsigned => "manifest_unsigned",
            Refusal::DisclosureIncomplete => "disclosure_incomplete",
            Refusal::DisclosureOmitted => "disclosure_omitted",
            Refusal::TermInvalid => "term_invalid",
            Refusal::NotYetValid => "not_yet_valid",
            Refusal::Expired => "expired",
            Refusal::StandingNotAllowed => "standing_not_allowed",
            Refusal::UsesExhausted => "uses_exhausted",
            Refusal::Revoked => "revoked",
            Refusal::FraudVoided => "fraud_voided",
        }
    }

    /// The lattice verdict of a gate outcome (Formal Core v2 4.9: a forbidden act is DENY,
    /// missing knowledge about consent is DEFER). Never `Allow`.
    pub fn verdict(self) -> Verdict {
        match self {
            Refusal::MalformedRequest | Refusal::InalienableRight => Verdict::Deny,
            _ => Verdict::Defer,
        }
    }
}
