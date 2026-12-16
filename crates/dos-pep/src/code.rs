//! Refusal codes. One per row of the refusal table in `design/pep.md`.

/// How a refusal should be treated by the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// Refused. Do not retry the same request.
    Denied,
    /// Needs a human decision.
    Deferred,
    /// The facts could not be established (a store failed). Safe stop: nothing ran.
    Indeterminate,
}

macro_rules! codes {
    ($($variant:ident => $text:literal, $class:ident;)*) => {
        /// Why a call was refused. Every variant means the effect did not run, except
        /// `EffectPanicked`, where the effect was entered and did not return.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
        pub enum Code { $($variant,)* }

        impl Code {
            /// Stable wire string, written to the audit log.
            pub const fn as_str(self) -> &'static str {
                match self { $(Code::$variant => $text,)* }
            }
            pub const fn class(self) -> Class {
                match self { $(Code::$variant => Class::$class,)* }
            }
        }
    };
}

codes! {
    InputTooLarge => "input_too_large", Denied;
    BadTime => "bad_time", Denied;
    MalformedDecision => "malformed_decision", Denied;
    BadVersion => "bad_version", Denied;
    BadKid => "bad_kid", Denied;
    BadSignature => "bad_signature", Denied;
    KeyStoreUnavailable => "key_store_unavailable", Indeterminate;
    UnknownKid => "unknown_kid", Denied;
    UntrustedKey => "untrusted_key", Denied;
    KidMismatch => "kid_mismatch", Denied;
    MalformedAction => "malformed_action", Denied;
    AmbiguousAction => "ambiguous_action", Denied;
    BindingMismatch => "binding_mismatch", Denied;
    ActionRefMismatch => "action_ref_mismatch", Denied;
    VerdictDefer => "verdict_defer", Deferred;
    VerdictDeny => "verdict_deny", Denied;
    MissingToken => "missing_token", Denied;
    TokenMismatch => "token_mismatch", Denied;
    NotYetValid => "not_yet_valid", Denied;
    Expired => "expired", Denied;
    CapabilityMismatch => "capability_mismatch", Denied;
    RevocationUnavailable => "revocation_unavailable", Indeterminate;
    Revoked => "revoked", Denied;
    StaleEpoch => "stale_epoch", Denied;
    ContainNotAllowed => "contain_not_allowed", Denied;
    LimitWithoutPayload => "limit_without_payload", Denied;
    AuditUnavailable => "audit_unavailable", Indeterminate;
    SpentStoreUnavailable => "spent_store_unavailable", Indeterminate;
    AlreadySpent => "already_spent", Denied;
    BadTokenId => "bad_token_id", Denied;
    EffectPanicked => "effect_panicked", Indeterminate;
    // Quorum (v2) decisions, workstream D (design/nosuper.md).
    UnknownQuorum => "unknown_quorum", Denied;
    DuplicateSigner => "duplicate_signer", Denied;
    NotAQuorumMember => "not_a_quorum_member", Denied;
    QuorumNotMet => "quorum_not_met", Denied;
}
