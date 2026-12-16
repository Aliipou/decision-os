//! Every refusal of this crate. `code()` strings are stable (vectors, audit).

use core::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GovError {
    /// Not strict I-JSON, a missing or unknown field, a wrong type, an out-of-range number.
    Malformed(&'static str),
    BadKey,
    BadSignature,
    /// An issuer set with fewer than two issuers or a threshold under two (no single authority).
    SingleAuthority,
    DuplicateIssuer,
    NotEnoughSigners,
    // amendment
    WrongFormat,
    ConstitutionMismatch,
    BaseMismatch,
    VersionNotNext,
    ChangeNotApplicable,
    NotAdmissible(&'static str),
    NoticeTooShort,
    VestedGrantReduced,
    ClarityRegression,
    NonVacuityFailed,
    WitnessModelMismatch,
    WitnessSourceMismatch,
    WitnessAxioms,
    WitnessFailed,
    // votes
    VoteRightOp,
    VoteOverOwned,
    VoteNoRule,
    VoteNotEnoughYes,
    // transitions
    TitleDroppedWithoutRelease,
    // federation
    SelfHandshake,
    Replay,
    Stale,
    NoHandshake,
    HandshakeReused,
    UnknownScope,
    DuplicateScope,
    FloorLowered,
    FloorRight,
    PledgeTerm,
    AuthorityBelowThreshold,
    ExportChainBroken,
    ExportForeignRecord,
}

impl GovError {
    pub fn code(self) -> &'static str {
        match self {
            GovError::Malformed(_) => "malformed",
            GovError::BadKey => "bad_key",
            GovError::BadSignature => "bad_signature",
            GovError::SingleAuthority => "single_authority",
            GovError::DuplicateIssuer => "duplicate_issuer",
            GovError::NotEnoughSigners => "not_enough_signers",
            GovError::WrongFormat => "wrong_format",
            GovError::ConstitutionMismatch => "constitution_mismatch",
            GovError::BaseMismatch => "base_mismatch",
            GovError::VersionNotNext => "version_not_next",
            GovError::ChangeNotApplicable => "change_not_applicable",
            GovError::NotAdmissible(_) => "not_admissible",
            GovError::NoticeTooShort => "notice_too_short",
            GovError::VestedGrantReduced => "vested_grant_reduced",
            GovError::ClarityRegression => "clarity_regression",
            GovError::NonVacuityFailed => "non_vacuity_failed",
            GovError::WitnessModelMismatch => "witness_model_mismatch",
            GovError::WitnessSourceMismatch => "witness_source_mismatch",
            GovError::WitnessAxioms => "witness_axioms",
            GovError::WitnessFailed => "witness_failed",
            GovError::VoteRightOp => "vote_right_op",
            GovError::VoteOverOwned => "vote_over_owned",
            GovError::VoteNoRule => "vote_no_rule",
            GovError::VoteNotEnoughYes => "vote_not_enough_yes",
            GovError::TitleDroppedWithoutRelease => "title_dropped_without_release",
            GovError::SelfHandshake => "self_handshake",
            GovError::Replay => "replay",
            GovError::Stale => "stale",
            GovError::NoHandshake => "no_handshake",
            GovError::HandshakeReused => "handshake_reused",
            GovError::UnknownScope => "unknown_scope",
            GovError::DuplicateScope => "duplicate_scope",
            GovError::FloorLowered => "floor_lowered",
            GovError::FloorRight => "floor_right",
            GovError::PledgeTerm => "pledge_term",
            GovError::AuthorityBelowThreshold => "authority_below_threshold",
            GovError::ExportChainBroken => "export_chain_broken",
            GovError::ExportForeignRecord => "export_foreign_record",
        }
    }
}

impl fmt::Display for GovError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GovError::Malformed(w) | GovError::NotAdmissible(w) => {
                write!(f, "{}: {w}", self.code())
            }
            _ => f.write_str(self.code()),
        }
    }
}

impl std::error::Error for GovError {}
