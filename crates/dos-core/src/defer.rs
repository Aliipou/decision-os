//! Typed DEFER reasons (`spec/verdict.md`, "Typed DEFER reasons").
//!
//! A DEFER always says why the gate could not permit, so the human (or the agent) knows
//! what is missing. The set is closed; the wire code is exact, like verdict wire strings.

/// Why a call was deferred. Every value is a DEFER on the lattice: never permitting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DeferReason {
    /// No owner, or more than one, can be determined for the resource the call touches.
    OwnershipUnclear,
    /// The policy needs the owner's consent and there is no valid record of it.
    ConsentMissing,
    /// Every candidate option was refused; the gate never picks the least bad one.
    NoPermissibleOption,
    /// Two rules or facts of the same standing disagree; never resolved to allow.
    RuleConflict,
    /// What the call does cannot be determined from its name, hints or manifest.
    UnknownEffect,
}

impl DeferReason {
    /// Every reason, in spec order.
    pub const ALL: [DeferReason; 5] = [
        DeferReason::OwnershipUnclear,
        DeferReason::ConsentMissing,
        DeferReason::NoPermissibleOption,
        DeferReason::RuleConflict,
        DeferReason::UnknownEffect,
    ];

    /// The wire code. `parse(r.as_str()) == Some(r)` for every `r`.
    pub const fn as_str(self) -> &'static str {
        match self {
            DeferReason::OwnershipUnclear => "ownership_unclear",
            DeferReason::ConsentMissing => "consent_missing",
            DeferReason::NoPermissibleOption => "no_permissible_option",
            DeferReason::RuleConflict => "rule_conflict",
            DeferReason::UnknownEffect => "unknown_effect",
        }
    }

    /// Exact, case-sensitive inverse of [`DeferReason::as_str`]; `None` for anything else.
    pub fn parse(s: &str) -> Option<DeferReason> {
        DeferReason::ALL.into_iter().find(|r| r.as_str() == s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_round_trip_and_are_exact() {
        let codes = [
            "ownership_unclear",
            "consent_missing",
            "no_permissible_option",
            "rule_conflict",
            "unknown_effect",
        ];
        assert_eq!(codes.len(), DeferReason::ALL.len());
        for (r, c) in DeferReason::ALL.into_iter().zip(codes) {
            assert_eq!(r.as_str(), c);
            assert_eq!(DeferReason::parse(c), Some(r));
        }
        for bad in [
            "",
            "CONSENT_MISSING",
            "consent_missing ",
            "consent-missing",
            "consent_missing\0",
            "undecidable",
        ] {
            assert_eq!(DeferReason::parse(bad), None, "{bad:?}");
        }
    }
}
