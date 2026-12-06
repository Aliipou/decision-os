//! The derivation format: a claimed verdict plus a flat list of rule applications.
//!
//! Each step names a rule and refers to its premises by the index of an EARLIER step, so a
//! well-formed derivation is a DAG in topological order; a reference to the step itself or to
//! a later one is a cycle and is refused. A step carries no conclusion: the checker computes
//! it. Leaves are `fact` steps that cite one positive fact by value; the checker looks the
//! value up in the fact set (closed world: a fact not in the set does not exist). Negated
//! literals (revocations, consent revocations, denies) never appear: absence has no proof
//! object, the checker queries those blocking sources itself (spec section 6 step 4).

use crate::model::{Consent, Grant, Id, Verdict};

/// Rule names. Each is the CoreV2.lean definition the checker step implements.
pub mod rule {
    /// A positive fact: membership in a `CoreV2.DB` list.
    pub const FACT: &str = "fact";
    /// `CoreV2.RootLink` (ChainOK of a one-grant chain).
    pub const ROOT_LINK: &str = "root_link";
    /// `CoreV2.Link` (ChainOK `g :: p :: rest`).
    pub const LINK: &str = "link";
    /// `CoreV2.Authorized`.
    pub const AUTHORIZED: &str = "authorized";
    /// `CoreV2.Trusted`.
    pub const TRUSTED: &str = "trusted";
    /// `CoreV2.OwnershipClear`.
    pub const OWNERSHIP_CLEAR: &str = "ownership_clear";
    /// `CoreV2.ValidConsent`.
    pub const VALID_CONSENT: &str = "valid_consent";
    /// `CoreV2.ConsentsOK`.
    pub const CONSENTS_OK: &str = "consents_ok";
    /// Row 7 of `CoreV2.evaluate` (`evaluate_allow_iff`).
    pub const ALLOW: &str = "allow";
    /// Every rule name, for tests.
    pub const ALL: [&str; 9] = [
        FACT,
        ROOT_LINK,
        LINK,
        AUTHORIZED,
        TRUSTED,
        OWNERSHIP_CLEAR,
        VALID_CONSENT,
        CONSENTS_OK,
        ALLOW,
    ];
}

/// A positive fact cited by a `fact` step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fact {
    Person(Id),
    /// `(machine, owner)`.
    Machine(Id, Id),
    /// `(resource, holder)`.
    Title(Id, Id),
    Grant(Grant),
    Consent(Consent),
}

/// One rule application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    pub rule: String,
    /// Indices of earlier steps, in the order the rule's body lists them.
    pub premises: Vec<usize>,
    /// Only for `fact` steps.
    pub fact: Option<Fact>,
}

/// A decision with its proof. `claim` is what the producer says; the checker never trusts it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Derivation {
    pub rules: String,
    pub claim: Verdict,
    pub steps: Vec<Step>,
}
