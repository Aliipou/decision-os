//! Why a record was refused. A refused record changes nothing. `code()` is stable.

macro_rules! rejects {
    ($($v:ident => $c:literal,)*) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
        pub enum Reject { $($v,)* }
        impl Reject {
            pub const fn code(self) -> &'static str {
                match self { $(Reject::$v => $c,)* }
            }
        }
    };
}

rejects! {
    BadShape => "bad_shape",
    BadValue => "bad_value",
    NotEvidence => "not_evidence",
    WrongRegistry => "wrong_registry",
    StaleVersion => "stale_version",
    TimeWentBack => "time_went_back",
    GenesisOnlyFirst => "genesis_only_first",
    BadSignature => "bad_signature",
    DuplicateSigner => "duplicate_signer",
    UnknownSigner => "unknown_signer",
    MissingSignature => "missing_signature",
    SignerNotLiving => "signer_not_living",
    AttestorQuorum => "attestor_quorum",
    AlreadyRegistered => "already_registered",
    UnknownParty => "unknown_party",
    NotLiving => "not_living",
    LookThrough => "look_through_rejected",
    Commons => "commons_not_appropriable",
    NoTitle => "no_title",
    Disputed => "disputed",
    ChallengeWindow => "challenge_window",
    Estate => "estate",
    NotHolder => "not_holder",
    NotParty => "not_party",
    AlreadyClaimed => "already_claimed",
    NotDisputedOrEstate => "not_disputed_or_estate",
    ArbiterNotAppointed => "arbiter_not_appointed",
    NoWill => "no_will",
    NotDead => "not_dead",
    NotJoint => "not_joint",
    NoMandate => "no_mandate",
    BadChain => "bad_chain",
    ChainScope => "chain_scope",
    StoreUnavailable => "store_unavailable",
}
