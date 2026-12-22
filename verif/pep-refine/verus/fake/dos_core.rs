//! LOCAL Verus stand-in for the three dos-core enums the gate uses. Same variants, same
//! order, same derives as crates/dos-core/src/{verdict,store}.rs (only name/type resolution
//! needs them; their bodies are not part of any proof). CI runs Verus on the real crate.
pub mod verdict {
    #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
    pub enum Verdict {
        Allow,
        Limit,
        Contain,
        Defer,
        Deny,
    }
}
pub mod store {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum StoreError {
        Unavailable,
        InvalidInput,
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Spend {
        First,
        AlreadySpent,
    }
}
