//! Proof-carrying decisions for Formal Core v2 (`spec/formal-core-v2.md` section 6, Lean model
//! `formal/core-v2/CoreV2.lean`). Design: `design/derivation.md`.
//!
//! * [`model`]: the facts, the request and one predicate per CoreV2.lean definition.
//! * [`evaluate`]: UNTRUSTED reference evaluator. Decides like `CoreV2.evaluate` and emits a
//!   [`Derivation`].
//! * [`check`]: TRUSTED checker. Replays a derivation step by step against the policy and the
//!   fact set, never searches, never trusts the claimed conclusion, and refuses anything it
//!   cannot re-derive.

mod check;
mod derivation;
mod eval;
pub mod model;

pub use check::{CheckError, MAX_PREMISES, MAX_STEPS, check};
pub use derivation::{Derivation, Fact, Step, rule};
pub use eval::evaluate;
pub use model::{DeferReason, DenyReason, Facts, Policy, RULE_SET, Request, Verdict};
