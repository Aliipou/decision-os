//! Decision OS consent v2: a valid consent is an evidenced, signed record that is
//!
//! - bound to the kernel fingerprint of one request (per-act), or to the request's scope for
//!   a term-bound standing consent with a termination clause (TD8.3);
//! - signed over the digest of a rendering the kernel computes deterministically from the
//!   canonical request, the typed disclosure manifest and the terms, never from model or
//!   requester prose, within a legibility bound (what you see is what you sign);
//! - backed by a requester disclosure manifest (material risks, deferred costs, coupled
//!   obligations) attested complete; omission voids it mechanically, falsity through a
//!   k-of-n fraud finding;
//! - of the waivable right class: anything touching an inalienable right is refused even
//!   when signed;
//! - given by a registered human with an identity provider's capacity attestation at consent
//!   time and at decision time; a model, machine or agent is never a principal;
//! - revocable at will, future-only; voidable for fraud; and disavowable through an
//!   out-of-band duress channel that turns pending and future uses into DEFER.
//!
//! Design: `design/consent.md`. Spec: `spec/consent-v2.md`. Lean: the `ConsentV2` block of
//! `formal/core-v2/CoreV2.lean`. The semantic part (real free will, real absence of coercion,
//! real understanding) is an assumption (deviation D3), not something this crate decides.
//!
//! No I/O, no clock (time is a parameter), no `unsafe`, no panics on any input.
// Unit tests link std: `gate_equiv.rs` mounts the integration-test world (`tests/common`).
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;
// `tests/common` names this crate `dos_consent`.
#[cfg(test)]
extern crate self as dos_consent;

pub mod disclosure;
pub mod error;
pub mod gate;
pub mod legit;
pub mod record;
pub mod render;
pub mod request;

pub use disclosure::{
    Cost, Disclosure, Obligation, ObligationCode, Required, Risk, RiskCode, SignedDisclosure,
};
pub use error::Refusal;
pub use gate::{
    ConsentDecision, ConsentSources, Needs, PrincipalEntry, Registry, Reliance, UseLog, consume,
    decide, needed,
};
pub use record::{
    Binding, Capacity, Consent, DisavowScope, Disavowal, FraudFinding, FraudKind, PrincipalKind,
    ReceivedDisavowal, ReceivedRevocation, Revocation, RightClass, Settlement, SignedCapacity,
    SignedConsent, Termination, revocation_effective,
};
pub use render::{Rendering, Terms, render};
pub use request::Canonical;

#[cfg(kani)]
mod proofs {
    use crate::record::revocation_effective;

    /// A revocation is never effective before its receipt (future-only), and never before
    /// the time the person stated.
    #[kani::proof]
    fn revocation_is_future_only() {
        let stated: i64 = kani::any();
        let received: i64 = kani::any();
        let e = revocation_effective(stated, received);
        assert!(e >= received && e >= stated);
        assert!(e == received || e == stated);
    }
}
