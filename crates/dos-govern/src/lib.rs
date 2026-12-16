//! Decision OS governance: workstream G of the 2026-12-15 judge synthesis.
//!
//! - [`amend`]: amendment bundles to the derived policy layer. Conservative extensions of the
//!   entrenched core only, with a machine-checked Lean witness, time-locked loosening,
//!   immediate tightening, vested grants never reduced without their grantor (E42), and
//!   rights-clarity non-regression (E39). Design: `design/amendment.md`.
//! - [`votable`]: typed votable domains; votes bind only consenters, void over owned objects.
//! - [`clarity`]: the rights-clarity gate for registry transitions (E39).
//! - [`federation`]: constitution-hash handshake, nested scopes, pledges, exit and export.
//!   Design: `design/federation.md`.
//! - [`issuers`]: plural issuers (k of n, k >= 2); no single authority.
//!
//! Each rule is the Rust form of a definition in `formal/core-v2/Amendment.lean` or
//! `formal/core-v2/Federation.lean`; the entrenched ones are pinned by
//! `scripts/entrenched_gate.py`.
#![forbid(unsafe_code)]

pub mod amend;
pub mod clarity;
pub mod constitution;
mod error;
pub mod federation;
pub mod issuers;
pub mod json;
pub mod policy;
pub mod sig;
pub mod votable;
pub mod witness;

pub use error::GovError;
