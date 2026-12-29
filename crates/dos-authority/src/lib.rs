//! Decision OS authority layer: signed capabilities, attenuation, non-amplifying
//! delegation and the builtin PDP.
//!
//! Design: `design/authority.md`. Invariants: U-DENY, U-ATTEN, U-CHAIN, U-EXPIRY,
//! U-EPOCH, U-REVOKE (`spec/INVARIANT_MAP.md`). Revocation (holder-only, cascade,
//! attested disqualification, append-only log): `design/revocation.md`. The capability chain model comes from
//! sluicegate (`authgate-kernel/src/tcb/dag.rs`, `engine.rs`), adapted to the spec.
//!
//! No I/O, no clock (time is a parameter), no `unsafe`, no panics on any input.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod anchor;
pub mod attest;
pub mod cap;
pub mod chain;
pub mod error;
pub mod log;
pub mod mint;
pub mod pdp;
pub mod revocation;

pub use anchor::{OwnerKind, TrustAnchor, TrustAnchors};
pub use attest::{
    Attestors, Determination, DisqualificationNotice, SignedDisqualification, SignedRotation,
};
pub use cap::{CapId, Capability, Link, Right, RightSet, SignedCapability};
pub use chain::{
    ValidChain, authenticate_chain, chain_principals, verify_chain, verify_chain_live,
    verify_chain_owned,
};
pub use error::AuthorityError;
pub use log::{Accepted, Entry, Record, RevocationLog};
pub use mint::{Grant, delegate, issue_root};
pub use pdp::{AuthorityDecision, BuiltinPdp, Request};
pub use revocation::SignedRevocation;
