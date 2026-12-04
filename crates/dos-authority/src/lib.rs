//! Decision OS authority layer: signed capabilities, attenuation, non-amplifying
//! delegation and the builtin PDP.
//!
//! Design: `design/authority.md`. Invariants: U-DENY, U-ATTEN, U-CHAIN, U-EXPIRY,
//! U-EPOCH, U-REVOKE (`spec/INVARIANT_MAP.md`). The capability chain model comes from
//! sluicegate (`authgate-kernel/src/tcb/dag.rs`, `engine.rs`), adapted to the spec.
//!
//! No I/O, no clock (time is a parameter), no `unsafe`, no panics on any input.
//!
//! [`verify_chain`] is owned-only (E15): it takes [`TrustAnchors`] (human owner and
//! resource domain per root key). A bare key store, which knows only public keys, does not
//! satisfy it, so there is no unscoped way to verify a chain:
//!
//! ```compile_fail,E0277
//! use dos_core::store::{KeyStore, RevocationSource, StoreError};
//! struct OnlyKeys;
//! impl KeyStore for OnlyKeys {
//!     fn verifying_key(&self, _: &str, _: i64) -> Result<Option<[u8; 32]>, StoreError> {
//!         Ok(None)
//!     }
//! }
//! struct NoRevs;
//! impl RevocationSource for NoRevs {
//!     fn any_revoked(&self, _: &[String], _: i64) -> Result<bool, StoreError> { Ok(false) }
//!     fn min_epoch(&self, _: &str) -> Result<u64, StoreError> { Ok(0) }
//! }
//! let _ = dos_authority::verify_chain(&[], &OnlyKeys, &NoRevs, 0);
//! ```
//!
//! The same call with anchors compiles (and refuses the empty chain):
//!
//! ```
//! use dos_authority::{AuthorityError, TrustAnchor, TrustAnchors};
//! use dos_core::store::{RevocationSource, StoreError};
//! struct Anchors;
//! impl TrustAnchors for Anchors {
//!     fn anchor(&self, _: &str, _: i64) -> Result<Option<TrustAnchor>, StoreError> {
//!         Ok(None)
//!     }
//! }
//! struct NoRevs;
//! impl RevocationSource for NoRevs {
//!     fn any_revoked(&self, _: &[String], _: i64) -> Result<bool, StoreError> { Ok(false) }
//!     fn min_epoch(&self, _: &str) -> Result<u64, StoreError> { Ok(0) }
//! }
//! let r = dos_authority::verify_chain(&[], &Anchors, &NoRevs, 0);
//! assert_eq!(r.unwrap_err(), AuthorityError::EmptyChain);
//! ```
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod anchor;
pub mod cap;
pub mod chain;
pub mod error;
pub mod mint;
pub mod pdp;
pub mod revocation;

pub use anchor::{OwnerKind, TrustAnchor, TrustAnchors};
pub use cap::{CapId, Capability, Link, Right, RightSet, SignedCapability};
pub use chain::{ValidChain, verify_chain};
pub use error::AuthorityError;
pub use mint::{Grant, delegate, issue_root};
pub use pdp::{AuthorityDecision, BuiltinPdp, Request};
