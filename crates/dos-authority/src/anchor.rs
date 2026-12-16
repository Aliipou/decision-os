//! Owner domains on trust anchors (OWNER-DOMAIN, `design/owner-domain.md`).
//!
//! A trust anchor is a root key plus the resources its owner owns and whether the owner
//! is a human or a machine. A chain is valid under [`crate::verify_chain_owned`] only if
//! the anchor is a human's, its domain is well formed and non-empty, and every resource
//! of the root capability is covered by the domain. Attenuation then keeps every later
//! link inside the domain.

use alloc::string::String;
use alloc::vec::Vec;

use dos_core::store::StoreError;

use crate::cap::{MAX_RESOURCES, covers, resource_is_valid};
use crate::error::AuthorityError;

/// Who owns the anchor key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnerKind {
    /// A person (or an organization of persons): may be the ultimate authority.
    Human,
    /// A machine: never a root. A machine cannot be the ultimate authority over a human.
    Machine,
}

/// A trusted root key with the domain its owner owns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustAnchor {
    /// The 32-byte Ed25519 public key.
    pub key: [u8; 32],
    /// Resource scope patterns (trailing-`*` prefix syntax). Must be non-empty. An owner
    /// of everything must write `*` explicitly.
    pub domain: Vec<String>,
    pub kind: OwnerKind,
}

/// Trusted anchors by key id. Unknown kid means not trusted. An error means "could not
/// establish the fact" and refuses. Lives here, not in `dos-core`, so `KeyStore` stays
/// source compatible.
pub trait TrustAnchors {
    fn anchor(&self, kid: &str, now_unix_ms: i64) -> Result<Option<TrustAnchor>, StoreError>;
}

/// Every refusal an anchor can cause for a root with `root_resources`.
pub(crate) fn check_owner(
    kind: OwnerKind,
    domain: &[String],
    root_resources: &[String],
) -> Result<(), AuthorityError> {
    if kind != OwnerKind::Human {
        return Err(AuthorityError::MachineRoot);
    }
    if domain.is_empty() {
        return Err(AuthorityError::EmptyDomain);
    }
    if domain.len() > MAX_RESOURCES || !domain.iter().all(|d| resource_is_valid(d)) {
        return Err(AuthorityError::BadDomain);
    }
    let inside = root_resources
        .iter()
        .all(|r| domain.iter().any(|d| covers(d, r)));
    if !inside {
        return Err(AuthorityError::RootOutsideDomain);
    }
    Ok(())
}
