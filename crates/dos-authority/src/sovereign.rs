//! No superuser over an owner's objects (workstream D, `design/nosuper.md`, J2-17, J5-20,
//! J7-29).
//!
//! [`crate::verify_chain_owned`] accepts any human anchor whose domain covers the root. Two
//! anchors may claim overlapping domains, so an operator registered as a human with domain
//! `*` would be a root over every owner's objects. [`verify_chain_sovereign`] closes that:
//! the chain's root kid must be *the* registered owner of the exact resource acted on,
//! according to the authoritative [`Ownership`] registry, and an infrastructure key
//! (operator, admin, gateway, model vendor, per [`PrivilegedKeys`]) is never a root over a
//! resource it does not own. An operator acts on an owner's object only as a delegate in a
//! chain the owner rooted, with what the owner granted, attenuated, revocable.
//!
//! Unknown owner: DEFER (E36: an unknown party gives DEFER, never ALLOW). Every other
//! refusal: DENY. A store error: refusal (fail closed). There is no override argument,
//! role or flag: no role makes any check here pass.

use alloc::string::String;

use dos_core::store::{RevocationSource, StoreError};
use dos_core::verdict::Verdict;

use crate::anchor::TrustAnchors;
use crate::chain::{ValidChain, verify_chain_owned};
use crate::error::AuthorityError;
use crate::pdp::{AuthorityDecision, BuiltinPdp, Request};

/// Infrastructure roles. None of them carries authority over an owner's objects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Operator,
    Admin,
    Gateway,
    ModelVendor,
}

/// The authoritative ownership registry (attested; see `attest.rs`). `owner_of` is the kid
/// (hex) of the one root key that owns `resource`, `None` if nobody is registered.
pub trait Ownership {
    fn owner_of(&self, resource: &str, now_unix_ms: i64) -> Result<Option<String>, StoreError>;
}

/// Which kids belong to infrastructure. `None`: not an infrastructure key.
pub trait PrivilegedKeys {
    fn role(&self, kid: &str) -> Result<Option<Role>, StoreError>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SovereigntyError {
    /// The chain itself failed (`verify_chain_owned`).
    Chain(AuthorityError),
    /// No registered owner for the resource (DEFER).
    OwnerUnknown,
    /// The chain is rooted at someone other than the resource's owner.
    NotResourceOwner,
    /// An infrastructure key is the root over a resource it does not own.
    PrivilegedOverride(Role),
    /// The leaf does not cover the resource.
    ResourceNotCovered,
    /// A registry could not answer.
    StoreUnavailable,
}

impl SovereigntyError {
    pub fn code(&self) -> &'static str {
        match self {
            SovereigntyError::Chain(e) => e.code(),
            SovereigntyError::OwnerUnknown => "owner_unknown",
            SovereigntyError::NotResourceOwner => "not_resource_owner",
            SovereigntyError::PrivilegedOverride(_) => "privileged_override",
            SovereigntyError::ResourceNotCovered => "resource_not_covered",
            SovereigntyError::StoreUnavailable => "store_unavailable",
        }
    }

    /// DEFER only for an unknown owner; everything else DENY.
    pub fn verdict(&self) -> Verdict {
        match self {
            SovereigntyError::OwnerUnknown => Verdict::Defer,
            _ => Verdict::Deny,
        }
    }
}

/// `verify_chain_owned`, then: the leaf covers `resource`, `resource` has a registered
/// owner, and the chain's root kid is that owner. A privileged key that is not the owner is
/// reported as [`SovereigntyError::PrivilegedOverride`] (the refusal is the same; the code
/// tells the audit log an override was attempted).
pub fn verify_chain_sovereign<A, R, O, P>(
    chain: &[crate::cap::SignedCapability],
    anchors: &A,
    revocations: &R,
    ownership: &O,
    privileged: &P,
    resource: &str,
    now_unix_ms: i64,
) -> Result<ValidChain, SovereigntyError>
where
    A: TrustAnchors + ?Sized,
    R: RevocationSource + ?Sized,
    O: Ownership + ?Sized,
    P: PrivilegedKeys + ?Sized,
{
    let valid = verify_chain_owned(chain, anchors, revocations, now_unix_ms)
        .map_err(SovereigntyError::Chain)?;
    if !valid.leaf().covers(resource) {
        return Err(SovereigntyError::ResourceNotCovered);
    }
    let owner = ownership
        .owner_of(resource, now_unix_ms)
        .map_err(|_| SovereigntyError::StoreUnavailable)?
        .ok_or(SovereigntyError::OwnerUnknown)?;
    let root = valid.root_kid().to_hex();
    if root != owner {
        let role = privileged
            .role(&root)
            .map_err(|_| SovereigntyError::StoreUnavailable)?;
        return Err(match role {
            Some(r) => SovereigntyError::PrivilegedOverride(r),
            None => SovereigntyError::NotResourceOwner,
        });
    }
    Ok(valid)
}

/// The builtin PDP with the sovereignty rule in front: the owner-domain chain check, the
/// resource's registered owner as the root, then the PDP's request checks.
#[allow(clippy::too_many_arguments)]
pub fn decide_sovereign<A, R, O, P>(
    pdp: &BuiltinPdp,
    chain: &[crate::cap::SignedCapability],
    request: &Request<'_>,
    anchors: &A,
    revocations: &R,
    ownership: &O,
    privileged: &P,
    now_unix_ms: i64,
) -> (Verdict, &'static str)
where
    A: TrustAnchors + ?Sized,
    R: RevocationSource + ?Sized,
    O: Ownership + ?Sized,
    P: PrivilegedKeys + ?Sized,
{
    if let Err(e) = verify_chain_sovereign(
        chain,
        anchors,
        revocations,
        ownership,
        privileged,
        request.resource,
        now_unix_ms,
    ) {
        return (e.verdict(), e.code());
    }
    let AuthorityDecision {
        verdict, reason, ..
    } = pdp.decide_owned(chain, request, anchors, revocations, now_unix_ms);
    (verdict, reason)
}
