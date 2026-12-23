//! The shell side of [`crate::attn`]: reads the facts the attenuation core decides on from
//! parsed capabilities. Nothing here decides; every verdict comes from `attn`.
//!
//! Resources are put in the normal form of `formal/authority/Authority.lean`: `p*` is
//! `Pat(p)`, anything else is `Exact`. On valid resources (`cap::resource_is_valid`: `*` only
//! as the last byte, which `Capability::new` enforces; a request resource has no `*`) this
//! makes `attn::covers` equal to `cap::covers` (tested in `chain::equiv`).

use alloc::boxed::Box;
use alloc::string::String;

use crate::attn::{AttnError, Body, Bytes, Lives, Res, Rights, Scope};
use crate::cap::{Capability, Right, RightSet, SignedCapability};
use crate::error::AuthorityError;

/// One flag per right.
pub(crate) fn rights_of(s: RightSet) -> Rights {
    Rights {
        delegate: s.contains(Right::Delegate),
        execute: s.contains(Right::Execute),
        model_invoke: s.contains(Right::ModelInvoke),
        network: s.contains(Right::Network),
        policy_modify: s.contains(Right::PolicyModify),
        read: s.contains(Right::Read),
        spawn: s.contains(Right::Spawn),
        write: s.contains(Right::Write),
    }
}

fn bytes_of(b: &[u8]) -> Bytes {
    let mut out = Bytes::Nil;
    for x in b.iter().rev() {
        out = Bytes::Cons(*x, Box::new(out));
    }
    out
}

/// A resource item in normal form.
pub(crate) fn res_of(r: &str) -> Res {
    match r.strip_suffix('*') {
        Some(prefix) => Res::Pat(bytes_of(prefix.as_bytes())),
        None => Res::Exact(bytes_of(r.as_bytes())),
    }
}

/// The resource items, in order.
pub(crate) fn scope_of(rs: &[String]) -> Scope {
    let mut out = Scope::Nil;
    for r in rs.iter().rev() {
        out = Scope::Cons(res_of(r), Box::new(out));
    }
    out
}

/// What attenuation reads of a capability.
pub(crate) fn body_of(c: &Capability) -> Body {
    Body {
        rights: rights_of(c.rights()),
        scope: scope_of(c.resources()),
        expires: c.expires_at_ms(),
        epoch: c.epoch(),
    }
}

/// Expiry and epoch of every link, root first.
pub(crate) fn lives_of(chain: &[SignedCapability]) -> Lives {
    let mut out = Lives::Nil;
    for l in chain.iter().rev() {
        let c = l.capability();
        out = Lives::Cons(c.expires_at_ms(), c.epoch(), Box::new(out));
    }
    out
}

pub(crate) fn error_of(e: AttnError) -> AuthorityError {
    match e {
        AttnError::ParentMismatch => AuthorityError::ParentMismatch,
        AttnError::KidMismatch => AuthorityError::KidMismatch,
        AttnError::IssuerNotParentSubject => AuthorityError::IssuerNotParentSubject,
        AttnError::ParentLacksDelegate => AuthorityError::ParentLacksDelegate,
        AttnError::RightsAmplified => AuthorityError::RightsAmplified,
        AttnError::ResourcesAmplified => AuthorityError::ResourcesAmplified,
        AttnError::ExpiryExtended => AuthorityError::ExpiryExtended,
        AttnError::EpochLowered => AuthorityError::EpochLowered,
    }
}
