//! The attenuation core of the authority layer: the decisions `chain::verify_inner` and the
//! builtin PDP take once the bytes have been parsed and the signatures checked. Lean model:
//! `formal/authority/Authority.lean` (`covers`, `Narrower`, `attenuates`, `linksOk`, `verify`,
//! `grants`).
//!
//! The shell (`chain.rs`, `pdp.rs`) reads the facts (rights as one flag per right, resources in
//! parsed normal form, the three link-binding comparisons, each link's expiry and epoch) and
//! takes every verdict from the functions below.
//!
//! Proved twice on THIS file (status/refine-authority.md):
//! - Lean, on the Aeneas extraction of this module: `formal/authority-aeneas/Refinement.lean`
//!   proves that every function here returns (no panic, no divergence) exactly the value of
//!   its `Authority.lean` counterpart, and derives `attenuates_monotone` and
//!   `grants_within_root` for the extracted code.
//! - Verus, from the specs written next to the code (attribute style). Every annotation is
//!   gated on `cfg(verus_keep_ghost)`, which only the Verus driver sets: a cargo build drops the
//!   attributes and the `verus!` block before type checking.
//!
//! The code stays inside the subset Aeneas translates: enums, structs of flags, `match`, `if`,
//! structural recursion over owned lists (`Box`), integer comparisons; no closures, iterators,
//! traits, strings or arithmetic.

use alloc::boxed::Box;

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// A set of rights, one flag per right (Lean `List Right` up to order).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rights {
    pub delegate: bool,
    pub execute: bool,
    pub model_invoke: bool,
    pub network: bool,
    pub policy_modify: bool,
    pub read: bool,
    pub spawn: bool,
    pub write: bool,
}

/// The bytes of a resource name (Lean `List Nat`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
// No derives: Verus rejects derived impls on a recursive type.
pub enum Bytes {
    Nil,
    Cons(u8, Box<Bytes>),
}

/// A resource item in normal form (Lean `Res`): `Exact(s)` for `s`, `Pat(p)` for `p*`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Res {
    Exact(Bytes),
    Pat(Bytes),
}

/// The resource items of a capability (Lean `List Res`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Scope {
    Nil,
    Cons(Res, Box<Scope>),
}

/// What attenuation reads of one capability.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct Body {
    pub rights: Rights,
    pub scope: Scope,
    pub expires: i64,
    pub epoch: u64,
}

/// Expiry and epoch of every link of a chain, root first.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Lives {
    Nil,
    Cons(i64, u64, Box<Lives>),
}

/// Why a link is refused (mapped 1:1 onto `AuthorityError` by the shell).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttnError {
    ParentMismatch,
    KidMismatch,
    IssuerNotParentSubject,
    ParentLacksDelegate,
    RightsAmplified,
    ResourcesAmplified,
    ExpiryExtended,
    EpochLowered,
}

/// Equal byte strings.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(b =>
    ensures b == s_bytes_eq(*a, *c),
    decreases a,
))]
pub fn bytes_eq(a: &Bytes, c: &Bytes) -> bool {
    match a {
        Bytes::Nil => match c {
            Bytes::Nil => true,
            Bytes::Cons(_, _) => false,
        },
        Bytes::Cons(x, xs) => match c {
            Bytes::Nil => false,
            Bytes::Cons(y, ys) => {
                if *x == *y {
                    bytes_eq(xs, ys)
                } else {
                    false
                }
            }
        },
    }
}

/// `p` is a prefix of `s` (Lean `isPrefix`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(b =>
    ensures b == s_is_prefix(*p, *s),
    decreases p,
))]
pub fn is_prefix(p: &Bytes, s: &Bytes) -> bool {
    match p {
        Bytes::Nil => true,
        Bytes::Cons(x, xs) => match s {
            Bytes::Nil => false,
            Bytes::Cons(y, ys) => {
                if *x == *y {
                    is_prefix(xs, ys)
                } else {
                    false
                }
            }
        },
    }
}

/// Resource coverage (Lean `covers`): an exact item covers only itself; a pattern `p*` covers
/// every item (exact or pattern) that starts with `p`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(b =>
    ensures b == s_covers(*parent, *child),
))]
pub fn covers(parent: &Res, child: &Res) -> bool {
    match parent {
        Res::Exact(a) => match child {
            Res::Exact(b) => bytes_eq(a, b),
            Res::Pat(_) => false,
        },
        Res::Pat(p) => match child {
            Res::Exact(s) => is_prefix(p, s),
            Res::Pat(q) => is_prefix(p, q),
        },
    }
}

/// Some item of `scope` covers `item` (Lean `scopeCovers`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(b =>
    ensures b == s_scope_covers(*scope, *item),
    decreases scope,
))]
pub fn scope_covers(scope: &Scope, item: &Res) -> bool {
    match scope {
        Scope::Nil => false,
        Scope::Cons(q, tl) => {
            if covers(q, item) {
                true
            } else {
                scope_covers(tl, item)
            }
        }
    }
}

/// Every item of `child` is covered by some item of `parent`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(b =>
    ensures b == s_scope_within(*child, *parent),
    decreases child,
))]
pub fn scope_within(child: &Scope, parent: &Scope) -> bool {
    match child {
        Scope::Nil => true,
        Scope::Cons(s, tl) => {
            if scope_covers(parent, s) {
                scope_within(tl, parent)
            } else {
                false
            }
        }
    }
}

/// `a` implies `b`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (a ==> b),
))]
fn implies(a: bool, b: bool) -> bool {
    !a || b
}

/// Every right of `child` is a right of `parent`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(b =>
    ensures b == s_rights_subset(*child, *parent),
))]
pub fn rights_subset(child: &Rights, parent: &Rights) -> bool {
    implies(child.delegate, parent.delegate)
        && implies(child.execute, parent.execute)
        && implies(child.model_invoke, parent.model_invoke)
        && implies(child.network, parent.network)
        && implies(child.policy_modify, parent.policy_modify)
        && implies(child.read, parent.read)
        && implies(child.spawn, parent.spawn)
        && implies(child.write, parent.write)
}

/// `child` narrows `parent` in every dimension, and `parent` may delegate (Lean `attenuates`;
/// Rust check order: DELEGATE, rights, resources, expiry, epoch).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == s_attenuation(*parent, *child),
))]
pub fn attenuation(parent: &Body, child: &Body) -> Option<AttnError> {
    if !parent.rights.delegate {
        return Some(AttnError::ParentLacksDelegate);
    }
    if !rights_subset(&child.rights, &parent.rights) {
        return Some(AttnError::RightsAmplified);
    }
    if !scope_within(&child.scope, &parent.scope) {
        return Some(AttnError::ResourcesAmplified);
    }
    if child.expires > parent.expires {
        return Some(AttnError::ExpiryExtended);
    }
    if child.epoch < parent.epoch {
        return Some(AttnError::EpochLowered);
    }
    None
}

/// The context binding of a delegated link to its parent (Lean `linksOk`, first two
/// conjuncts): its `parent` field is the computed id of the link before it, its issuer key is
/// the key of its stated kid, and that kid is the parent's subject (AT-5.1).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == s_link_binding(parent_is_prev, issuer_is_kid, kid_is_parent_subject),
))]
pub fn link_binding(
    parent_is_prev: bool,
    issuer_is_kid: bool,
    kid_is_parent_subject: bool,
) -> Option<AttnError> {
    if !parent_is_prev {
        return Some(AttnError::ParentMismatch);
    }
    if !issuer_is_kid {
        return Some(AttnError::KidMismatch);
    }
    if !kid_is_parent_subject {
        return Some(AttnError::IssuerNotParentSubject);
    }
    None
}

/// Some link is at or past its expiry at `now` (refused at and after expiry).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(b =>
    ensures b == s_any_expired(now, *l),
    decreases l,
))]
pub fn any_expired(now: i64, l: &Lives) -> bool {
    match l {
        Lives::Nil => false,
        Lives::Cons(expires, _, tl) => {
            if now >= *expires {
                true
            } else {
                any_expired(now, tl)
            }
        }
    }
}

/// Some link is below the authoritative minimum epoch.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(b =>
    ensures b == s_any_stale(min_epoch, *l),
    decreases l,
))]
pub fn any_stale(min_epoch: u64, l: &Lives) -> bool {
    match l {
        Lives::Nil => false,
        Lives::Cons(_, epoch, tl) => {
            if *epoch < min_epoch {
                true
            } else {
                any_stale(min_epoch, tl)
            }
        }
    }
}

// ── Verus specification (status/refine-authority.md) ──────────────────────────────────────────
// Written as the rules of Authority.lean read: plain recursive predicates over the same types.
#[cfg(verus_keep_ghost)]
verus! {

pub open spec fn s_bytes_eq(a: Bytes, c: Bytes) -> bool
    decreases a,
{
    match a {
        Bytes::Nil => match c {
            Bytes::Nil => true,
            Bytes::Cons(_, _) => false,
        },
        Bytes::Cons(x, xs) => match c {
            Bytes::Nil => false,
            Bytes::Cons(y, ys) => x == y && s_bytes_eq(*xs, *ys),
        },
    }
}

pub open spec fn s_is_prefix(p: Bytes, s: Bytes) -> bool
    decreases p,
{
    match p {
        Bytes::Nil => true,
        Bytes::Cons(x, xs) => match s {
            Bytes::Nil => false,
            Bytes::Cons(y, ys) => x == y && s_is_prefix(*xs, *ys),
        },
    }
}

pub open spec fn s_covers(p: Res, c: Res) -> bool {
    match p {
        Res::Exact(a) => match c {
            Res::Exact(b) => s_bytes_eq(a, b),
            Res::Pat(_) => false,
        },
        Res::Pat(q) => match c {
            Res::Exact(s) => s_is_prefix(q, s),
            Res::Pat(s) => s_is_prefix(q, s),
        },
    }
}

pub open spec fn s_scope_covers(sc: Scope, x: Res) -> bool
    decreases sc,
{
    match sc {
        Scope::Nil => false,
        Scope::Cons(q, tl) => s_covers(q, x) || s_scope_covers(*tl, x),
    }
}

pub open spec fn s_scope_within(c: Scope, p: Scope) -> bool
    decreases c,
{
    match c {
        Scope::Nil => true,
        Scope::Cons(s, tl) => s_scope_covers(p, s) && s_scope_within(*tl, p),
    }
}

pub open spec fn s_rights_subset(c: Rights, p: Rights) -> bool {
    (c.delegate ==> p.delegate) && (c.execute ==> p.execute)
        && (c.model_invoke ==> p.model_invoke) && (c.network ==> p.network)
        && (c.policy_modify ==> p.policy_modify) && (c.read ==> p.read)
        && (c.spawn ==> p.spawn) && (c.write ==> p.write)
}

/// The Lean `attenuates` with the Rust error order.
pub open spec fn s_attenuation(p: Body, c: Body) -> Option<AttnError> {
    if !p.rights.delegate {
        Some(AttnError::ParentLacksDelegate)
    } else if !s_rights_subset(c.rights, p.rights) {
        Some(AttnError::RightsAmplified)
    } else if !s_scope_within(c.scope, p.scope) {
        Some(AttnError::ResourcesAmplified)
    } else if !(c.expires <= p.expires) {
        Some(AttnError::ExpiryExtended)
    } else if !(p.epoch <= c.epoch) {
        Some(AttnError::EpochLowered)
    } else {
        None
    }
}

pub open spec fn s_link_binding(parent_is_prev: bool, issuer_is_kid: bool, kid_is_subject: bool)
    -> Option<AttnError>
{
    if !parent_is_prev {
        Some(AttnError::ParentMismatch)
    } else if !issuer_is_kid {
        Some(AttnError::KidMismatch)
    } else if !kid_is_subject {
        Some(AttnError::IssuerNotParentSubject)
    } else {
        None
    }
}

pub open spec fn s_any_expired(now: i64, l: Lives) -> bool
    decreases l,
{
    match l {
        Lives::Nil => false,
        Lives::Cons(e, _, tl) => e <= now || s_any_expired(now, *tl),
    }
}

pub open spec fn s_any_stale(m: u64, l: Lives) -> bool
    decreases l,
{
    match l {
        Lives::Nil => false,
        Lives::Cons(_, ep, tl) => ep < m || s_any_stale(m, *tl),
    }
}

/// A valid child is never more permissive than its parent (Lean `attenuates_monotone`, here on
/// the Verus spec): the parent holds DELEGATE, and rights, scope, expiry and epoch narrow.
pub proof fn lemma_attenuation_monotone(p: Body, c: Body)
    requires s_attenuation(p, c) == Option::<AttnError>::None,
    ensures
        p.rights.delegate,
        s_rights_subset(c.rights, p.rights),
        s_scope_within(c.scope, p.scope),
        c.expires <= p.expires,
        p.epoch <= c.epoch,
{
}

} // verus!
