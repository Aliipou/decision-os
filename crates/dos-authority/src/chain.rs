//! Delegation chain validation (U-CHAIN, U-ATTEN, U-EXPIRY, U-EPOCH, U-REVOKE).
//! E16 (APS draft-04 section 4.2): each link has a validity interval
//! `[not_before_ms, expires_at_ms)` that lies inside its parent's, and a delegation budget
//! `remaining` that strictly decreases at every step; `MAX_CHAIN_LEN` stays a hard backstop.
//!
//! Adapted from sluicegate `tcb/dag.rs::validate_chain` and `tcb/engine.rs::verify`:
//! same signature, issuer binding (AT-5.1), resource and rights attenuation and
//! per-link epoch (AT-3.1) checks, plus the gaps closed in KNOWN_GAPS: every link's
//! expiry (SG-5), DELEGATE on every parent (SG-6), a real length bound (SG-7),
//! `verify_strict` only (SG-8), domain separation (SG-9), computed ids (SG-2) and
//! revocation and epoch from a trusted source (SG-1).
//!
//! Check order: `design/authority.md`. The first failure is returned; every failure
//! means DENY. No store is called before every signature has verified.
//!
//! Work is bounded: at most `MAX_CHAIN_LEN` links, each with at most `MAX_RESOURCES`
//! resources, so at most 16 signature checks and 15 * 64 * 64 coverage tests.

use alloc::string::String;
use alloc::vec::Vec;

use dos_core::sign::{Domain, Kid, SignError, VerifyingKey};
use dos_core::store::{KeyStore, RevocationSource};

use crate::anchor::{OwnerKind, TrustAnchors, check_owner};

#[cfg(kani)]
use crate::cap::RightSet;
use crate::cap::{CapId, Capability, Link, MAX_CHAIN_LEN, Right, SignedCapability, covers};
use crate::error::AuthorityError;

/// A chain that passed every check at the given time. Only [`verify_chain`] makes one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidChain {
    root_kid: Kid,
    ids: Vec<CapId>,
    leaf: Capability,
}

impl ValidChain {
    /// The trust anchor the chain is rooted at.
    pub fn root_kid(&self) -> &Kid {
        &self.root_kid
    }
    /// Computed ids, root first.
    pub fn ids(&self) -> &[CapId] {
        &self.ids
    }
    /// The last link: the authority the chain grants.
    pub fn leaf(&self) -> &Capability {
        &self.leaf
    }
}

fn sig_error(e: SignError) -> AuthorityError {
    match e {
        SignError::KidMismatch => AuthorityError::KidMismatch,
        _ => AuthorityError::BadSignature,
    }
}

/// Every resource of `child` is covered by some resource of `parent`.
pub(crate) fn scope_within(child: &[String], parent: &[String]) -> bool {
    child.iter().all(|c| parent.iter().any(|p| covers(p, c)))
}

/// A child never outlives its parent.
pub(crate) fn expiry_narrows(child_ms: i64, parent_ms: i64) -> bool {
    child_ms <= parent_ms
}

/// A child's epoch is never below its parent's.
pub(crate) fn epoch_narrows(child: u64, parent: u64) -> bool {
    child >= parent
}

/// A child never starts before its parent (E16; with `expiry_narrows`, the child's validity
/// interval lies inside the parent's).
pub(crate) fn not_before_narrows(child_ms: i64, parent_ms: i64) -> bool {
    child_ms >= parent_ms
}

/// The parent has budget for one more delegation step (E16: `parent.remaining >= 1`).
pub(crate) fn depth_allows(parent: u8) -> bool {
    parent >= 1
}

/// The child's budget is at most the parent's minus one (E16). False when the parent has
/// no budget, so this alone also refuses an exhausted parent.
pub(crate) fn depth_narrows(child: u8, parent: u8) -> bool {
    parent.checked_sub(1).is_some_and(|max| child <= max)
}

/// `child` narrows `parent` in every dimension, and `parent` may delegate.
fn check_attenuation(parent: &Capability, child: &Capability) -> Result<(), AuthorityError> {
    if !parent.rights().contains(Right::Delegate) {
        return Err(AuthorityError::ParentLacksDelegate);
    }
    if !child.rights().is_subset(parent.rights()) {
        return Err(AuthorityError::RightsAmplified);
    }
    if !scope_within(child.resources(), parent.resources()) {
        return Err(AuthorityError::ResourcesAmplified);
    }
    if !expiry_narrows(child.expires_at_ms(), parent.expires_at_ms()) {
        return Err(AuthorityError::ExpiryExtended);
    }
    if !epoch_narrows(child.epoch(), parent.epoch()) {
        return Err(AuthorityError::EpochLowered);
    }
    if !not_before_narrows(child.not_before_ms(), parent.not_before_ms()) {
        return Err(AuthorityError::NotBeforeLowered);
    }
    if !depth_allows(parent.remaining()) {
        return Err(AuthorityError::DepthExhausted);
    }
    if !depth_narrows(child.remaining(), parent.remaining()) {
        return Err(AuthorityError::DepthExtended);
    }
    Ok(())
}

/// The root key and, under the owned path, its owner kind and domain.
struct RootTrust {
    key: [u8; 32],
    owner: Option<(OwnerKind, Vec<String>)>,
}

/// Validates `chain` (root first) at `now_unix_ms`. The root key is trusted by kid but
/// no owner domain is enforced: the unscoped path, kept for deployments that have not
/// configured domains. Prefer [`verify_chain_owned`].
pub fn verify_chain<K: KeyStore + ?Sized, R: RevocationSource + ?Sized>(
    chain: &[SignedCapability],
    keys: &K,
    revocations: &R,
    now_unix_ms: i64,
) -> Result<ValidChain, AuthorityError> {
    verify_inner(
        chain,
        &|kid| {
            let key = keys
                .verifying_key(kid, now_unix_ms)
                .map_err(|_| AuthorityError::StoreUnavailable)?;
            Ok(key.map(|key| RootTrust { key, owner: None }))
        },
        revocations,
        now_unix_ms,
    )
}

/// Validates `chain` as [`verify_chain`] does and also requires the root anchor to be a
/// human whose non-empty domain covers every root resource (OWNER-DOMAIN). Because each
/// link narrows its parent, the whole chain is then inside the domain.
pub fn verify_chain_owned<A: TrustAnchors + ?Sized, R: RevocationSource + ?Sized>(
    chain: &[SignedCapability],
    anchors: &A,
    revocations: &R,
    now_unix_ms: i64,
) -> Result<ValidChain, AuthorityError> {
    verify_inner(
        chain,
        &|kid| {
            let a = anchors
                .anchor(kid, now_unix_ms)
                .map_err(|_| AuthorityError::StoreUnavailable)?;
            Ok(a.map(|a| RootTrust {
                key: a.key,
                owner: Some((a.kind, a.domain)),
            }))
        },
        revocations,
        now_unix_ms,
    )
}

fn verify_inner<R: RevocationSource + ?Sized>(
    chain: &[SignedCapability],
    root_trust: &dyn Fn(&str) -> Result<Option<RootTrust>, AuthorityError>,
    revocations: &R,
    now_unix_ms: i64,
) -> Result<ValidChain, AuthorityError> {
    // 1. Structure.
    let Some((root, rest)) = chain.split_first() else {
        return Err(AuthorityError::EmptyChain);
    };
    if chain.len() > MAX_CHAIN_LEN {
        return Err(AuthorityError::ChainTooLong);
    }
    if !matches!(root.capability().link(), Link::Root) {
        return Err(AuthorityError::RootNotAnchored);
    }
    if rest
        .iter()
        .any(|l| matches!(l.capability().link(), Link::Root))
    {
        return Err(AuthorityError::UnexpectedRoot);
    }
    for (i, a) in chain.iter().enumerate() {
        if chain
            .iter()
            .skip(i.saturating_add(1))
            .any(|b| b.id() == a.id())
        {
            return Err(AuthorityError::Cycle);
        }
    }

    // 2. Root: trusted key by kid, strict verification.
    let root_kid = *root.capability().kid();
    let root_kid_hex = root_kid.to_hex();
    let trust = root_trust(&root_kid_hex)?.ok_or(AuthorityError::UntrustedRoot)?;
    let root_key =
        VerifyingKey::from_bytes(&trust.key).map_err(|_| AuthorityError::UntrustedRoot)?;
    root_key
        .verify_with_kid(
            Domain::Capability,
            root.body_jcs(),
            root.signature(),
            &root_kid,
        )
        .map_err(sig_error)?;

    // 2b. Owner domain (owned path only): human anchor, well formed non-empty domain,
    // every root resource inside it. Later links narrow the root, so they stay inside.
    if let Some((kind, domain)) = &trust.owner {
        check_owner(*kind, domain, root.capability().resources())?;
    }

    // 3. Every delegated link against its parent.
    let mut prev = root;
    for link in rest {
        let cap = link.capability();
        let Link::Delegated { parent, issuer_key } = cap.link() else {
            return Err(AuthorityError::UnexpectedRoot);
        };
        if parent != prev.id() {
            return Err(AuthorityError::ParentMismatch);
        }
        if issuer_key.kid() != *cap.kid() {
            return Err(AuthorityError::KidMismatch);
        }
        if cap.kid().to_hex() != prev.capability().subject() {
            return Err(AuthorityError::IssuerNotParentSubject);
        }
        issuer_key
            .verify_with_kid(
                Domain::Capability,
                link.body_jcs(),
                link.signature(),
                cap.kid(),
            )
            .map_err(sig_error)?;
        check_attenuation(prev.capability(), cap)?;
        prev = link;
    }

    // 4. Every link is alive at `now`: `not_before_ms <= now < expires_at_ms` (refused at and
    // after expiry, and before the start of the interval).
    if chain
        .iter()
        .any(|l| now_unix_ms >= l.capability().expires_at_ms())
    {
        return Err(AuthorityError::Expired);
    }
    if chain
        .iter()
        .any(|l| now_unix_ms < l.capability().not_before_ms())
    {
        return Err(AuthorityError::NotYetValid);
    }

    // 5. Every link meets the authoritative minimum epoch.
    let min_epoch = revocations
        .min_epoch(&root_kid_hex)
        .map_err(|_| AuthorityError::StoreUnavailable)?;
    if chain.iter().any(|l| l.capability().epoch() < min_epoch) {
        return Err(AuthorityError::StaleEpoch);
    }

    // 6. No link is revoked (computed ids, trusted source).
    let ids: Vec<CapId> = chain.iter().map(|l| *l.id()).collect();
    let id_hex: Vec<String> = ids.iter().map(CapId::to_hex).collect();
    if revocations
        .any_revoked(&id_hex, now_unix_ms)
        .map_err(|_| AuthorityError::StoreUnavailable)?
    {
        return Err(AuthorityError::Revoked);
    }

    Ok(ValidChain {
        root_kid,
        ids,
        leaf: prev.capability().clone(),
    })
}

/// Kani harnesses (bounded model checking of the real functions). Run:
/// `cargo kani -p dos-authority`. Bounds are stated on each harness; they cover strings of at
/// most 3 ASCII bytes (which include `*`), at most 2 parent resources and 1 child resource.
/// Lean model of the same rules: formal/authority/Authority.lean.
#[cfg(kani)]
mod proofs {
    use super::*;

    const N: usize = 3;

    /// An arbitrary ASCII string of at most `N` bytes, stored in `buf`.
    fn any_ascii(buf: &mut [u8; N]) -> Option<&str> {
        *buf = kani::any();
        let n: usize = kani::any();
        kani::assume(n <= N);
        kani::assume(buf.is_ascii());
        core::str::from_utf8(buf.get(..n)?).ok()
    }

    /// Expiry narrowing is transitive and a child with a later expiry is refused.
    #[kani::proof]
    fn expiry_narrowing_is_monotone() {
        let (a, b, c): (i64, i64, i64) = (kani::any(), kani::any(), kani::any());
        if expiry_narrows(a, b) && expiry_narrows(b, c) {
            assert!(expiry_narrows(a, c));
        }
        if a > b {
            assert!(!expiry_narrows(a, b));
        }
        kani::cover!(
            expiry_narrows(a, b) && a < b,
            "strictly narrower expiry accepted"
        );
        kani::cover!(!expiry_narrows(a, b), "later expiry refused");
    }

    /// Epoch narrowing is transitive and a child with a lower epoch is refused.
    #[kani::proof]
    fn epoch_narrowing_is_monotone() {
        let (a, b, c): (u64, u64, u64) = (kani::any(), kani::any(), kani::any());
        if epoch_narrows(a, b) && epoch_narrows(b, c) {
            assert!(epoch_narrows(a, c));
        }
        if a < b {
            assert!(!epoch_narrows(a, b));
        }
        kani::cover!(epoch_narrows(a, b) && a > b, "higher epoch accepted");
        kani::cover!(!epoch_narrows(a, b), "lower epoch refused");
    }

    /// E16 interval: `not_before` narrowing is transitive, a child that starts earlier is
    /// refused, and a child alive at `now` (`nb <= now < exp`) whose interval passed both
    /// narrowing checks has a parent alive at `now`.
    #[kani::proof]
    fn interval_narrowing_keeps_parent_alive() {
        let (a, b, c): (i64, i64, i64) = (kani::any(), kani::any(), kani::any());
        if not_before_narrows(a, b) && not_before_narrows(b, c) {
            assert!(not_before_narrows(a, c));
        }
        if a < b {
            assert!(!not_before_narrows(a, b));
        }
        let (c_nb, c_exp, p_nb, p_exp, now): (i64, i64, i64, i64, i64) = (
            kani::any(),
            kani::any(),
            kani::any(),
            kani::any(),
            kani::any(),
        );
        let child_alive = c_nb <= now && now < c_exp;
        if not_before_narrows(c_nb, p_nb) && expiry_narrows(c_exp, p_exp) && child_alive {
            assert!(p_nb <= now && now < p_exp);
        }
        kani::cover!(
            not_before_narrows(c_nb, p_nb) && c_nb > p_nb && child_alive,
            "later start accepted"
        );
        kani::cover!(!not_before_narrows(a, b), "earlier start refused");
    }

    /// E16 depth: a step is allowed only with budget left, the child's budget is strictly
    /// below the parent's, and two steps lose at least two. All 2^24 `u8` triples.
    #[kani::proof]
    fn depth_strictly_decreases() {
        let (a, b, c): (u8, u8, u8) = (kani::any(), kani::any(), kani::any());
        assert!(!depth_narrows(a, 0));
        assert!(!depth_allows(0));
        if depth_narrows(a, b) {
            assert!(depth_allows(b));
            assert!(a < b);
        }
        if depth_narrows(a, b) && depth_narrows(b, c) {
            assert!(u16::from(a) + 2 <= u16::from(c));
        }
        if depth_allows(b) && a < b {
            assert!(depth_narrows(a, b));
        }
        kani::cover!(
            depth_narrows(a, b) && u16::from(a) + 1 == u16::from(b),
            "largest child budget accepted"
        );
        kani::cover!(
            !depth_narrows(a, b) && b > 0,
            "child budget not below parent refused"
        );
    }

    /// Scope containment: a child item is accepted only if some parent item covers it, and
    /// a parent item that covers it makes the scope check pass. Bounds: 2 parent items, 1
    /// child item, each at most 3 ASCII bytes. Unwinding: string loops over at most 3 bytes.
    #[kani::proof]
    #[kani::unwind(6)]
    fn scope_within_means_some_parent_covers() {
        let (mut b0, mut b1, mut b2) = ([0u8; N], [0u8; N], [0u8; N]);
        let (Some(p0), Some(p1), Some(c0)) =
            (any_ascii(&mut b0), any_ascii(&mut b1), any_ascii(&mut b2))
        else {
            return;
        };
        let parent = [String::from(p0), String::from(p1)];
        let child = [String::from(c0)];
        let within = scope_within(&child, &parent);
        assert!(within == (covers(p0, c0) || covers(p1, c0)));
        kani::cover!(within, "child scope accepted");
        kani::cover!(!within, "child scope refused");
        kani::cover!(
            within && p0.ends_with('*') && p0 != c0,
            "accepted through a prefix pattern"
        );
    }

    /// Rights: a subset check that passes never lets a right through that the parent lacks.
    #[kani::proof]
    fn rights_subset_does_not_amplify() {
        let (child, parent): (u8, u8) = (kani::any(), kani::any());
        let (child, parent) = (RightSet::from_bits(child), RightSet::from_bits(parent));
        let i: usize = kani::any();
        kani::assume(i < Right::ALL.len());
        let Some(r) = Right::ALL.get(i).copied() else {
            return;
        };
        if child.is_subset(parent) && child.contains(r) {
            assert!(parent.contains(r));
        }
        kani::cover!(
            child.is_subset(parent) && child.contains(r),
            "right passes the subset check"
        );
        kani::cover!(!child.is_subset(parent), "amplifying child refused");
    }
}
