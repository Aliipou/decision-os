//! Delegation chain validation (U-CHAIN, U-ATTEN, U-EXPIRY, U-EPOCH, U-REVOKE).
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

/// Steps 1 to 3 (structure, root trust and signature, every delegated link against its
/// parent): the chain is authentic and every link attenuates its parent. Returns the root
/// kid and the last link. Nothing about liveness (expiry, epoch, revocation) is checked.
fn authenticate<'c>(
    chain: &'c [SignedCapability],
    root_trust: &dyn Fn(&str) -> Result<Option<RootTrust>, AuthorityError>,
) -> Result<(Kid, &'c SignedCapability), AuthorityError> {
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
    Ok((root_kid, prev))
}

/// The chain is authentic (structure, signatures, attenuation) under a root trusted by
/// `keys` at `now_unix_ms`. Liveness is not checked: this is what a revocation of a link
/// in the chain needs (a dead or expired link may still be revoked).
pub fn authenticate_chain<K: KeyStore + ?Sized>(
    chain: &[SignedCapability],
    keys: &K,
    now_unix_ms: i64,
) -> Result<(), AuthorityError> {
    authenticate(chain, &|kid| {
        let key = keys
            .verifying_key(kid, now_unix_ms)
            .map_err(|_| AuthorityError::StoreUnavailable)?;
        Ok(key.map(|key| RootTrust { key, owner: None }))
    })
    .map(|_| ())
}

/// Every principal key id of a chain: each link's issuer kid (the root anchor for link 0)
/// and each link's subject, in chain order, without repeats. Disqualifying any of them
/// kills the chain ([`verify_chain_live`]) and so every descendant of the link.
pub fn chain_principals(chain: &[SignedCapability]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for l in chain {
        for p in [
            l.capability().kid().to_hex(),
            String::from(l.capability().subject()),
        ] {
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    out
}

/// [`verify_chain_owned`], then no principal of the chain is disqualified (cascade on
/// issuer disqualification, J7-14). This is the path for revocation-aware callers (the
/// kernel minter); every failure, including a source that cannot answer, refuses.
pub fn verify_chain_live<A: TrustAnchors + ?Sized, R: RevocationSource + ?Sized>(
    chain: &[SignedCapability],
    anchors: &A,
    revocations: &R,
    now_unix_ms: i64,
) -> Result<ValidChain, AuthorityError> {
    let valid = verify_chain_owned(chain, anchors, revocations, now_unix_ms)?;
    if revocations
        .any_disqualified(&chain_principals(chain), now_unix_ms)
        .map_err(|_| AuthorityError::StoreUnavailable)?
    {
        return Err(AuthorityError::Disqualified);
    }
    Ok(valid)
}

fn verify_inner<R: RevocationSource + ?Sized>(
    chain: &[SignedCapability],
    root_trust: &dyn Fn(&str) -> Result<Option<RootTrust>, AuthorityError>,
    revocations: &R,
    now_unix_ms: i64,
) -> Result<ValidChain, AuthorityError> {
    let (root_kid, prev) = authenticate(chain, root_trust)?;
    let root_kid_hex = root_kid.to_hex();

    // 4. Every link is alive at `now` (refused at and after expiry).
    if chain
        .iter()
        .any(|l| now_unix_ms >= l.capability().expires_at_ms())
    {
        return Err(AuthorityError::Expired);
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
