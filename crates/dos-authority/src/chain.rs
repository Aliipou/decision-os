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
use crate::attn;
use crate::facts::{body_of, error_of, lives_of};

#[cfg(kani)]
use crate::cap::RightSet;
use crate::cap::{CapId, Capability, Link, MAX_CHAIN_LEN, SignedCapability};
#[cfg(any(kani, test))]
use crate::cap::{Right, covers};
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

/// Every resource of `child` is covered by some resource of `parent` (string form; the
/// production check is `attn::scope_within`, equal on valid resources: `equiv` below).
#[cfg(any(kani, test))]
pub(crate) fn scope_within(child: &[String], parent: &[String]) -> bool {
    child.iter().all(|c| parent.iter().any(|p| covers(p, c)))
}

/// A child never outlives its parent.
#[cfg(any(kani, test))]
pub(crate) fn expiry_narrows(child_ms: i64, parent_ms: i64) -> bool {
    child_ms <= parent_ms
}

/// A child's epoch is never below its parent's.
#[cfg(any(kani, test))]
pub(crate) fn epoch_narrows(child: u64, parent: u64) -> bool {
    child >= parent
}

/// `child` narrows `parent` in every dimension, and `parent` may delegate. The verdict is
/// `attn::attenuation`'s (proved against `Authority.lean`, status/refine-authority.md).
fn check_attenuation(parent: &Capability, child: &Capability) -> Result<(), AuthorityError> {
    match attn::attenuation(&body_of(parent), &body_of(child)) {
        None => Ok(()),
        Some(e) => Err(error_of(e)),
    }
}

/// The check `check_attenuation` made before the attenuation core (kept verbatim as the
/// reference of the equivalence tests in `equiv`).
#[cfg(test)]
fn check_attenuation_reference(
    parent: &Capability,
    child: &Capability,
) -> Result<(), AuthorityError> {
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
        // Context binding: the three comparisons are read here, the verdict (and its order:
        // parent, issuer key, subject) is `attn::link_binding`'s.
        if let Some(e) = attn::link_binding(
            parent == prev.id(),
            issuer_key.kid() == *cap.kid(),
            cap.kid().to_hex() == prev.capability().subject(),
        ) {
            return Err(error_of(e));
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

    // 4. Every link is alive at `now` (refused at and after expiry).
    let lives = lives_of(chain);
    if attn::any_expired(now_unix_ms, &lives) {
        return Err(AuthorityError::Expired);
    }

    // 5. Every link meets the authoritative minimum epoch.
    let min_epoch = revocations
        .min_epoch(&root_kid_hex)
        .map_err(|_| AuthorityError::StoreUnavailable)?;
    if attn::any_stale(min_epoch, &lives) {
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

/// Old-vs-new equivalence of the checks moved into the attenuation core (`attn`). The
/// references are the string/bit-set forms the shell used before (kept verbatim above); the
/// inputs are generated exhaustively or from a fixed-seed generator (no new dependency).
#[cfg(test)]
mod equiv {
    use alloc::string::{String, ToString};
    use alloc::vec;
    use alloc::vec::Vec;

    use dos_core::sign::Kid;

    use super::*;
    use crate::attn;
    use crate::cap::{RightSet, resource_is_valid};
    use crate::facts::{res_of, rights_of, scope_of};

    /// Every string over `alphabet` of length at most `n`.
    fn strings(alphabet: &[char], n: usize) -> Vec<String> {
        let mut all = vec![String::new()];
        let mut layer = vec![String::new()];
        for _ in 0..n {
            let mut next = Vec::new();
            for s in &layer {
                for c in alphabet {
                    let mut t = s.clone();
                    t.push(*c);
                    next.push(t);
                }
            }
            all.extend(next.iter().cloned());
            layer = next;
        }
        all
    }

    fn valid_resources() -> Vec<String> {
        strings(&['a', 'b', '*'], 5)
            .into_iter()
            .filter(|r| resource_is_valid(r))
            .collect()
    }

    /// The item at `i` (always in range here; no indexing panic path).
    fn at(rs: &[String], i: u64) -> String {
        usize::try_from(i)
            .ok()
            .and_then(|i| rs.get(i))
            .cloned()
            .unwrap_or_default()
    }

    /// A small deterministic generator (xorshift64).
    struct Gen(u64);
    impl Gen {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    #[test]
    fn covers_equals_the_string_covers_on_every_valid_pair() {
        let rs = valid_resources();
        assert!(rs.len() > 50, "{} resources", rs.len());
        let mut checked = 0usize;
        for p in &rs {
            for c in &rs {
                assert_eq!(
                    attn::covers(&res_of(p), &res_of(c)),
                    covers(p, c),
                    "covers({p:?}, {c:?})"
                );
                checked += 1;
            }
        }
        assert!(checked > 2500, "{checked}");
    }

    #[test]
    fn scope_checks_equal_the_string_forms() {
        let rs = valid_resources();
        let mut g = Gen(0x9e37_79b9_7f4a_7c15);
        for _ in 0..20_000 {
            let pick = |g: &mut Gen| -> Vec<String> {
                let n = g.below(4) as usize;
                (0..n).map(|_| at(&rs, g.below(rs.len() as u64))).collect()
            };
            let (child, parent) = (pick(&mut g), pick(&mut g));
            assert_eq!(
                attn::scope_within(&scope_of(&child), &scope_of(&parent)),
                scope_within(&child, &parent),
                "scope_within({child:?}, {parent:?})"
            );
            let item = &at(&rs, g.below(rs.len() as u64));
            if !item.contains('*') {
                assert_eq!(
                    attn::scope_covers(&scope_of(&parent), &res_of(item)),
                    parent.iter().any(|p| covers(p, item)),
                    "scope_covers({parent:?}, {item:?})"
                );
            }
        }
    }

    #[test]
    fn rights_subset_equals_is_subset_on_every_pair() {
        for c in 0..=u8::MAX {
            for p in 0..=u8::MAX {
                let (c, p) = (RightSet::from_bits(c), RightSet::from_bits(p));
                assert_eq!(
                    attn::rights_subset(&rights_of(c), &rights_of(p)),
                    c.is_subset(p)
                );
            }
        }
    }

    fn cap(rights: u8, resources: Vec<String>, expires: i64, epoch: u64) -> Option<Capability> {
        Capability::new(
            Kid::from_bytes(&[7; 16]),
            "subject".to_string(),
            resources,
            RightSet::from_bits(rights),
            expires,
            epoch,
            Link::Root,
        )
        .ok()
    }

    #[test]
    fn check_attenuation_equals_the_old_check() {
        let rs = valid_resources();
        let mut g = Gen(0x0123_4567_89ab_cdef);
        let mut compared = 0usize;
        let mut outcomes = Vec::new();
        for _ in 0..40_000 {
            let pick = |g: &mut Gen| -> Vec<String> {
                let n = 1 + g.below(3) as usize;
                let mut v: Vec<String> =
                    (0..n).map(|_| at(&rs, g.below(rs.len() as u64))).collect();
                v.sort();
                v.dedup();
                v
            };
            let (pr, cr) = (pick(&mut g), pick(&mut g));
            let p = cap(g.below(256) as u8, pr, g.below(5) as i64 * 100, g.below(4));
            let c = cap(g.below(256) as u8, cr, g.below(5) as i64 * 100, g.below(4));
            let (Some(p), Some(c)) = (p, c) else { continue };
            let new = check_attenuation(&p, &c);
            assert_eq!(new, check_attenuation_reference(&p, &c), "{p:?} / {c:?}");
            compared += 1;
            if !outcomes.contains(&new) {
                outcomes.push(new);
            }
        }
        assert!(compared > 20_000, "{compared}");
        // every outcome (Ok and the five refusals) was reached
        assert_eq!(outcomes.len(), 6, "{outcomes:?}");
    }

    #[test]
    fn expiry_and_epoch_scans_equal_the_old_scans() {
        let mut g = Gen(0xdead_beef_cafe_f00d);
        for _ in 0..20_000 {
            let n = g.below(5) as usize;
            let links: Vec<(i64, u64)> = (0..n).map(|_| (g.below(6) as i64, g.below(6))).collect();
            let mut lives = attn::Lives::Nil;
            for (e, ep) in links.iter().rev() {
                lives = attn::Lives::Cons(*e, *ep, alloc::boxed::Box::new(lives));
            }
            let now = g.below(6) as i64;
            let min = g.below(6);
            assert_eq!(
                attn::any_expired(now, &lives),
                links.iter().any(|(e, _)| now >= *e)
            );
            assert_eq!(
                attn::any_stale(min, &lives),
                links.iter().any(|(_, ep)| *ep < min)
            );
        }
    }

    #[test]
    fn link_binding_is_the_old_order() {
        for bits in 0u8..8 {
            let (a, b, c) = (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0);
            let old = if !a {
                Some(AuthorityError::ParentMismatch)
            } else if !b {
                Some(AuthorityError::KidMismatch)
            } else if !c {
                Some(AuthorityError::IssuerNotParentSubject)
            } else {
                None
            };
            assert_eq!(attn::link_binding(a, b, c).map(error_of), old);
        }
    }
}
