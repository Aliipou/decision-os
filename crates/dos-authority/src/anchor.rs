//! Owner domains on trust anchors (OWNER-DOMAIN, `design/owner-domain.md`).
//!
//! A trust anchor is a root key plus the resources its owner owns and whether the owner
//! is a human or a machine. A chain is valid under [`crate::verify_chain`] (the only chain
//! verifier, owned-only since E15) only if the anchor is a human's, its domain is well
//! formed and non-empty, and every resource of the root capability is covered by the
//! domain. Attenuation then keeps every later link inside the domain.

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

/// Kani harnesses for the owner check that `verify_chain` always runs (E15). Run:
/// `cargo kani -p dos-authority`. Bounds: kind arbitrary, domain of 0 to 2 items and one
/// root resource, each at most 3 ASCII bytes (which include `*`). Dropping either guard
/// (human anchor, domain coverage) makes a harness fail.
#[cfg(kani)]
mod proofs {
    use super::*;

    const N: usize = 3;

    fn any_ascii(buf: &mut [u8; N]) -> Option<&str> {
        *buf = kani::any();
        let n: usize = kani::any();
        kani::assume(n <= N);
        kani::assume(buf.is_ascii());
        core::str::from_utf8(buf.get(..n)?).ok()
    }

    fn any_kind() -> OwnerKind {
        if kani::any() {
            OwnerKind::Human
        } else {
            OwnerKind::Machine
        }
    }

    /// Acceptance means: human anchor, non-empty domain, and the root resource covered by
    /// some domain item. Conversely a well formed human domain that covers the root accepts.
    #[kani::proof]
    #[kani::unwind(6)]
    fn owner_check_accepts_exactly_human_covered_roots() {
        let (mut b0, mut b1, mut b2) = ([0u8; N], [0u8; N], [0u8; N]);
        let (Some(d0), Some(d1), Some(r0)) =
            (any_ascii(&mut b0), any_ascii(&mut b1), any_ascii(&mut b2))
        else {
            return;
        };
        let len: usize = kani::any();
        kani::assume(len <= 2);
        let all = [String::from(d0), String::from(d1)];
        let Some(domain) = all.get(..len) else {
            return;
        };
        let root = [String::from(r0)];
        let kind = any_kind();
        let ok = check_owner(kind, domain, &root).is_ok();
        let covered = domain.iter().any(|d| covers(d, r0));
        if ok {
            assert!(kind == OwnerKind::Human);
            assert!(!domain.is_empty());
            assert!(covered);
        }
        if kind == OwnerKind::Human && covered && domain.iter().all(|d| resource_is_valid(d)) {
            assert!(ok);
        }
        kani::cover!(ok, "owned root accepted");
        kani::cover!(
            kind == OwnerKind::Machine && covered,
            "machine anchor refused"
        );
        kani::cover!(
            kind == OwnerKind::Human && !covered && len > 0,
            "root outside refused"
        );
    }

    // ---- EXPERIMENT (exp/e15-kani-mem only, not for merge): the same harness split into
    // cases. `owner_check_case(len, kind)` is the body above with `len` fixed, and `kind`
    // fixed when `Some`.
    fn owner_check_case(len: usize, fixed_kind: Option<OwnerKind>) {
        let (mut b0, mut b1, mut b2) = ([0u8; N], [0u8; N], [0u8; N]);
        let (Some(d0), Some(d1), Some(r0)) =
            (any_ascii(&mut b0), any_ascii(&mut b1), any_ascii(&mut b2))
        else {
            return;
        };
        let all = [String::from(d0), String::from(d1)];
        let Some(domain) = all.get(..len) else {
            return;
        };
        let root = [String::from(r0)];
        let kind = match fixed_kind {
            Some(k) => k,
            None => any_kind(),
        };
        let ok = check_owner(kind, domain, &root).is_ok();
        let covered = domain.iter().any(|d| covers(d, r0));
        if ok {
            assert!(kind == OwnerKind::Human);
            assert!(!domain.is_empty());
            assert!(covered);
        }
        if kind == OwnerKind::Human && covered && domain.iter().all(|d| resource_is_valid(d)) {
            assert!(ok);
        }
        kani::cover!(ok, "owned root accepted");
        kani::cover!(
            kind == OwnerKind::Machine && covered,
            "machine anchor refused"
        );
        kani::cover!(
            kind == OwnerKind::Human && !covered && len > 0,
            "root outside refused"
        );
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn exp_len0() {
        owner_check_case(0, None);
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn exp_len1() {
        owner_check_case(1, None);
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn exp_len2() {
        owner_check_case(2, None);
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn exp_len2_human() {
        owner_check_case(2, Some(OwnerKind::Human));
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn exp_len2_machine() {
        owner_check_case(2, Some(OwnerKind::Machine));
    }
}
