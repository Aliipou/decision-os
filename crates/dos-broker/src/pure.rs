//! The broker's pure decision core: no I/O, no allocation, no panic. Two decisions:
//!
//! - [`route`]: which connector runs a tool, given the indices of the connectors whose
//!   signed manifest declares it. None: DEFER (unknown effect). One: run there. Several:
//!   refuse (ambiguous). Never [`Disposition::Forward`].
//! - [`guard`]: may a grant root be used next to a control-plane directory, given both
//!   identity chains (the directory's file identity first, then each ancestor's, up to the
//!   volume root)? Allow only if neither chain contains the other's head: the root is not
//!   the control plane, does not lie inside it, and does not contain it.
//!
//! The I/O layers (`route.rs`, `control.rs`) only gather the inputs (name matching, opening
//! handles and reading identities) and act on the verdict.
//!
//! Checked by Verus (contracts below, cfg `verus_keep_ghost`, set only by the Verus driver)
//! and by Kani (harnesses below, cfg `kani`), on this same file through the standalone
//! crate `formal/broker-core` (`formal/broker-core/README.md`).

#[cfg(verus_keep_ghost)]
use self::spec::*;
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;
#[cfg(not(verus_keep_ghost))]
macro_rules! proof {
    ($($ghost:tt)*) => {};
}

/// File identity of a directory, read from an open handle: volume serial number and file
/// index on Windows, device and inode on unix.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy)]
pub struct FileId {
    pub vol: u64,
    pub idx: u64,
}

/// What the gateway does with a call.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy)]
pub enum Disposition {
    /// Run by the connector at this index.
    Run(usize),
    /// No connector declares the tool: unknown effect, DEFER.
    Defer,
    /// More than one connector declares the tool: refuse.
    Refuse,
    /// The legacy "forward to the MCP server" disposition. Never produced ([`route`] is
    /// proved never to return it); kept so that the proofs can say so.
    #[allow(dead_code)]
    Forward,
}

/// Guard verdict.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy)]
pub enum Verdict {
    Allow,
    Refuse,
}

/// Same file identity (both fields).
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == (a == b)))]
pub fn same(a: FileId, b: FileId) -> bool {
    a.vol == b.vol && a.idx == b.idx
}

/// `x` is one of the identities in `chain`.
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == spec_contains(chain@, x)))]
#[allow(clippy::indexing_slicing)] // i < chain.len() (loop condition; Verus bounds check)
pub fn chain_contains(chain: &[FileId], x: FileId) -> bool {
    let mut i = 0usize;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= chain@.len(),
            forall|j: int| 0 <= j < i ==> #[trigger] chain@[j] != x,
        decreases chain@.len() - i,
    ))]
    while i < chain.len() {
        if same(chain[i], x) {
            proof! {
                assert(chain@[i as int] == x);
            }
            return true;
        }
        i += 1;
    }
    false
}

/// Allow only if both chains are non-empty and neither contains the other's head. An empty
/// chain (identity unknown) refuses.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures (r is Allow) == spec_guard_allows(root@, home@)
))]
#[allow(clippy::indexing_slicing, clippy::len_zero)] // indices checked just above
pub fn guard(root: &[FileId], home: &[FileId]) -> Verdict {
    if root.len() == 0 || home.len() == 0 {
        return Verdict::Refuse;
    }
    let r0 = root[0];
    let h = home[0];
    if chain_contains(root, h) || chain_contains(home, r0) {
        return Verdict::Refuse;
    }
    Verdict::Allow
}

/// `hits`: the indices of the connectors whose manifest declares the tool.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        !(r is Forward),
        (r is Defer) == (hits@.len() == 0),
        (r is Refuse) == (hits@.len() >= 2),
        (r is Run) == (hits@.len() == 1),
        r matches Disposition::Run(i) ==> hits@.len() == 1 && i == hits@[0],
))]
#[allow(clippy::indexing_slicing, clippy::len_zero)] // hits.len() == 1 checked
pub fn route(hits: &[usize]) -> Disposition {
    if hits.len() == 0 {
        return Disposition::Defer;
    }
    if hits.len() == 1 {
        return Disposition::Run(hits[0]);
    }
    Disposition::Refuse
}

#[cfg(verus_keep_ghost)]
pub mod spec {
    use super::*;
    use vstd::prelude::*;

    verus! {

    /// Some identity of `s` is `x`.
    pub open spec fn spec_contains(s: Seq<FileId>, x: FileId) -> bool {
        exists|i: int| 0 <= i < s.len() && #[trigger] s[i] == x
    }

    /// The guard's specification: both chains known; the root is neither the control-plane
    /// directory nor beneath it (no identity of the root's chain is the home's), and the
    /// control-plane directory is not beneath the root (no identity of its chain is the root's).
    pub open spec fn spec_guard_allows(root: Seq<FileId>, home: Seq<FileId>) -> bool {
        root.len() > 0 && home.len() > 0
            && !spec_contains(root, home[0])
            && !spec_contains(home, root[0])
    }

    } // verus!
}

#[cfg(kani)]
mod kani_harnesses {
    use super::*;

    fn any_id() -> FileId {
        FileId {
            vol: kani::any(),
            idx: kani::any(),
        }
    }

    fn eq(a: FileId, b: FileId) -> bool {
        (a.vol, a.idx) == (b.vol, b.idx)
    }

    fn contains(s: &[FileId], x: FileId) -> bool {
        let mut k = 0;
        while k < s.len() {
            if eq(s[k], x) {
                return true;
            }
            k += 1;
        }
        false
    }

    /// Unknown (no hit) defers, duplicate (two or more) refuses, one hit runs there; never
    /// Forward; no panic.
    #[kani::proof]
    #[kani::unwind(5)]
    fn route_never_forwards() {
        let hits: [usize; 3] = kani::any();
        let n: usize = kani::any();
        kani::assume(n <= 3);
        let r = route(&hits[..n]);
        assert!(!matches!(r, Disposition::Forward));
        assert!(matches!(r, Disposition::Defer) == (n == 0));
        assert!(matches!(r, Disposition::Refuse) == (n >= 2));
        if let Disposition::Run(i) = r {
            assert!(n == 1 && i == hits[0]);
        }
    }

    /// Allow iff both chains are known and neither contains the other's head; no panic.
    #[kani::proof]
    #[kani::unwind(5)]
    fn guard_allows_only_disjoint() {
        let root = [any_id(), any_id(), any_id()];
        let home = [any_id(), any_id(), any_id()];
        let rn: usize = kani::any();
        let hn: usize = kani::any();
        kani::assume(rn <= 3 && hn <= 3);
        let (r, h) = (&root[..rn], &home[..hn]);
        let expect = rn > 0 && hn > 0 && !contains(r, h[0]) && !contains(h, r[0]);
        assert!(matches!(guard(r, h), Verdict::Allow) == expect);
    }

    /// `same` is full identity equality.
    #[kani::proof]
    fn same_is_identity_equality() {
        let (a, b) = (any_id(), any_id());
        assert!(same(a, b) == eq(a, b));
    }
}
