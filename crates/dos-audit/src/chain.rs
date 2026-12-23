//! The audit chain's core: which fields the entry hash covers, the per-line link check, and the
//! verifier's walk over the chain with the anchor. Pure: hashing, JSON, signatures and I/O stay
//! in `entry.rs` and `verify.rs`, which call these functions.
//!
//! This module is the part of the audit log that is proved (design/refine-audit.md):
//! - Lean: the Aeneas translation of these functions refines `formal/audit/Audit.lean`
//!   (`verif/audit-refine/Refinement.lean`, CI `.github/workflows/refine-audit.yml`): the walk
//!   accepts exactly the well-linked chains (`Audit.Valid`), and `fork_free` / `anchor_binds`
//!   hold for what it accepts, under the per-log no-collision hypothesis of Audit.lean;
//! - Verus: the specs below, in this file, gated on `cfg(verus_keep_ghost)` (a cfg that only
//!   the Verus driver sets), so a cargo build never sees them.
//!
//! Written in the subset both tools translate: no closures, iterators, `?`, strings, casts or
//! panics; the slice is walked with an index loop. Hashes are abstract (`Digest`): the proofs
//! need only that `same` is equality.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// The fields of a log entry, as the hash sees them (`key_of` in entry.rs maps a JSON key).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Key {
    Seq,
    PrevHash,
    EntryHash,
    Sig,
    Kid,
    /// Any other key: the body of the entry.
    Other,
}

/// Does `entry_hash` cover this field? Every field except `entry_hash` itself (spec
/// U-CHAIN-LOG; the oracle's rule). In particular `seq` and `prev_hash`, which is what makes the
/// hash bind the entry's position and its predecessor.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (k != Key::EntryHash),
))]
pub(crate) fn hashed(k: Key) -> bool {
    match k {
        Key::EntryHash => false,
        Key::Seq | Key::PrevHash | Key::Sig | Key::Kid | Key::Other => true,
    }
}

/// A hash value. `same` must be equality (it is `==` on the hex string in the shipped code).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) trait Digest: Sized {
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures r == (*self == *other),
    ))]
    fn same(&self, other: &Self) -> bool;
}

/// What the chain check reads from one parsed line. `None`: the field is missing or mistyped
/// (`computed`: the entry has no canonical form to hash).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) struct Line<H> {
    pub seq: Option<usize>,
    pub prev: Option<H>,
    /// The line's `entry_hash`.
    pub stored: Option<H>,
    /// The hash of the line's fields, those `hashed` selects.
    pub computed: Option<H>,
    /// Compat mode only: the stored hash is the oracle's ASCII-escaped variant of `computed`.
    /// Always `false` in strict mode.
    pub legacy_ok: bool,
}

/// Why one line does not extend the chain, in the order the verifier tests.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LinkError {
    SeqMismatch,
    PrevHashMismatch,
    Malformed,
    HashMismatch,
}

/// Line `index` extends a chain whose head hash is `prev`: its `seq` is its index, its
/// `prev_hash` is the head, and its stored hash is the hash of its fields.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == link_spec(index, *prev, *line),
))]
pub(crate) fn link<H: Digest>(index: usize, prev: &H, line: &Line<H>) -> Result<(), LinkError> {
    match line.seq {
        Some(s) => {
            if s != index {
                return Err(LinkError::SeqMismatch);
            }
        }
        None => return Err(LinkError::SeqMismatch),
    }
    match &line.prev {
        Some(p) => {
            if !p.same(prev) {
                return Err(LinkError::PrevHashMismatch);
            }
        }
        None => return Err(LinkError::PrevHashMismatch),
    }
    match &line.stored {
        None => Err(LinkError::Malformed),
        Some(stored) => match &line.computed {
            None => Err(LinkError::Malformed),
            Some(c) => {
                if c.same(stored) || line.legacy_ok {
                    Ok(())
                } else {
                    Err(LinkError::HashMismatch)
                }
            }
        },
    }
}

/// The retained head: entry `seq` has hash `hash`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) struct Anchor<H> {
    pub seq: usize,
    pub hash: H,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChainError {
    Link(LinkError),
    /// The entry at the anchored seq has another hash.
    AnchorMismatch,
    /// The log ends before the anchored entry.
    Truncated,
}

/// The anchor at line `i`, whose stored hash is `stored`: if it is the anchored entry, its hash
/// must be the anchored one. `Ok(hit)`: the anchored entry has been seen (now or before).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == anchor_spec(i, *stored, *anchor, hit),
))]
pub(crate) fn anchor_check<H: Digest>(
    i: usize,
    stored: &H,
    anchor: &Option<Anchor<H>>,
    hit: bool,
) -> Result<bool, ChainError> {
    match anchor {
        Some(a) => {
            if a.seq == i {
                if a.hash.same(stored) {
                    Ok(true)
                } else {
                    Err(ChainError::AnchorMismatch)
                }
            } else {
                Ok(hit)
            }
        }
        None => Ok(hit),
    }
}

/// The end of the walk over `n` lines: an anchored log must have contained the anchored entry.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == finish_spec(*anchor, hit, n),
))]
pub(crate) fn finish<H>(
    anchor: &Option<Anchor<H>>,
    hit: bool,
    n: usize,
) -> Result<usize, ChainError> {
    match anchor {
        Some(_) => {
            if hit {
                Ok(n)
            } else {
                Err(ChainError::Truncated)
            }
        }
        None => Ok(n),
    }
}

/// One step of the walk: line `i` extends the chain with head `prev` (`link`), then the anchor
/// (`anchor_check`). `Ok((head, hit))`: the new head and whether the anchored entry was seen.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == step_spec(i, *prev, *line, *anchor, hit),
))]
pub(crate) fn step<'a, H: Digest>(
    i: usize,
    prev: &'a H,
    line: &'a Line<H>,
    anchor: &Option<Anchor<H>>,
    hit: bool,
) -> Result<(&'a H, bool), ChainError> {
    match link(i, prev, line) {
        Ok(()) => {}
        Err(e) => return Err(ChainError::Link(e)),
    }
    let stored = match &line.stored {
        Some(s) => s,
        None => return Err(ChainError::Link(LinkError::Malformed)),
    };
    match anchor_check(i, stored, anchor, hit) {
        Ok(seen) => Ok((stored, seen)),
        Err(e) => Err(e),
    }
}

/// The verifier's walk: every line extends the chain from `genesis`, the anchored entry (if any)
/// is present with the anchored hash. `Ok(n)`: `n` entries. The first refusal stops the walk
/// (`stopped`), so the loop itself never returns early. `verify_bytes` runs the same three checks
/// in the same order per line (`link`, its signature check, `anchor_check`) and `finish` at the
/// end; `check_chain` is that loop without the parsing and signatures, the object of the proofs,
/// pinned to `verify_bytes` by the `chain_equiv` test.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == run_spec(*genesis, 0, false, lines@, *anchor),
))]
// Indexing: `i < lines.len()` is the loop guard; Lean (no panic) and Verus (the index
// precondition) both prove it in bounds. `get` is avoided because Aeneas does not translate it.
#[allow(clippy::indexing_slicing)]
#[cfg_attr(not(test), allow(dead_code))] // the proved composition; production runs its parts
pub(crate) fn check_chain<H: Digest>(
    genesis: &H,
    lines: &[Line<H>],
    anchor: &Option<Anchor<H>>,
) -> Result<usize, ChainError> {
    let mut prev: &H = genesis;
    let mut hit = false;
    let mut i: usize = 0;
    let mut stopped = false;
    let mut failed: Option<ChainError> = None;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= lines@.len(),
            stopped ==> failed.is_some()
                && run_spec(*genesis, 0, false, lines@, *anchor)
                    == Err::<usize, ChainError>(failed.unwrap()),
            !stopped ==> failed.is_none()
                && run_spec(*prev, i as int, hit, lines@, *anchor)
                    == run_spec(*genesis, 0, false, lines@, *anchor),
        decreases lines@.len() - i + (if stopped { 0int } else { 1int }),
    ))]
    while i < lines.len() && !stopped {
        match step(i, prev, &lines[i], anchor, hit) {
            Ok((h, seen)) => {
                prev = h;
                hit = seen;
                i += 1;
            }
            Err(e) => {
                failed = Some(e);
                stopped = true;
            }
        }
    }
    match failed {
        Some(e) => Err(e),
        None => finish(anchor, hit, i),
    }
}

impl Digest for String {
    fn same(&self, other: &Self) -> bool {
        self == other
    }
}

// ---------------------------------------------------------------------------------------
// Specification (Verus only). The model is formal/audit/Audit.lean: `link_spec` is one step of
// `Audit.Valid` (seq = index, prev = head, hash = h(seq, prev, body), here "computed"), and
// `run_spec` folds it over the log with the anchor check; the lemmas say what an accepted log is.
// ---------------------------------------------------------------------------------------
#[cfg(verus_keep_ghost)]
verus! {

/// One step of `Audit.Valid`, with the verifier's order of refusals.
pub(crate) open spec fn link_spec<H>(index: usize, prev: H, line: Line<H>) -> Result<(), LinkError> {
    if line.seq != Some(index) {
        Err(LinkError::SeqMismatch)
    } else if line.prev != Some(prev) {
        Err(LinkError::PrevHashMismatch)
    } else {
        match (line.stored, line.computed) {
            (Some(s), Some(c)) =>
                if c == s || line.legacy_ok { Ok(()) } else { Err(LinkError::HashMismatch) },
            _ => Err(LinkError::Malformed),
        }
    }
}

/// The anchored entry, if line `i` is it, has the anchored hash.
pub(crate) open spec fn anchor_spec<H>(i: usize, h: H, anchor: Option<Anchor<H>>, hit: bool) -> Result<bool, ChainError> {
    match anchor {
        Some(a) =>
            if a.seq == i {
                if a.hash == h { Ok(true) } else { Err(ChainError::AnchorMismatch) }
            } else { Ok(hit) },
        None => Ok(hit),
    }
}

/// An anchored log must contain the anchored entry.
pub(crate) open spec fn finish_spec<H>(anchor: Option<Anchor<H>>, hit: bool, n: usize) -> Result<usize, ChainError> {
    match anchor {
        Some(_) => if hit { Ok(n) } else { Err(ChainError::Truncated) },
        None => Ok(n),
    }
}

/// One step of the walk (`step`).
pub(crate) open spec fn step_spec<H>(i: usize, prev: H, line: Line<H>, anchor: Option<Anchor<H>>, hit: bool)
    -> Result<(H, bool), ChainError>
{
    match link_spec(i, prev, line) {
        Err(e) => Err(ChainError::Link(e)),
        Ok(()) => match line.stored {
            None => Err(ChainError::Link(LinkError::Malformed)),
            Some(h) => match anchor_spec(i, h, anchor, hit) {
                Ok(seen) => Ok((h, seen)),
                Err(e) => Err(e),
            },
        },
    }
}

/// The walk from line `i` with head `prev`; `hit`: the anchored entry was seen.
pub(crate) open spec fn run_spec<H>(prev: H, i: int, hit: bool, s: Seq<Line<H>>, anchor: Option<Anchor<H>>)
    -> Result<usize, ChainError>
    decreases s.len() - i,
{
    if i < 0 || i >= s.len() {
        finish_spec(anchor, hit, i as usize)
    } else {
        match step_spec(i as usize, prev, s[i], anchor, hit) {
            Err(e) => Err(e),
            Ok((h, seen)) => run_spec(h, i + 1, seen, s, anchor),
        }
    }
}

/// The head after `j` lines of an accepted log: genesis, then each line's stored hash.
pub(crate) open spec fn head_at<H>(genesis: H, s: Seq<Line<H>>, j: int) -> H
    decreases j,
{
    if j <= 0 { genesis } else {
        match s[j - 1].stored { Some(h) => h, None => head_at(genesis, s, j - 1) }
    }
}

/// Every line of an accepted log is linked: seq is its index, prev is the previous line's hash
/// (genesis for the first), and its stored hash is the hash of its fields (strict mode).
pub(crate) open spec fn linked_from<H>(genesis: H, s: Seq<Line<H>>, i: int) -> bool {
    forall|j: int| i <= j < s.len() ==> {
        &&& #[trigger] s[j].seq == Some(j as usize)
        &&& s[j].prev == Some(head_at(genesis, s, j))
        &&& s[j].stored.is_some()
        &&& (s[j].computed == s[j].stored || s[j].legacy_ok)
    }
}

/// Accepted means linked (the direction the mutants "drop the prev-hash check" and "off-by-one
/// seq" break), and the count is the length.
pub(crate) proof fn lemma_accepted_is_linked<H>(genesis: H, i: int, hit: bool, s: Seq<Line<H>>, anchor: Option<Anchor<H>>)
    requires
        0 <= i <= s.len(),
        s.len() <= usize::MAX,
        run_spec(head_at(genesis, s, i), i, hit, s, anchor).is_ok(),
    ensures
        linked_from(genesis, s, i),
        run_spec(head_at(genesis, s, i), i, hit, s, anchor) == Ok::<usize, ChainError>(s.len() as usize),
    decreases s.len() - i,
{
    if i < s.len() {
        let h = s[i].stored.unwrap();
        assert(head_at(genesis, s, i + 1) == h);
        let hit2 = match anchor { Some(a) => if a.seq == i as usize { true } else { hit }, None => hit };
        lemma_accepted_is_linked(genesis, i + 1, hit2, s, anchor);
        assert forall|j: int| i <= j < s.len() implies {
            &&& #[trigger] s[j].seq == Some(j as usize)
            &&& s[j].prev == Some(head_at(genesis, s, j))
            &&& s[j].stored.is_some()
            &&& (s[j].computed == s[j].stored || s[j].legacy_ok)
        } by {
            if j > i {
                assert(linked_from(genesis, s, i + 1));
            }
        }
    }
}

/// Linked means accepted (without an anchor): the walk refuses no well-linked log.
pub(crate) proof fn lemma_linked_is_accepted<H>(genesis: H, i: int, s: Seq<Line<H>>)
    requires
        0 <= i <= s.len(),
        s.len() <= usize::MAX,
        linked_from(genesis, s, i),
    ensures
        run_spec(head_at(genesis, s, i), i, false, s, None) == Ok::<usize, ChainError>(s.len() as usize),
    decreases s.len() - i,
{
    if i < s.len() {
        assert(s[i].seq == Some(i as usize));
        let h = s[i].stored.unwrap();
        assert(head_at(genesis, s, i + 1) == h);
        assert(linked_from(genesis, s, i + 1)) by {
            assert forall|j: int| i + 1 <= j < s.len() implies {
                &&& #[trigger] s[j].seq == Some(j as usize)
                &&& s[j].prev == Some(head_at(genesis, s, j))
                &&& s[j].stored.is_some()
                &&& (s[j].computed == s[j].stored || s[j].legacy_ok)
            } by {
                assert(s[j].seq == Some(j as usize));
            }
        }
        lemma_linked_is_accepted(genesis, i + 1, s);
    }
}

/// The anchored entry of an accepted anchored log is present, with the anchored hash.
pub(crate) proof fn lemma_anchor_present<H>(genesis: H, i: int, hit: bool, s: Seq<Line<H>>, a: Anchor<H>)
    requires
        0 <= i <= s.len(),
        s.len() <= usize::MAX,
        run_spec(head_at(genesis, s, i), i, hit, s, Some(a)).is_ok(),
        !hit ==> i <= a.seq,
    ensures
        hit || ((a.seq as int) < s.len() && s[a.seq as int].stored == Some(a.hash)),
    decreases s.len() - i,
{
    if i < s.len() {
        let h = s[i].stored.unwrap();
        assert(head_at(genesis, s, i + 1) == h);
        if a.seq == i as usize {
            assert(a.hash == h);
        } else {
            lemma_anchor_present(genesis, i + 1, hit, s, a);
        }
    }
}

} // verus!
