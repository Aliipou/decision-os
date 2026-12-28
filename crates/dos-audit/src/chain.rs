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
//!   the Verus driver sets), so a cargo build never sees them. Since round 2 this is the gating
//!   proof (the Aeneas job is non-gating, see design/refine-audit.md), and it also covers the
//!   sink's side: `tail_head` (the head an append continues), append preservation, and the
//!   rollback poison flag (`may_append`, `poisoned_after_failure`).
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
    ensures
        match r {
            Ok((h, seen)) => step_spec(i, *prev, *line, *anchor, hit) == Ok::<(H, bool), ChainError>((*h, seen)),
            Err(e) => step_spec(i, *prev, *line, *anchor, hit) == Err::<(H, bool), ChainError>(e),
        },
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

/// What the sink reads from one line of the log's tail (after `parse_tail_line` checked the
/// line's own hash): its `seq`, `prev_hash` and `entry_hash`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) struct Tail<H> {
    pub seq: u64,
    pub prev: H,
    pub hash: H,
}

/// Why the tail does not give a head to append after.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TailError {
    /// The first line is not seq 0 on genesis, or the last line does not chain to the one
    /// before it (a duplicated or spliced tail).
    Broken,
    /// The last seq is `u64::MAX`: there is no next seq.
    Full,
}

/// The head the sink appends after (`sink::scan_tail`): `(next_seq, last_hash)`. `last`: the last
/// line (`None`: empty log), `before`: the line before it (`None`: `last` is the only line).
/// An append writes `seq = next_seq` and `prev_hash = last_hash` (`FileSink::build_line`).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        match r {
            Ok((n, h)) => tail_spec(*genesis, *last, *before) == Ok::<(u64, H), TailError>((n, *h)),
            Err(e) => tail_spec(*genesis, *last, *before) == Err::<(u64, H), TailError>(e),
        },
))]
pub(crate) fn tail_head<'a, H: Digest>(
    genesis: &'a H,
    last: &'a Option<Tail<H>>,
    before: &Option<Tail<H>>,
) -> Result<(u64, &'a H), TailError> {
    match last {
        None => Ok((0, genesis)),
        Some(t) => {
            match before {
                None => {
                    if t.seq != 0 || !t.prev.same(genesis) {
                        return Err(TailError::Broken);
                    }
                }
                Some(p) => {
                    if p.seq == u64::MAX || p.seq + 1 != t.seq || !p.hash.same(&t.prev) {
                        return Err(TailError::Broken);
                    }
                }
            }
            if t.seq == u64::MAX {
                Err(TailError::Full)
            } else {
                Ok((t.seq + 1, &t.hash))
            }
        }
    }
}

/// An append may start only on a sink that is not poisoned (A-ROLLBACK, `FileSink::append_locked`).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == !poisoned,
))]
pub(crate) fn may_append(poisoned: bool) -> bool {
    !poisoned
}

/// The poison flag after a failed append: it stays set, and a rollback that failed sets it (the
/// log may hold the entry whose append reported Err).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (poisoned || !rolled_back),
))]
pub(crate) fn poisoned_after_failure(poisoned: bool, rolled_back: bool) -> bool {
    poisoned || !rolled_back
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
        &&& s[j].computed.is_some()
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
            &&& s[j].computed.is_some()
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
                &&& s[j].computed.is_some()
                &&& (s[j].computed == s[j].stored || s[j].legacy_ok)
            } by {
                assert(s[j].seq == Some(j as usize));
            }
        }
        lemma_linked_is_accepted(genesis, i + 1, s);
        assert(s[i].prev == Some(head_at(genesis, s, i)));
        assert(s[i].computed == s[i].stored || s[i].legacy_ok);
        assert(s[i].stored.is_some());
        assert(s[i].seq == Some(i as usize));
        assert(s[i].stored == Some(h));
        assert(s[i].legacy_ok || s[i].computed == Some(h));
        assert(link_spec(i as usize, head_at(genesis, s, i), s[i]) == Ok::<(), LinkError>(()));
        assert(anchor_spec(i as usize, h, None, false) == Ok::<bool, ChainError>(false));
        assert(step_spec(i as usize, head_at(genesis, s, i), s[i], None, false)
            == Ok::<(H, bool), ChainError>((h, false)));
    } else {
        assert(finish_spec::<H>(None, false, i as usize) == Ok::<usize, ChainError>(i as usize));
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

// --- Append: the head the sink appends after, and what an append does to an accepted log ---

/// `tail_head`, as a function.
pub(crate) open spec fn tail_spec<H>(genesis: H, last: Option<Tail<H>>, before: Option<Tail<H>>)
    -> Result<(u64, H), TailError>
{
    match last {
        None => Ok((0u64, genesis)),
        Some(t) => {
            let chained = match before {
                None => t.seq == 0 && t.prev == genesis,
                Some(p) => (p.seq as int) + 1 == (t.seq as int) && p.hash == t.prev,
            };
            if !chained {
                Err(TailError::Broken)
            } else if t.seq == u64::MAX {
                Err(TailError::Full)
            } else {
                Ok(((t.seq + 1) as u64, t.hash))
            }
        }
    }
}

/// What the sink reads from a line of a log that verified (`parse_tail_line`).
pub(crate) open spec fn tail_of<H>(l: Line<H>) -> Tail<H> {
    Tail { seq: l.seq.unwrap() as u64, prev: l.prev.unwrap(), hash: l.stored.unwrap() }
}

pub(crate) open spec fn last_of<H>(s: Seq<Line<H>>) -> Option<Tail<H>> {
    if s.len() == 0 { None } else { Some(tail_of(s[s.len() - 1])) }
}

pub(crate) open spec fn before_of<H>(s: Seq<Line<H>>) -> Option<Tail<H>> {
    if s.len() < 2 { None } else { Some(tail_of(s[s.len() - 2])) }
}

/// On a log the verifier accepts, the sink's head is the verifier's: the next seq is the number
/// of entries and the last hash is the head of the chain. So an append writes exactly the entry
/// that `Audit.mk` builds (seq = length, prev_hash = head).
pub(crate) proof fn lemma_tail_is_head<H>(genesis: H, s: Seq<Line<H>>)
    requires
        linked_from(genesis, s, 0),
        s.len() < u64::MAX,
        s.len() <= usize::MAX,
    ensures
        tail_spec(genesis, last_of(s), before_of(s))
            == Ok::<(u64, H), TailError>((s.len() as u64, head_at(genesis, s, s.len() as int))),
{
    let n = s.len() as int;
    if n == 1 {
        assert(s[0].seq == Some(0usize));
        assert(head_at(genesis, s, 0) == genesis);
        assert(head_at(genesis, s, 1) == s[0].stored.unwrap());
    } else if n >= 2 {
        assert(s[n - 1].seq == Some((n - 1) as usize));
        assert(s[n - 2].seq == Some((n - 2) as usize));
        assert(head_at(genesis, s, n - 1) == s[n - 2].stored.unwrap());
        assert(head_at(genesis, s, n) == s[n - 1].stored.unwrap());
    }
}

/// The heads of a log and of the log with one more line agree up to the old length.
pub(crate) proof fn lemma_head_at_push<H>(genesis: H, s: Seq<Line<H>>, l: Line<H>, j: int)
    requires
        0 <= j <= s.len(),
    ensures
        head_at(genesis, s.push(l), j) == head_at(genesis, s, j),
    decreases j,
{
    if j > 0 {
        assert(s.push(l)[j - 1] == s[j - 1]);
        lemma_head_at_push(genesis, s, l, j - 1);
    }
}

/// The well-formed line an append adds after `n` entries with head `head` (strict mode).
pub(crate) open spec fn appended<H>(n: int, head: H, l: Line<H>) -> bool {
    &&& l.seq == Some(n as usize)
    &&& l.prev == Some(head)
    &&& l.stored.is_some()
    &&& l.computed == l.stored
}

proof fn lemma_run_push<H>(genesis: H, s: Seq<Line<H>>, l: Line<H>, anchor: Option<Anchor<H>>, i: int, hit: bool)
    requires
        0 <= i <= s.len(),
        s.len() + 1 <= usize::MAX,
        run_spec(head_at(genesis, s, i), i, hit, s, anchor) == Ok::<usize, ChainError>(s.len() as usize),
        anchor matches Some(a) ==> (hit <==> (a.seq as int) < i),
        appended(s.len() as int, head_at(genesis, s, s.len() as int), l),
    ensures
        run_spec(head_at(genesis, s, i), i, hit, s.push(l), anchor) == Ok::<usize, ChainError>((s.len() + 1) as usize),
    decreases s.len() - i,
{
    let t = s.push(l);
    let n = s.len() as int;
    if i < n {
        assert(t[i] == s[i]);
        let h = s[i].stored.unwrap();
        assert(head_at(genesis, s, i + 1) == h);
        let seen = match anchor { Some(a) => if a.seq == i as usize { true } else { hit }, None => hit };
        lemma_run_push(genesis, s, l, anchor, i + 1, seen);
    } else {
        let h = l.stored.unwrap();
        assert(t[n] == l);
        assert(link_spec(n as usize, head_at(genesis, s, n), l) == Ok::<(), LinkError>(()));
        match anchor {
            Some(a) => {
                assert(hit);
                assert(anchor_spec(n as usize, h, anchor, hit) == Ok::<bool, ChainError>(true));
            }
            None => {}
        }
        assert(run_spec(h, n + 1, hit, t, anchor) == finish_spec(anchor, hit, (n + 1) as usize));
    }
}

/// APPEND PRESERVES THE INVARIANT: if the verifier accepts a log (anchored or not), it accepts the
/// log with the entry an append writes (seq = length, prev_hash = head, entry_hash = hash of its
/// fields), and the new head is that entry's hash.
pub(crate) proof fn lemma_append_preserves<H>(genesis: H, s: Seq<Line<H>>, l: Line<H>, anchor: Option<Anchor<H>>)
    requires
        s.len() + 1 <= usize::MAX,
        run_spec(genesis, 0, false, s, anchor).is_ok(),
        appended(s.len() as int, head_at(genesis, s, s.len() as int), l),
    ensures
        run_spec(genesis, 0, false, s.push(l), anchor) == Ok::<usize, ChainError>((s.len() + 1) as usize),
        head_at(genesis, s.push(l), s.len() + 1int) == l.stored.unwrap(),
{
    assert(head_at(genesis, s, 0) == genesis);
    lemma_accepted_is_linked(genesis, 0, false, s, anchor);
    lemma_run_push(genesis, s, l, anchor, 0, false);
    assert(head_at(genesis, s.push(l), 0) == genesis);
    assert(s.push(l)[s.len() as int] == l);
}

/// NO REORDERING: in two accepted logs a line can only sit at one index (its seq). So an accepted
/// log is never a different arrangement of another accepted log's lines.
pub(crate) proof fn lemma_reorder_rejected<H>(genesis: H, s: Seq<Line<H>>, t: Seq<Line<H>>,
    a1: Option<Anchor<H>>, a2: Option<Anchor<H>>, j: int, k: int)
    requires
        s.len() <= usize::MAX,
        t.len() <= usize::MAX,
        run_spec(genesis, 0, false, s, a1).is_ok(),
        run_spec(genesis, 0, false, t, a2).is_ok(),
        0 <= j < t.len(),
        0 <= k < s.len(),
        t[j] == s[k],
    ensures
        j == k,
{
    assert(head_at(genesis, s, 0) == genesis);
    assert(head_at(genesis, t, 0) == genesis);
    lemma_accepted_is_linked(genesis, 0, false, s, a1);
    lemma_accepted_is_linked(genesis, 0, false, t, a2);
    assert(t[j].seq == Some(j as usize));
    assert(s[k].seq == Some(k as usize));
}

/// NO TRUNCATION PAST THE ANCHOR: a log accepted against the anchor (seq k, hash h) has more
/// than k entries and entry k carries h. (`lemma_anchor_present` from the start of the walk.)
pub(crate) proof fn lemma_truncation_rejected<H>(genesis: H, s: Seq<Line<H>>, a: Anchor<H>)
    requires
        s.len() <= usize::MAX,
        run_spec(genesis, 0, false, s, Some(a)).is_ok(),
    ensures
        (a.seq as int) < s.len(),
        s[a.seq as int].stored == Some(a.hash),
{
    assert(head_at(genesis, s, 0) == genesis);
    lemma_anchor_present(genesis, 0, false, s, a);
}

// --- Rollback poisoning (A-ROLLBACK): a sink whose rollback failed accepts no further append ---

/// The I/O outcome of one append the sink attempts.
pub(crate) enum Io {
    /// written, synced and anchored: the append reports Ok
    Written,
    /// failed, and the rollback restored the log
    FailedRolledBack,
    /// failed, and the rollback failed: the entry may remain in the log
    FailedNotRolledBack,
}

/// One append on a sink with poison flag `p`, by `may_append` and `poisoned_after_failure`:
/// (reported Ok, the entry may remain in the log, new poison flag).
pub(crate) open spec fn attempt_spec(p: bool, io: Io) -> (bool, bool, bool) {
    if !p {
        match io {
            Io::Written => (true, true, p),
            Io::FailedRolledBack => (false, false, p || !true),
            Io::FailedNotRolledBack => (false, true, p || !false),
        }
    } else {
        (false, false, p)
    }
}

/// A run of attempts: (appends reported Ok, entries that may remain, final poison flag).
pub(crate) open spec fn attempts_spec(p: bool, ios: Seq<Io>) -> (nat, nat, bool)
    decreases ios.len(),
{
    if ios.len() == 0 {
        (0, 0, p)
    } else {
        let (ok, left, p1) = attempt_spec(p, ios[0]);
        let (oks, lefts, pn) = attempts_spec(p1, ios.subrange(1, ios.len() as int));
        ((if ok { 1nat } else { 0nat }) + oks, (if left { 1nat } else { 0nat }) + lefts, pn)
    }
}

/// POISONED IS FINAL: once poisoned, no later append reports Ok or writes, whatever the I/O does.
pub(crate) proof fn lemma_poison_final(ios: Seq<Io>)
    ensures
        attempts_spec(true, ios) == (0nat, 0nat, true),
    decreases ios.len(),
{
    if ios.len() > 0 {
        lemma_poison_final(ios.subrange(1, ios.len() as int));
    }
}

/// "Err means no entry", up to one: from a fresh sink, the entries in the log are exactly the
/// appends reported Ok while not poisoned, plus at most ONE entry whose append reported Err (the
/// one whose rollback failed, which poisons the sink).
pub(crate) proof fn lemma_at_most_one_orphan(p: bool, ios: Seq<Io>)
    ensures
        ({
            let (ok, left, pn) = attempts_spec(p, ios);
            &&& left <= ok + (if p { 0nat } else { 1nat })
            &&& (!pn ==> left == ok)
            &&& (p ==> pn)
        }),
    decreases ios.len(),
{
    if ios.len() > 0 {
        let rest = ios.subrange(1, ios.len() as int);
        let (ok1, left1, p1) = attempt_spec(p, ios[0]);
        lemma_at_most_one_orphan(p1, rest);
        if p1 && !p {
            lemma_poison_final(rest);
        }
    }
}

} // verus!
