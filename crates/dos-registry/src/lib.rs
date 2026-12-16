//! Decision OS ownership registry (workstream F, `design/registry.md`, decision E36).
//!
//! Title is EVIDENCE-ONLY. The registry state is the fold of a closed list of signed
//! evidence records over an append-only, replicated, anchored log; nothing else changes
//! it. There is no operator, kernel, attestor or majority path to a title, and no default
//! owner: an object nobody holds is DEFER, never the operator's or the state's.
//!
//! * Title states: undisputed sole or joint holding, disputed (challenged or claimed by a
//!   rival: DEFER for everyone), commons (non-exclusive use only; never acquired,
//!   transferred or granted exclusively).
//! * Look-through: a holder that is an entity resolves through its members to living
//!   human roots; unknown members, cycles and nominee loops, state-class entities and
//!   chains deeper than [`state::MAX_LOOK_THROUGH`] are refused.
//! * Death or incapacity of a root lapses what it delegated (its chains no longer verify)
//!   and freezes its holdings (estate: DEFER) until succession or adjudication.
//! * Artifacts an agent creates under a capability chain vest in the chain root.
//! * First registration is not acquisition: a registration on an object that already has
//!   a record makes it disputed; possession and improvement claims wait out a challenge
//!   window before they are actionable.
//! * The log is replicated and anchored with `dos_audit` anchors; a lost, diverging or
//!   unverifiable registry answers DENY to every lookup.
//!
//! Lean model: `formal/core-v2/CoreV2.lean`, part 3 (theorems `reg_*`).
#![forbid(unsafe_code)]

extern crate alloc;

pub mod error;
pub mod ids;
pub mod log;
pub mod lookup;
pub mod record;
pub mod state;

pub use error::Reject;
pub use log::{
    AnchoredRegistry, FileReplica, LoadError, LoadPolicy, MemReplica, Replica, SubmitError,
    entry_line, load,
};
pub use lookup::{Access, Reason, TitleDecision};
pub use record::{Kind, Record};
pub use state::{Basis, Ctx, LookErr, PersonAnchors, Registry, Status, Title};

use dos_authority::{BuiltinPdp, SignedCapability, verify_chain_owned};
use dos_core::store::{RevocationSource, StoreError};
use dos_core::verdict::Verdict;

/// The verdict for a capability chain acting on `request.resource` (E15 owned-only path
/// with a decidable owner). The chain must verify with the registry's living persons as
/// its human anchors (a dead or incapacitated root lapses the chain) and the builtin PDP
/// must grant; then the root must be the one who decides the object
/// ([`Registry::decide_root`]): commons, joint without a mandate, disputed, estate and
/// unowned objects are DEFER (no owner is picked), someone else's object is DENY.
pub fn chain_verdict<R: RevocationSource + ?Sized>(
    registry: Option<&Registry>,
    pdp: &BuiltinPdp,
    chain: &[SignedCapability],
    request: &dos_authority::Request<'_>,
    access: Access,
    revocations: &R,
    now_ms: i64,
) -> (Verdict, &'static str) {
    let Some(reg) = registry else {
        return (Verdict::Deny, Reason::RegistryUnverifiable.code());
    };
    let anchors = PersonAnchors(reg);
    let d = pdp.decide_owned(chain, request, &anchors, revocations, now_ms);
    if d.verdict != Verdict::Allow {
        return (Verdict::Deny, d.reason);
    }
    let root = match verify_chain_owned(chain, &anchors, revocations, now_ms) {
        Ok(v) => v.root_kid().to_hex(),
        Err(e) => return (Verdict::Deny, e.code()),
    };
    let t = reg.decide_root(request.resource, &root, access, now_ms);
    (t.verdict, t.reason.code())
}

fn pep_access(a: dos_pep::Access) -> Access {
    match a {
        dos_pep::Access::Use => Access::Use,
        dos_pep::Access::Exclusive => Access::Exclusive,
    }
}

impl dos_pep::TitleSource for Registry {
    fn title_verdict(
        &self,
        q: &dos_pep::TitleQuery<'_>,
        now_unix_ms: i64,
    ) -> Result<Verdict, StoreError> {
        Ok(self
            .decide(q.object, q.principal, pep_access(q.access), now_unix_ms)
            .verdict)
    }
}

impl dos_pep::TitleSource for AnchoredRegistry<'_> {
    fn title_verdict(
        &self,
        q: &dos_pep::TitleQuery<'_>,
        now_unix_ms: i64,
    ) -> Result<Verdict, StoreError> {
        Ok(self
            .decide(q.object, q.principal, pep_access(q.access), now_unix_ms)
            .verdict)
    }
}
