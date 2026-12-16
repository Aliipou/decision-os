//! Title lookup: what the registry says about one principal acting on one object.
//!
//! The answer is a verdict on the `dos_core` lattice and is only ever MET with the other
//! verdicts (it can lower a decision, never raise one). It is ALLOW only when the title is
//! decidable and is the principal's: sole undisputed title resolving to exactly this
//! living human, a joint title with a live mandate from every co-owner, or non-exclusive
//! use of a commons object (the access floor). Everything else is DEFER (routed to the
//! identified owners or claimants, never to the operator) or DENY.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

use dos_core::verdict::Verdict;

use crate::ids::{is_person_id, object_is_valid};
use crate::state::{LookErr, Registry, Status, Title};

/// What the principal wants to do with the object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Use that excludes nobody (read, draw water, walk a path).
    Use,
    /// Anything that excludes others or disposes: write, transfer, destroy, grant.
    Exclusive,
}

macro_rules! reasons {
    ($($v:ident => $c:literal,)*) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Reason { $($v,)* }
        impl Reason {
            pub const fn code(self) -> &'static str {
                match self { $(Reason::$v => $c,)* }
            }
        }
    };
}

reasons! {
    Owner => "owner",
    JointMandate => "joint_mandate",
    CommonsAccess => "commons_access",
    RegistryUnverifiable => "registry_unverifiable",
    BadQuery => "bad_query",
    PrincipalUnknown => "principal_unknown",
    PrincipalDeceased => "principal_deceased",
    PrincipalIncapacitated => "principal_incapacitated",
    CommonsNonExclusive => "commons_non_exclusive",
    CommonsNoRoot => "commons_no_root",
    NoOwner => "no_owner",
    Disputed => "disputed",
    ChallengeWindow => "challenge_window",
    Estate => "estate",
    RootIncapacitated => "root_incapacitated",
    LookThroughRejected => "look_through_rejected",
    JointRuleRequired => "joint_rule_required",
    OwnerConsentRequired => "owner_consent_required",
    NotOwner => "not_owner",
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TitleDecision {
    pub verdict: Verdict,
    pub reason: Reason,
    /// Who a DEFER goes to: identified owners, co-owners or claimants (E38). Never the
    /// operator; empty when there is nobody to ask (then the DEFER simply holds).
    pub route_to: Vec<String>,
    /// The records that shaped the title (sequence numbers, oldest first).
    pub provenance: Vec<u64>,
}

impl TitleDecision {
    pub(crate) fn new(verdict: Verdict, reason: Reason) -> TitleDecision {
        TitleDecision {
            verdict,
            reason,
            route_to: Vec::new(),
            provenance: Vec::new(),
        }
    }
    fn routed(mut self, to: &BTreeSet<String>) -> TitleDecision {
        self.route_to = to.iter().cloned().collect();
        self
    }
}

fn deny(r: Reason) -> TitleDecision {
    TitleDecision::new(Verdict::Deny, r)
}
fn defer(r: Reason) -> TitleDecision {
    TitleDecision::new(Verdict::Defer, r)
}

impl Registry {
    /// The title verdict for `principal` (a person kid) doing `access` on `object` at
    /// `now_ms`. Total: every input gets an answer; no input gets ALLOW by default.
    pub fn decide(
        &self,
        object: &str,
        principal: &str,
        access: Access,
        now_ms: i64,
    ) -> TitleDecision {
        self.decide_inner(object, principal, access, now_ms, false)
    }

    /// The verdict for a capability chain rooted at `root` over `object` (the E15
    /// owned-only path). Stricter than [`Registry::decide`]: a root can delegate only
    /// what it alone decides. Commons, joint without a mandate, disputed, estate and
    /// unknown titles are DEFER (no owner is picked); a title that is someone else's is
    /// DENY (the root's domain does not cover it).
    pub fn decide_root(
        &self,
        object: &str,
        root: &str,
        access: Access,
        now_ms: i64,
    ) -> TitleDecision {
        self.decide_inner(object, root, access, now_ms, true)
    }

    fn decide_inner(
        &self,
        object: &str,
        principal: &str,
        access: Access,
        now_ms: i64,
        chain_root: bool,
    ) -> TitleDecision {
        if !object_is_valid(object) || !is_person_id(principal) {
            return deny(Reason::BadQuery);
        }
        match self.person(principal).map(|p| p.status) {
            None => return deny(Reason::PrincipalUnknown),
            Some(Status::Dead) => return deny(Reason::PrincipalDeceased),
            Some(Status::Incapacitated) => return deny(Reason::PrincipalIncapacitated),
            Some(Status::Living) => {}
        }
        let provenance = self
            .object(object)
            .map(|e| e.provenance.clone())
            .unwrap_or_default();
        let mut d = self.title_of(object, principal, access, now_ms, chain_root);
        d.provenance = provenance;
        d
    }

    fn title_of(
        &self,
        object: &str,
        principal: &str,
        access: Access,
        now_ms: i64,
        chain_root: bool,
    ) -> TitleDecision {
        if self.is_commons(object) {
            // Non-exclusion invariant: no exclusive act on a commons object, by anyone.
            if access == Access::Exclusive {
                return deny(Reason::CommonsNonExclusive);
            }
            // Nobody owns a commons object, so nobody can root a delegation over it.
            if chain_root {
                return defer(Reason::CommonsNoRoot);
            }
            return TitleDecision::new(Verdict::Allow, Reason::CommonsAccess);
        }
        let Some(entry) = self.object(object) else {
            // No owner: DEFER. Never a default owner, never the operator (J4-04, J8-12).
            return defer(Reason::NoOwner);
        };
        let (holders, basis, since) = match &entry.title {
            Title::Commons => return deny(Reason::CommonsNonExclusive),
            Title::Disputed { prior, claims } => {
                let mut to = self.roots_of(prior).unwrap_or_default();
                to.extend(claims.iter().cloned());
                return defer(Reason::Disputed).routed(&to);
            }
            Title::Held {
                holders,
                basis,
                since_ms,
            } => (holders, *basis, *since_ms),
        };
        let roots = match self.roots_of(holders) {
            Ok(r) => r,
            Err(LookErr::Unknown | LookErr::Cycle | LookErr::StateClass | LookErr::TooDeep) => {
                return deny(Reason::LookThroughRejected);
            }
        };
        let living: BTreeSet<String> = roots
            .iter()
            .filter(|r| self.is_living(r))
            .cloned()
            .collect();
        if basis.has_window() && now_ms < since.saturating_add(self.genesis().challenge_window_ms) {
            return defer(Reason::ChallengeWindow).routed(&roots);
        }
        if roots
            .iter()
            .any(|r| self.person(r).is_some_and(|p| p.status == Status::Dead))
        {
            return defer(Reason::Estate).routed(&living);
        }
        if living.len() != roots.len() {
            return defer(Reason::RootIncapacitated).routed(&living);
        }
        if !roots.contains(principal) {
            if chain_root {
                return deny(Reason::NotOwner);
            }
            // Someone else's property: their right, their decision (E36, E38).
            return defer(Reason::OwnerConsentRequired).routed(&roots);
        }
        if roots.len() == 1 {
            return TitleDecision::new(Verdict::Allow, Reason::Owner);
        }
        let mandate = self
            .mandates
            .get(&(String::from(object), String::from(principal)))
            .is_some_and(|(exp, v, signed)| {
                now_ms < *exp && *v == entry.version && *signed == roots
            });
        if mandate {
            return TitleDecision::new(Verdict::Allow, Reason::JointMandate);
        }
        let others: BTreeSet<String> = roots.iter().filter(|r| *r != principal).cloned().collect();
        defer(Reason::JointRuleRequired).routed(&others)
    }
}
