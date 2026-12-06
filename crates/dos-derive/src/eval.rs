//! UNTRUSTED reference evaluator: decides like `CoreV2.evaluate` and emits a derivation.
//! It searches for a delegation chain (the Lean model takes the chain from the action); the
//! checker never searches, it only replays what this module wrote down.

use crate::derivation::{Derivation, Fact, Step, rule};
use crate::model::{
    self, DeferReason, DenyReason, Facts, Grant, Policy, RULE_SET, Request, Verdict,
};

/// A chain, leaf first and root last (as `CoreV2.Action.chain`), plus the machine owner.
struct Auth<'a> {
    chain: Vec<&'a Grant>,
    machine: (u64, u64),
}

/// Decide `request` and return the verdict with its derivation.
pub fn evaluate(policy: &Policy, facts: &Facts, request: &Request) -> Derivation {
    let a = request;
    let auth = authorize(facts, a);
    let claim = if model::hard_denied(policy, a) {
        Verdict::Deny(DenyReason::Forbidden)
    } else if !model::trusted(a.src) {
        Verdict::Deny(DenyReason::UntrustedInstruction)
    } else if !model::ownership_clear(facts, a) {
        Verdict::Defer(DeferReason::OwnershipUnclear)
    } else if auth.is_none() {
        Verdict::Deny(DenyReason::NoGrant)
    } else if model::learned_denied(policy, a) {
        Verdict::Defer(DeferReason::RuleConflict)
    } else if !model::consents_ok(facts, a) {
        Verdict::Defer(DeferReason::ConsentMissing)
    } else {
        Verdict::Allow
    };
    let mut b = Builder::default();
    match (&claim, &auth) {
        (Verdict::Allow, Some(au)) => {
            let auth_ix = b.authorized(a, au);
            let trusted = b.push(rule::TRUSTED, vec![]);
            let titles: Vec<usize> = model::res(a)
                .iter()
                .filter_map(|x| facts.titles.iter().find(|t| t.0 == *x))
                .map(|t| b.fact(Fact::Title(t.0, t.1)))
                .collect();
            let clear = b.push(rule::OWNERSHIP_CLEAR, titles);
            let mut vcs = Vec::new();
            for h in model::needs_consent(facts, a) {
                if let Some(c) = facts
                    .consents
                    .iter()
                    .find(|c| c.person == h && model::consent_record_ok(c, a))
                {
                    let cf = b.fact(Fact::Consent(c.clone()));
                    vcs.push(b.push(rule::VALID_CONSENT, vec![cf]));
                }
            }
            let cok = b.push(rule::CONSENTS_OK, vcs);
            b.push(rule::ALLOW, vec![trusted, clear, auth_ix, cok]);
        }
        (Verdict::Defer(DeferReason::RuleConflict | DeferReason::ConsentMissing), Some(au)) => {
            b.authorized(a, au);
        }
        _ => {}
    }
    Derivation {
        rules: RULE_SET.to_owned(),
        claim,
        steps: b.steps,
    }
}

#[derive(Default)]
struct Builder {
    steps: Vec<Step>,
}

impl Builder {
    fn push(&mut self, r: &str, premises: Vec<usize>) -> usize {
        self.steps.push(Step {
            rule: r.to_owned(),
            premises,
            fact: None,
        });
        self.steps.len() - 1
    }

    fn fact(&mut self, x: Fact) -> usize {
        self.steps.push(Step {
            rule: rule::FACT.to_owned(),
            premises: vec![],
            fact: Some(x),
        });
        self.steps.len() - 1
    }

    /// Root first, then each link down to the leaf, then `authorized`.
    fn authorized(&mut self, a: &Request, au: &Auth<'_>) -> usize {
        let mut prev = None;
        for g in au.chain.iter().rev() {
            let gf = self.fact(Fact::Grant((*g).clone()));
            prev = Some(match prev {
                None => {
                    let p = self.fact(Fact::Person(a.principal));
                    let t = self.fact(Fact::Title(a.res, a.principal));
                    self.push(rule::ROOT_LINK, vec![gf, p, t])
                }
                Some(par) => self.push(rule::LINK, vec![gf, par]),
            });
        }
        let m = self.fact(Fact::Machine(au.machine.0, au.machine.1));
        let p = self.fact(Fact::Person(au.machine.1));
        let mut prem = vec![m, p];
        prem.extend(prev);
        self.push(rule::AUTHORIZED, prem)
    }
}

/// `CoreV2.Authorized`, searching the grant set for a chain.
fn authorize<'a>(f: &'a Facts, a: &Request) -> Option<Auth<'a>> {
    let machine = *f
        .machines
        .iter()
        .find(|m| m.0 == a.actor && f.persons.contains(&m.1))?;
    f.grants
        .iter()
        .filter(|g| g.grantee == a.actor)
        .find_map(|g| chain_from(f, a, g, &mut vec![]))
        .map(|chain| Auth { chain, machine })
}

/// A chain from `g` up to a root, without repeating a grant (a minimal chain never repeats
/// one, so this search is complete). Depth is bounded by the number of grants.
fn chain_from<'a>(
    f: &'a Facts,
    a: &Request,
    g: &'a Grant,
    path: &mut Vec<&'a Grant>,
) -> Option<Vec<&'a Grant>> {
    if model::root_link(f, a, g) {
        let mut c = path.clone();
        c.push(g);
        return Some(c);
    }
    path.push(g);
    let mut found = None;
    for p in &f.grants {
        if found.is_none() && !path.contains(&p) && model::link(f, a, g, p) {
            found = chain_from(f, a, p, path);
        }
    }
    path.pop();
    found
}
