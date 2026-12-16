//! Votable domains (Formal Core v2 section 4.3, C5). Only typed matter classes over a declared
//! commons that no individual owns can be decided by vote; a vote binds only those who voted
//! yes; a right op, a floor op or an individually owned object is never decided by vote.

use std::collections::{BTreeMap, BTreeSet};

use dos_core::sign::hex_encode;

use crate::GovError;
use crate::json::{self, obj, s, unum};
use crate::policy::{self, Act, Op, Policy, Registry};
use crate::sig::{GovDomain, PublicKey};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ballot {
    pub voter: u64,
    pub yes: bool,
    pub sig: [u8; 64],
}

pub fn ballot_payload(motion: &[u8; 32], voter: u64, yes: bool) -> Result<Vec<u8>, GovError> {
    json::jcs(&obj(vec![
        ("choice", s(if yes { "yes" } else { "no" })),
        ("format", s("dos-ballot/v1")),
        ("motion", s(&hex_encode(motion))),
        ("voter", unum(voter)),
    ]))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// Exactly the persons the decision binds: the distinct yes voters of the electorate.
    pub bound: Vec<u64>,
    /// Electorate members who did not vote yes: not bound, whatever the result.
    pub not_bound: Vec<u64>,
}

/// Tally a motion `op` over resource `scope`. Refuses before counting if the matter is not
/// votable here. A voter with any valid `no` ballot does not count as yes.
pub fn tally(
    p: &Policy,
    reg: &Registry,
    op: Op,
    scope: u64,
    motion: &[u8; 32],
    ballots: &[Ballot],
    persons: &BTreeMap<u64, PublicKey>,
) -> Result<Outcome, GovError> {
    if op.is_right() {
        return Err(GovError::VoteRightOp);
    }
    if reg.owned(scope) {
        return Err(GovError::VoteOverOwned);
    }
    if p.floor.contains(&op) {
        return Err(GovError::FloorRight);
    }
    let matter = op.matter_of().ok_or(GovError::VoteNoRule)?;
    if !p.commons.contains(&scope) {
        return Err(GovError::VoteNoRule);
    }
    let rules: Vec<_> = p
        .votes
        .iter()
        .filter(|v| v.matter == matter && v.scope == scope)
        .collect();
    if rules.is_empty() {
        return Err(GovError::VoteNoRule);
    }
    let mut yes = BTreeSet::new();
    let mut no = BTreeSet::new();
    for b in ballots {
        let Some(key) = persons.get(&b.voter) else {
            continue;
        };
        let payload = ballot_payload(motion, b.voter, b.yes)?;
        if key.verify(GovDomain::Ballot, &payload, &b.sig).is_ok() {
            if b.yes {
                yes.insert(b.voter)
            } else {
                no.insert(b.voter)
            };
        }
    }
    let yes: Vec<u64> = yes.difference(&no).copied().collect();
    // the first rule whose threshold is met decides; bound = its electorate's yes voters
    for v in rules {
        let bound: Vec<u64> = yes
            .iter()
            .copied()
            .filter(|x| v.electorate.contains(x))
            .collect();
        let act = Act {
            res: scope,
            op,
            consenters: vec![],
            yes: bound.clone(),
            bound: bound.clone(),
        };
        if policy::vote_passes(p, reg, &act) && policy::permits(p, reg, &act) {
            let not_bound = v
                .electorate
                .iter()
                .copied()
                .filter(|x| !bound.contains(x))
                .collect();
            return Ok(Outcome { bound, not_bound });
        }
    }
    Err(GovError::VoteNotEnoughYes)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;
    use crate::policy::{Matter, RightOp, VoteRule, core};
    use crate::sig::Signer;

    fn key(i: u64) -> Signer {
        Signer::from_secret(&[i as u8 + 1; 32])
    }
    fn persons() -> BTreeMap<u64, PublicKey> {
        (1..=4).map(|i| (i, key(i).public())).collect()
    }
    fn pol() -> Policy {
        Policy {
            votes: vec![VoteRule {
                matter: Matter::Schedule,
                scope: 200,
                k: 2,
                electorate: vec![1, 2, 3],
            }],
            commons: vec![200],
            ..core()
        }
    }
    fn reg() -> Registry {
        Registry {
            titles: vec![(100, 1)],
            disputed: vec![],
        }
    }
    const M: [u8; 32] = [5; 32];
    fn ballot(v: u64, yes: bool) -> Ballot {
        Ballot {
            voter: v,
            yes,
            sig: key(v).sign(GovDomain::Ballot, &ballot_payload(&M, v, yes).unwrap()),
        }
    }
    const SCHED: Op = Op::Matter(Matter::Schedule);

    #[test]
    fn binds_only_yes_voters() {
        let o = tally(
            &pol(),
            &reg(),
            SCHED,
            200,
            &M,
            &[ballot(1, true), ballot(2, true), ballot(3, false)],
            &persons(),
        )
        .unwrap();
        assert_eq!(o.bound, vec![1, 2]);
        assert_eq!(o.not_bound, vec![3]);
    }

    #[test]
    fn refusals() {
        let b = [ballot(1, true), ballot(2, true), ballot(3, true)];
        assert_eq!(
            tally(
                &pol(),
                &reg(),
                Op::Right(RightOp::Spend),
                200,
                &M,
                &b,
                &persons()
            ),
            Err(GovError::VoteRightOp)
        );
        assert_eq!(
            tally(&pol(), &reg(), SCHED, 100, &M, &b, &persons()),
            Err(GovError::VoteOverOwned)
        );
        assert_eq!(
            tally(
                &pol(),
                &reg(),
                Op::Matter(Matter::Standard),
                200,
                &M,
                &b,
                &persons()
            ),
            Err(GovError::VoteNoRule)
        );
        assert_eq!(
            tally(&pol(), &reg(), Op::Other(3), 200, &M, &b, &persons()),
            Err(GovError::VoteNoRule)
        );
        let mut fl = pol();
        fl.floor.push(SCHED);
        assert_eq!(
            tally(&fl, &reg(), SCHED, 200, &M, &b, &persons()),
            Err(GovError::FloorRight)
        );
    }

    #[test]
    fn duplicate_forged_outsider_and_split_ballots_do_not_count() {
        let mut forged = ballot(2, true);
        forged.sig = ballot(1, true).sig;
        let b = [ballot(1, true), ballot(1, true), forged, ballot(4, true)];
        assert_eq!(
            tally(&pol(), &reg(), SCHED, 200, &M, &b, &persons()),
            Err(GovError::VoteNotEnoughYes)
        );
        let split = [ballot(1, true), ballot(2, true), ballot(2, false)];
        assert_eq!(
            tally(&pol(), &reg(), SCHED, 200, &M, &split, &persons()),
            Err(GovError::VoteNotEnoughYes)
        );
        // a ballot for another motion does not count
        let other = Ballot {
            voter: 2,
            yes: true,
            sig: key(2).sign(
                GovDomain::Ballot,
                &ballot_payload(&[6; 32], 2, true).unwrap(),
            ),
        };
        assert_eq!(
            tally(
                &pol(),
                &reg(),
                SCHED,
                200,
                &M,
                &[ballot(1, true), other],
                &persons()
            ),
            Err(GovError::VoteNotEnoughYes)
        );
    }
}
