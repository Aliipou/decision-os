//! Membership by individual signed pledges (J8-20) and unilateral exit (J2-19). A scope's
//! authority is the count of distinct persons with a live pledge naming this constitution;
//! an exit needs only the member's own signature, so no operator can keep anyone bound.

use std::collections::BTreeSet;

use dos_core::sign::hex_encode;

use crate::GovError;
use crate::json::{self, check_safe, num, obj, s, unum};
use crate::sig::{GovDomain, PublicKey};

/// Longest pledge term: about five years. Pledges are term-bound and renewed, never forever.
pub const MAX_TERM: i64 = 5 * 366 * 86_400;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pledge {
    pub person: PublicKey,
    pub scope: u64,
    pub constitution: [u8; 32],
    pub since: i64,
    pub until: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exit {
    pub person: PublicKey,
    pub scope: u64,
    pub time: i64,
}

impl Pledge {
    pub fn payload(&self) -> Result<Vec<u8>, GovError> {
        json::jcs(&obj(vec![
            ("constitution", s(&hex_encode(&self.constitution))),
            ("format", s("dos-pledge/v1")),
            ("person", s(&self.person.to_hex())),
            ("scope", unum(self.scope)),
            ("since", num(check_safe(self.since, "pledge.since")?)),
            ("until", num(check_safe(self.until, "pledge.until")?)),
        ]))
    }
}

impl Exit {
    pub fn payload(&self) -> Result<Vec<u8>, GovError> {
        json::jcs(&obj(vec![
            ("format", s("dos-exit/v1")),
            ("person", s(&self.person.to_hex())),
            ("scope", unum(self.scope)),
            ("time", num(check_safe(self.time, "exit.time")?)),
        ]))
    }
}

pub struct Membership {
    constitution: [u8; 32],
    pledges: Vec<Pledge>,
    exits: Vec<Exit>,
}

impl Membership {
    pub fn new(constitution: [u8; 32]) -> Membership {
        Membership {
            constitution,
            pledges: vec![],
            exits: vec![],
        }
    }

    pub fn add_pledge(&mut self, p: Pledge, sig: &[u8; 64]) -> Result<(), GovError> {
        p.person.verify(GovDomain::Pledge, &p.payload()?, sig)?;
        if p.constitution != self.constitution {
            return Err(GovError::ConstitutionMismatch);
        }
        let term = p.until.checked_sub(p.since).ok_or(GovError::PledgeTerm)?;
        if term <= 0 || term > MAX_TERM {
            return Err(GovError::PledgeTerm);
        }
        self.pledges.push(p);
        Ok(())
    }

    /// Exit: only the member's signature is checked. Nothing else can refuse it.
    pub fn add_exit(&mut self, e: Exit, sig: &[u8; 64]) -> Result<(), GovError> {
        e.person.verify(GovDomain::Exit, &e.payload()?, sig)?;
        self.exits.push(e);
        Ok(())
    }

    /// `Live` of the model: a pledge in its term with no exit of the same person from the
    /// same scope in `[since, t]`. Rejoining takes a newer pledge, which only the person signs.
    fn live(&self, scope: u64, t: i64, p: &PublicKey) -> bool {
        self.pledges.iter().any(|x| {
            x.person == *p
                && x.scope == scope
                && x.since <= t
                && t < x.until
                && !self
                    .exits
                    .iter()
                    .any(|e| e.person == *p && e.scope == scope && x.since <= e.time && e.time <= t)
        })
    }

    /// The live members: exactly the persons the scope binds at `t`.
    pub fn members(&self, scope: u64, t: i64) -> BTreeSet<PublicKey> {
        self.pledges
            .iter()
            .map(|x| x.person)
            .filter(|p| self.live(scope, t, p))
            .collect()
    }

    pub fn binds(&self, scope: u64, t: i64, p: &PublicKey) -> bool {
        self.live(scope, t, p)
    }

    /// The scope root has authority only with at least `threshold` (>= 1) live pledges.
    pub fn authority(&self, scope: u64, t: i64, threshold: usize) -> Result<usize, GovError> {
        let n = self.members(scope, t).len();
        if threshold == 0 || n < threshold {
            return Err(GovError::AuthorityBelowThreshold);
        }
        Ok(n)
    }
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
    use crate::sig::Signer;

    const C: [u8; 32] = [7; 32];
    fn pledge(k: &Signer, c: [u8; 32], since: i64, until: i64) -> (Pledge, [u8; 64]) {
        let p = Pledge {
            person: k.public(),
            scope: 5,
            constitution: c,
            since,
            until,
        };
        let sig = k.sign(GovDomain::Pledge, &p.payload().unwrap());
        (p, sig)
    }

    #[test]
    fn pledges_exit_authority() {
        let ks: Vec<Signer> = (1..=3u8).map(|i| Signer::from_secret(&[i; 32])).collect();
        let mut m = Membership::new(C);
        for k in &ks[..2] {
            let (p, s) = pledge(k, C, 0, 100);
            m.add_pledge(p, &s).unwrap();
        }
        // a duplicate pledge counts once
        let (p, s) = pledge(&ks[0], C, 0, 100);
        m.add_pledge(p, &s).unwrap();
        let (p, s) = pledge(&ks[2], [8; 32], 0, 100);
        assert_eq!(m.add_pledge(p, &s), Err(GovError::ConstitutionMismatch));
        let (p, s) = pledge(&ks[2], C, 0, MAX_TERM + 1);
        assert_eq!(m.add_pledge(p, &s), Err(GovError::PledgeTerm));
        let (p, _) = pledge(&ks[2], C, 0, 100);
        assert_eq!(m.add_pledge(p, &[0; 64]), Err(GovError::BadSignature));
        assert_eq!(m.authority(5, 10, 2), Ok(2));
        assert_eq!(
            m.authority(5, 100, 1),
            Err(GovError::AuthorityBelowThreshold)
        );
        assert_eq!(
            m.authority(5, 10, 0),
            Err(GovError::AuthorityBelowThreshold)
        );
        // exit, signed by the member alone
        let e = Exit {
            person: ks[1].public(),
            scope: 5,
            time: 9,
        };
        let forged = ks[0].sign(GovDomain::Exit, &e.payload().unwrap());
        assert_eq!(m.add_exit(e.clone(), &forged), Err(GovError::BadSignature));
        let sig = ks[1].sign(GovDomain::Exit, &e.payload().unwrap());
        m.add_exit(e, &sig).unwrap();
        assert!(!m.binds(5, 10, &ks[1].public()));
        assert!(m.binds(5, 8, &ks[1].public()));
        assert_eq!(
            m.authority(5, 10, 2),
            Err(GovError::AuthorityBelowThreshold)
        );
        // the old pledge stays dead; rejoining takes a newer pledge of the member's own
        assert!(!m.binds(5, 30, &ks[1].public()));
        let (p, s) = pledge(&ks[1], C, 20, 100);
        m.add_pledge(p, &s).unwrap();
        assert!(m.binds(5, 30, &ks[1].public()));
        assert!(!m.binds(5, 15, &ks[1].public()));
    }
}
