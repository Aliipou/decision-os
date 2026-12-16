//! Rights-clarity non-regression for transitions (E39, J8-04): a registry transition is
//! admitted only if no resource goes from clear (undisputed, titled or a declared commons) to
//! unclear, and no owner leaves a title without that owner's signed release. Per resource,
//! never aggregate (R7); the counts are reported, and cannot fall (`transition_count_mono`).

use std::collections::{BTreeMap, BTreeSet};

use crate::GovError;
use crate::json::{self, obj, s, unum};
use crate::policy::{Policy, Registry, clear};
use crate::sig::{GovDomain, PublicKey};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub owner: u64,
    pub res: u64,
    pub sig: [u8; 64],
}

pub fn release_payload(owner: u64, res: u64) -> Result<Vec<u8>, GovError> {
    json::jcs(&obj(vec![
        ("format", s("dos-release/v1")),
        ("owner", unum(owner)),
        ("res", unum(res)),
    ]))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    pub clear_before: usize,
    pub clear_after: usize,
    pub resources: usize,
}

pub fn check_transition(
    p: &Policy,
    before: &Registry,
    after: &Registry,
    releases: &[Release],
    persons: &BTreeMap<u64, PublicKey>,
) -> Result<Report, GovError> {
    let mut rs: BTreeSet<u64> = before.resources();
    rs.extend(after.resources());
    rs.extend(p.commons.iter().copied());
    let released = |owner: u64, res: u64| -> bool {
        let Some(k) = persons.get(&owner) else {
            return false;
        };
        let Ok(payload) = release_payload(owner, res) else {
            return false;
        };
        releases.iter().any(|r| {
            r.owner == owner
                && r.res == res
                && k.verify(GovDomain::Release, &payload, &r.sig).is_ok()
        })
    };
    let mut cb = 0;
    let mut ca = 0;
    for r in &rs {
        let b = clear(p, before, *r);
        let a = clear(p, after, *r);
        if b && !a {
            return Err(GovError::ClarityRegression);
        }
        cb += usize::from(b);
        ca += usize::from(a);
        for t in before.titles.iter().filter(|t| t.0 == *r) {
            if !after.titles.contains(t) && !released(t.1, t.0) {
                return Err(GovError::TitleDroppedWithoutRelease);
            }
        }
    }
    Ok(Report {
        clear_before: cb,
        clear_after: ca,
        resources: rs.len(),
    })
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
    use crate::policy::core;
    use crate::sig::Signer;

    fn persons() -> BTreeMap<u64, PublicKey> {
        (1..=3u64)
            .map(|i| (i, Signer::from_secret(&[i as u8; 32]).public()))
            .collect()
    }
    fn rel(owner: u64, res: u64) -> Release {
        Release {
            owner,
            res,
            sig: Signer::from_secret(&[owner as u8; 32])
                .sign(GovDomain::Release, &release_payload(owner, res).unwrap()),
        }
    }

    #[test]
    fn transfer_with_release_passes_without_fails() {
        let before = Registry {
            titles: vec![(100, 1)],
            disputed: vec![],
        };
        let after = Registry {
            titles: vec![(100, 2)],
            disputed: vec![],
        };
        assert_eq!(
            check_transition(&core(), &before, &after, &[], &persons()),
            Err(GovError::TitleDroppedWithoutRelease)
        );
        // a release signed by someone else, or for another resource, does not count
        let mut forged = rel(2, 100);
        forged.owner = 1;
        assert_eq!(
            check_transition(&core(), &before, &after, &[forged, rel(1, 101)], &persons()),
            Err(GovError::TitleDroppedWithoutRelease)
        );
        let r = check_transition(&core(), &before, &after, &[rel(1, 100)], &persons()).unwrap();
        assert_eq!((r.clear_before, r.clear_after), (1, 1));
    }

    #[test]
    fn regression_refused() {
        let before = Registry {
            titles: vec![(100, 1)],
            disputed: vec![],
        };
        let disputed = Registry {
            titles: vec![(100, 1)],
            disputed: vec![100],
        };
        assert_eq!(
            check_transition(&core(), &before, &disputed, &[], &persons()),
            Err(GovError::ClarityRegression)
        );
        let dropped = Registry::default();
        assert_eq!(
            check_transition(&core(), &before, &dropped, &[rel(1, 100)], &persons()),
            Err(GovError::ClarityRegression)
        );
        // clarifying is fine
        let r = check_transition(&core(), &disputed, &before, &[], &persons()).unwrap();
        assert_eq!((r.clear_before, r.clear_after), (0, 1));
    }
}
