//! Plural issuers: a decision that needs signatures needs at least two distinct issuers out
//! of a set of at least two. No single key is ever an authority (J2-18, J3-17).

use std::collections::BTreeSet;

use crate::GovError;
use crate::sig::{GovDomain, PublicKey};

#[derive(Clone, Debug)]
pub struct IssuerSet {
    keys: Vec<PublicKey>,
    threshold: usize,
}

/// One signature as carried on the wire: the signer's key and the signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeySig {
    pub key: PublicKey,
    pub sig: [u8; 64],
}

impl IssuerSet {
    pub fn new(keys: Vec<PublicKey>, threshold: usize) -> Result<IssuerSet, GovError> {
        if threshold < 2 || keys.len() < threshold {
            return Err(GovError::SingleAuthority);
        }
        let distinct: BTreeSet<_> = keys.iter().collect();
        if distinct.len() != keys.len() {
            return Err(GovError::DuplicateIssuer);
        }
        Ok(IssuerSet { keys, threshold })
    }

    pub fn threshold(&self) -> usize {
        self.threshold
    }

    pub fn contains(&self, k: &PublicKey) -> bool {
        self.keys.contains(k)
    }

    /// The distinct issuers whose signature over `payload` verifies. Signatures of
    /// non-members and invalid signatures are ignored; a member counts once.
    pub fn valid_signers(
        &self,
        domain: GovDomain,
        payload: &[u8],
        sigs: &[KeySig],
    ) -> BTreeSet<PublicKey> {
        sigs.iter()
            .filter(|s| self.contains(&s.key) && s.key.verify(domain, payload, &s.sig).is_ok())
            .map(|s| s.key)
            .collect()
    }

    pub fn require(
        &self,
        domain: GovDomain,
        payload: &[u8],
        sigs: &[KeySig],
    ) -> Result<BTreeSet<PublicKey>, GovError> {
        let v = self.valid_signers(domain, payload, sigs);
        if v.len() >= self.threshold {
            Ok(v)
        } else {
            Err(GovError::NotEnoughSigners)
        }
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

    fn k(i: u8) -> Signer {
        Signer::from_secret(&[i; 32])
    }

    #[test]
    fn single_authority_refused() {
        assert_eq!(
            IssuerSet::new(vec![k(1).public()], 1).err(),
            Some(GovError::SingleAuthority)
        );
        assert_eq!(
            IssuerSet::new(vec![k(1).public(), k(2).public()], 1).err(),
            Some(GovError::SingleAuthority)
        );
        assert_eq!(
            IssuerSet::new(vec![k(1).public()], 2).err(),
            Some(GovError::SingleAuthority)
        );
        assert_eq!(
            IssuerSet::new(vec![k(1).public(), k(1).public()], 2).err(),
            Some(GovError::DuplicateIssuer)
        );
    }

    #[test]
    fn one_key_twice_is_one_signer() {
        let set = IssuerSet::new(vec![k(1).public(), k(2).public(), k(3).public()], 2).unwrap();
        let s1 = KeySig {
            key: k(1).public(),
            sig: k(1).sign(GovDomain::Amendment, b"p"),
        };
        assert_eq!(
            set.require(GovDomain::Amendment, b"p", &[s1.clone(), s1.clone()]),
            Err(GovError::NotEnoughSigners)
        );
        let s2 = KeySig {
            key: k(2).public(),
            sig: k(2).sign(GovDomain::Amendment, b"p"),
        };
        assert_eq!(
            set.require(GovDomain::Amendment, b"p", &[s1.clone(), s2])
                .unwrap()
                .len(),
            2
        );
        // an outsider's valid signature does not count
        let s9 = KeySig {
            key: k(9).public(),
            sig: k(9).sign(GovDomain::Amendment, b"p"),
        };
        assert_eq!(
            set.require(GovDomain::Amendment, b"p", &[s1, s9]),
            Err(GovError::NotEnoughSigners)
        );
    }
}
