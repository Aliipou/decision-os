//! k-of-n signer sets for minting decisions (workstream D, `design/nosuper.md`).
//!
//! A decision of format v2 is valid only with signatures of `k` distinct members of a
//! trusted [`QuorumSet`]. The set itself refuses every shape in which fewer than two
//! independent parties could mint: `k < 2`, `k > n`, a duplicate key, the conformance test
//! key, and any party that holds `k` or more keys (so one party, the operator included,
//! never reaches the threshold alone). There is no `k = 1` set and no override member:
//! nothing in this module or its users signs or accepts a decision with fewer than `k`.
//!
//! The set is named by its id: the first 16 bytes of SHA-256 over
//! `"decision-os/quorum/v1" || 0x00 || JCS({"k": k, "members": [{"key", "party"}...]})`
//! with members sorted by key, as 32 lowercase hex digits (the shape of a kid).

use alloc::string::String;
use alloc::vec::Vec;

use sha2::{Digest, Sha256};

use crate::canon::{Number, Value, to_jcs};
use crate::sign::{Kid, VerifyingKey, hex_encode};

/// Most members in one set (bounds the work of a verifier on untrusted input).
pub const MAX_QUORUM_MEMBERS: usize = 16;
/// Longest party label, in bytes.
pub const MAX_PARTY_BYTES: usize = 128;
/// The smallest threshold. A threshold of 1 would let a single key mint.
pub const MIN_THRESHOLD: usize = 2;

/// One signer: its public key and the independent party that holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumMember {
    pub key: [u8; 32],
    /// Who controls the key (an organization or person). Keys with the same label are
    /// treated as one party for the independence rule.
    pub party: String,
}

/// Why a signer set was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuorumError {
    /// `k < 2`: a single key could mint.
    ThresholdTooLow,
    /// `k > n`: the set could never mint (refused rather than silently dead).
    ThresholdAboveMembers,
    /// More than [`MAX_QUORUM_MEMBERS`].
    TooManyMembers,
    /// The same key twice (it would count twice).
    DuplicateKey,
    /// Not a valid Ed25519 public key, or the conformance test key.
    BadKey,
    /// Empty, oversized or control-character party label.
    BadParty,
    /// One party holds `k` or more keys: it could mint alone.
    PartyControlsQuorum,
}

impl QuorumError {
    pub fn code(self) -> &'static str {
        match self {
            QuorumError::ThresholdTooLow => "threshold_too_low",
            QuorumError::ThresholdAboveMembers => "threshold_above_members",
            QuorumError::TooManyMembers => "too_many_members",
            QuorumError::DuplicateKey => "duplicate_key",
            QuorumError::BadKey => "bad_key",
            QuorumError::BadParty => "bad_party",
            QuorumError::PartyControlsQuorum => "party_controls_quorum",
        }
    }
}

/// A validated k-of-n signer set. Built only by [`QuorumSet::new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumSet {
    k: usize,
    /// Sorted by key bytes.
    members: Vec<QuorumMember>,
    kids: Vec<Kid>,
    id: String,
}

fn party_ok(p: &str) -> bool {
    !p.is_empty() && p.len() <= MAX_PARTY_BYTES && !p.chars().any(char::is_control)
}

impl QuorumSet {
    /// Validates the set. Every rule in the module documentation is checked here.
    pub fn new(k: usize, mut members: Vec<QuorumMember>) -> Result<QuorumSet, QuorumError> {
        if k < MIN_THRESHOLD {
            return Err(QuorumError::ThresholdTooLow);
        }
        if members.len() > MAX_QUORUM_MEMBERS {
            return Err(QuorumError::TooManyMembers);
        }
        if k > members.len() {
            return Err(QuorumError::ThresholdAboveMembers);
        }
        members.sort_by_key(|m| m.key);
        let mut kids = Vec::with_capacity(members.len());
        for (i, m) in members.iter().enumerate() {
            if i > 0 && members.get(i - 1).map(|p| p.key) == Some(m.key) {
                return Err(QuorumError::DuplicateKey);
            }
            let vk = VerifyingKey::from_bytes(&m.key).map_err(|_| QuorumError::BadKey)?;
            if vk.is_conformance_test_key() {
                return Err(QuorumError::BadKey);
            }
            if !party_ok(&m.party) {
                return Err(QuorumError::BadParty);
            }
            kids.push(vk.kid());
        }
        let parties: Vec<&str> = members.iter().map(|m| m.party.as_str()).collect();
        if !party_rule(k, &parties) {
            return Err(QuorumError::PartyControlsQuorum);
        }
        let id = quorum_id(k, &members).ok_or(QuorumError::TooManyMembers)?;
        Ok(QuorumSet {
            k,
            members,
            kids,
            id,
        })
    }

    pub fn k(&self) -> usize {
        self.k
    }

    pub fn members(&self) -> &[QuorumMember] {
        &self.members
    }

    /// The 32-hex-digit id that a v2 decision names in its `quorum` member.
    pub fn id_hex(&self) -> &str {
        &self.id
    }

    /// The member whose key id is `kid`, if any.
    pub fn member_by_kid(&self, kid: &Kid) -> Option<&QuorumMember> {
        self.kids
            .iter()
            .position(|k| k == kid)
            .and_then(|i| self.members.get(i))
    }
}

/// No party holds k or more of the keys (parties[i] is the holder of key i).
pub(crate) fn party_rule<T: PartialEq>(k: usize, parties: &[T]) -> bool {
    parties
        .iter()
        .all(|p| parties.iter().filter(|q| *q == p).count() < k)
}

/// Kani: under the party rule, any k or more keys span at least two parties, so no single
/// party (the operator included) can produce a quorum alone.
#[cfg(kani)]
#[allow(clippy::indexing_slicing)]
mod kani_proofs {
    use super::party_rule;

    #[kani::proof]
    #[kani::unwind(6)]
    fn k_keys_span_two_parties() {
        let k: usize = kani::any();
        kani::assume((2..=4).contains(&k));
        let parties: [u8; 4] = kani::any();
        kani::assume(party_rule(k, &parties));
        let mask: u8 = kani::any();
        kani::assume(mask < 16);
        let mut count = 0usize;
        let mut first: Option<u8> = None;
        let mut two = false;
        for i in 0..4 {
            if mask & (1 << i) != 0 {
                count += 1;
                match first {
                    None => first = Some(parties[i]),
                    Some(p) if p != parties[i] => two = true,
                    Some(_) => {}
                }
            }
        }
        if count >= k {
            assert!(two);
        }
    }
}

fn quorum_id(k: usize, members: &[QuorumMember]) -> Option<String> {
    let kv = Number::new(k as f64).ok()?;
    let list = members
        .iter()
        .map(|m| {
            Value::Object(alloc::vec![
                ("key".into(), Value::String(hex_encode(&m.key))),
                ("party".into(), Value::String(m.party.clone())),
            ])
        })
        .collect();
    let v = Value::Object(alloc::vec![
        ("k".into(), Value::Number(kv)),
        ("members".into(), Value::Array(list)),
    ]);
    let jcs = to_jcs(&v).ok()?;
    let mut h = Sha256::new();
    h.update(b"decision-os/quorum/v1\x00");
    h.update(&jcs);
    let d = h.finalize();
    Some(hex_encode(d.get(..16)?))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::sign::SigningKey;
    use alloc::string::ToString;

    fn m(seed: u8, party: &str) -> QuorumMember {
        QuorumMember {
            key: SigningKey::from_bytes(&[seed; 32])
                .verifying_key()
                .to_bytes(),
            party: party.to_string(),
        }
    }

    #[test]
    fn rules() {
        assert_eq!(
            QuorumSet::new(1, alloc::vec![m(1, "a"), m(2, "b")]),
            Err(QuorumError::ThresholdTooLow)
        );
        assert_eq!(
            QuorumSet::new(0, alloc::vec![m(1, "a")]),
            Err(QuorumError::ThresholdTooLow)
        );
        assert_eq!(
            QuorumSet::new(3, alloc::vec![m(1, "a"), m(2, "b")]),
            Err(QuorumError::ThresholdAboveMembers)
        );
        assert_eq!(
            QuorumSet::new(2, alloc::vec![m(1, "a"), m(1, "b")]),
            Err(QuorumError::DuplicateKey)
        );
        assert_eq!(
            QuorumSet::new(2, alloc::vec![m(1, "op"), m(2, "op"), m(3, "b")]),
            Err(QuorumError::PartyControlsQuorum)
        );
        assert_eq!(
            QuorumSet::new(2, alloc::vec![m(1, ""), m(2, "b")]),
            Err(QuorumError::BadParty)
        );
        let many: Vec<_> = (1..=17u8).map(|i| m(i, &i.to_string())).collect();
        assert_eq!(QuorumSet::new(2, many), Err(QuorumError::TooManyMembers));
        let q = QuorumSet::new(2, alloc::vec![m(2, "b"), m(1, "a"), m(3, "c")]).unwrap();
        assert_eq!(q.k(), 2);
        assert_eq!(q.id_hex().len(), 32);
        // The id does not depend on the order the members were given in.
        let q2 = QuorumSet::new(2, alloc::vec![m(3, "c"), m(1, "a"), m(2, "b")]).unwrap();
        assert_eq!(q.id_hex(), q2.id_hex());
        // ... but it binds k and every party label.
        let q3 = QuorumSet::new(3, alloc::vec![m(3, "c"), m(1, "a"), m(2, "b")]).unwrap();
        assert_ne!(q.id_hex(), q3.id_hex());
        let q4 = QuorumSet::new(2, alloc::vec![m(3, "c"), m(1, "a"), m(2, "x")]).unwrap();
        assert_ne!(q.id_hex(), q4.id_hex());
    }
}
