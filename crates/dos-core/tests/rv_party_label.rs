//! Red-team (workstream D): the party-independence rule compares labels byte for byte, so one
//! real party that writes its label two ways holds k keys without the rule noticing.
#![allow(clippy::unwrap_used)]

use dos_core::quorum::{QuorumError, QuorumMember, QuorumSet};
use dos_core::sign::SigningKey;

fn m(seed: u8, party: &str) -> QuorumMember {
    QuorumMember {
        key: SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes(),
        party: party.to_string(),
    }
}

#[test]
fn one_party_under_two_spellings_is_still_one_party() {
    for (a, b) in [
        ("acme", "Acme"),
        ("acme", "acme "),
        ("acme", " acme"),
        ("caf\u{e9}", "cafe\u{301}"), // NFC vs NFD
    ] {
        let r = QuorumSet::new(2, vec![m(1, a), m(2, b), m(3, "other")]);
        assert_eq!(
            r,
            Err(QuorumError::PartyControlsQuorum),
            "labels {a:?} and {b:?} are one party but the set was accepted"
        );
    }
}
