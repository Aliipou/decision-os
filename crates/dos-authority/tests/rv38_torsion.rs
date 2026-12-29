//! Review of PR #38 (rv38): one Ed25519 secret fills a 2-of-2 `Attestors` set.
//! `A2` is `A + T` (T a point of order 8). Both encodings load, their kids differ, and the one
//! holder of the secret `[7; 32]` signs for both (ground so that `k = 0 mod 8`). All
//! signatures below were made offline from that single secret.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use dos_authority::{Attestors, RevocationLog, SignedDisqualification, SignedRotation};
use dos_core::canon::parse_strict;
use dos_core::sign::{SigningKey, VerifyingKey, hex_decode_array};

const A: &str = "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c";
const A2: &str = "fbb3211d177bccefd763d01a88f6473e43e5cf0a0740e44ab5c64460eefd4675";
const VICTIM: &str = "11111111111111111111111111111111";
const DISQ: &str = r#"{"notice":{"at_ms":1000,"evidence":"0000000000000000000000000000000000000000000000000000000000000000","subject":"11111111111111111111111111111111","type":"disqualify","v":1},"sigs":[{"by":"b2c14397b60c043fe51bca9a4a975c52","sig":"5a8702214e58218bf955f607b1cb8294bba00c70cbbad2ba37b00b162a0b1cfc31b7f389f80992090c3912b0b91024947a03994ecdd8ae92fcfc1596d5712804"},{"by":"3e0d0d29e2014a8ba29490fcd884866a","sig":"3029363eb99826bebc859c7bd7902b96146967e2248bcb9adb38ba023265065dcadb42c7b6aed3eaa848533fff5b27aedd4ae0bba6e2cf4fc5d53018c2750202"}]}"#;
const LIFT: &str = r#"{"notice":{"at_ms":2000,"evidence":"0000000000000000000000000000000000000000000000000000000000000000","subject":"11111111111111111111111111111111","type":"reinstate","v":1},"sigs":[{"by":"b2c14397b60c043fe51bca9a4a975c52","sig":"142103642b2269c183a23cc3ba746f9976ef58521a83f3b97697ac81cd0b34aa3d2598efc5b6cd63388b97598aadd66abfbfb0bc831e86ebece035b0901f0b03"},{"by":"3e0d0d29e2014a8ba29490fcd884866a","sig":"142103642b2269c183a23cc3ba746f9976ef58521a83f3b97697ac81cd0b34aaa2bc491f434996139f50d34b343b50b26bdb109718455873182c4e862bb38202"}]}"#;
const ROT: &str = r#"{"notice":{"keys":["ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c","fbb3211d177bccefd763d01a88f6473e43e5cf0a0740e44ab5c64460eefd4675"],"seq":1,"threshold":2,"type":"rotate","v":1},"sigs":[{"by":"b2c14397b60c043fe51bca9a4a975c52","sig":"e3e2d7d392ff2771c3ed9565c47d6a90516fef81acd17b83aca066701b366c879065509f6261f15fbe01c229c7a851d2c27dc8310d2119b66254aadba9ba9b0f"},{"by":"3e0d0d29e2014a8ba29490fcd884866a","sig":"5ef28b13895387b1cfd955a41eb2acbeb0b366aeb2bb7296a908fc3877bb7b36e3eacf6ac90c719568baa17a166bbfbbcc1f94f8c0cbf2c34ac4d5d5bd7ff207"}]}"#;

/// The 2-of-2 set of one secret's two encodings; `None` once a fix refuses it.
fn one_secret_set() -> Option<Attestors> {
    let a = SigningKey::from_bytes(&[7; 32]).verifying_key();
    assert_eq!(a.to_hex(), A, "fixture: A is the public key of [7; 32]");
    let a2 = VerifyingKey::from_bytes(&hex_decode_array::<32>(A2).unwrap()).ok()?;
    Attestors::new(vec![a, a2], 2).ok()
}

fn det(s: &str) -> SignedDisqualification {
    SignedDisqualification::parse(s.as_bytes()).unwrap()
}

#[test]
fn rv38_torsion_one_secret_must_not_disqualify() {
    let Some(set) = one_secret_set() else { return };
    let mut log = RevocationLog::new();
    let r = log.attest(det(DISQ), &set);
    assert!(
        r.is_err() && !log.is_disqualified(VICTIM),
        "one secret reached the 2-of-2 threshold and disqualified a key: {r:?}"
    );
}

#[test]
fn rv38_torsion_one_secret_must_not_lift_a_disqualification() {
    let Some(set) = one_secret_set() else { return };
    let mut log = RevocationLog::with_attestors(Some(set));
    let _ = log.attest_current(det(DISQ));
    let r = log.attest_current(det(LIFT));
    assert!(
        r.is_err(),
        "one secret lifted a disqualification under a 2-of-2 set: {r:?}"
    );
}

#[test]
fn rv38_torsion_a_rotation_must_not_hand_the_set_to_one_secret() {
    let Some(set) = one_secret_set() else { return };
    let value = parse_strict(ROT.as_bytes()).unwrap();
    let Ok(rotation) = SignedRotation::from_value(&value) else {
        return;
    };
    let mut log = RevocationLog::with_attestors(Some(set));
    let r = log.rotate(rotation);
    assert!(r.is_err(), "one secret rotated the attestor set: {r:?}");
}
