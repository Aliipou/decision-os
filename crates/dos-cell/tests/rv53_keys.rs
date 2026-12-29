//! Review of PR #53: `load` promises that one key cannot pose as two people. It compares the 32
//! bytes of the public keys only. `A` and `A + T` (T a point of order 8) are different bytes,
//! neither is "weak", and the holder of the ONE secret behind `A` can sign for both.
#![allow(clippy::unwrap_used)]
use dos_cell::{Approval, consented, load, unhex};

/// Public key of the secret `[1; 32]`.
const A: &str = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";
/// The same key plus a point of order 8.
const A2: &str = "9ea3f11f5bd34f0cd7147fd0a436c088f624c6100c1df6a53c0a29e05d60cea0";
/// Both made with the secret of `A`, over `delete f1 0 2000000000` at cell `files`.
const S1: &str = "7b46c74db7d2e7ea8024e99cd85b7d282a8b6f551500be5e1b7c295ff8cd92ddc8fcee793ba26a79224daa8a23661e62193b44f414d049456fc67125ca9c8800";
const S2: &str = "33dc5709bed78bfde0e108a436ae35b503a6c6a82bd38da693799f67fe59b485abe09802a2d3dcbf2f51aa829d16dd4d0245356d965921835be321bd63cce80a";

#[test]
fn one_secret_cannot_pose_as_two_holders() {
    let people = format!("ali {A}\nsara {A2}\n");
    let Ok(titles) = load(&people, "f1 ali sara") else {
        return; // refused: correct
    };
    let a = Approval {
        id: "f1".into(),
        seq: 0,
        exp: 2_000_000_000,
    };
    let sigs = [unhex::<64>(S1).unwrap(), unhex::<64>(S2).unwrap()];
    assert!(
        !consented("files", &a, &titles["f1"], &sigs),
        "one secret key gave the yes of both holders, and load accepted the setup"
    );
}
