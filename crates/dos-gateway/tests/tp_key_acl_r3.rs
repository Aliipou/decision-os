//! S3-2(a) round 3: the CI run of 2026-12-22 (run 51093121587, windows-latest) refused every
//! new kernel key because the runner's user is the local built-in Administrator, which SDDL
//! writes as the alias `LA`: `D:PAI(A;;FA;;;LA)`. `LA` is that account of THIS machine only:
//! it resolves to `<machine SID>-500` (verifier round 2: compare the machine prefix).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_gateway::trusted::owner_only_sddl_in;

const MACHINE: &str = "S-1-5-21-1111-2222-3333";
const ADMIN: &str = "S-1-5-21-1111-2222-3333-500";

#[test]
fn tp_key_acl_r3_01_la_is_the_builtin_administrator_of_this_machine_and_nobody_else() {
    let m = Some(MACHINE);
    assert!(owner_only_sddl_in("D:PAI(A;;FA;;;LA)", ADMIN, m));
    assert!(owner_only_sddl_in(
        &format!("D:PAI(A;;FA;;;{ADMIN})"),
        ADMIN,
        m
    ));
    for (sddl, sid, machine) in [
        ("D:PAI(A;;FA;;;LA)", ADMIN, Some("S-1-5-21-9-9-9")), // another machine's -500
        ("D:PAI(A;;FA;;;LA)", ADMIN, None),                   // machine unknown
        ("D:PAI(A;;FA;;;LA)", "S-1-5-21-1111-2222-3333-1001", m), // another account
        ("D:PAI(A;;FA;;;LA)", "S-1-5-21-1111-2222-3333-5000", m), // RID 5000, not 500
        ("D:PAI(A;;FA;;;LA)", "S-1-5-18", m),                 // SYSTEM
        ("D:PAI(A;;FA;;;LG)", ADMIN, m),                      // the guest alias
        ("D:PAI(A;;FA;;;BA)", ADMIN, m),                      // the Administrators group
        ("D:AI(A;;FA;;;LA)", ADMIN, m),                       // not protected
        ("D:PAI(A;;FA;;;LA)(A;;FA;;;SY)", ADMIN, m),          // a second entry
        ("D:PAI(A;;FR;;;LA)", ADMIN, m),                      // not full control
    ] {
        assert!(
            !owner_only_sddl_in(sddl, sid, machine),
            "{sddl} for {sid} on {machine:?}"
        );
    }
}
