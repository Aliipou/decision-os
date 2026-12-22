//! S3-2(a) round 3: the CI run of 2026-12-22 (run 51093121587, windows-latest) refused every
//! new kernel key because the runner's user is the local built-in Administrator, which SDDL
//! writes as the alias `LA`: `D:PAI(A;;FA;;;LA)`. `LA` is that account, and only that one.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_gateway::trusted::owner_only_sddl;

const ADMIN: &str = "S-1-5-21-1111-2222-3333-500";

#[test]
fn tp_key_acl_r3_01_la_is_the_builtin_administrator_and_nobody_else() {
    assert!(owner_only_sddl("D:PAI(A;;FA;;;LA)", ADMIN));
    assert!(owner_only_sddl(&format!("D:PAI(A;;FA;;;{ADMIN})"), ADMIN));
    for (sddl, sid) in [
        ("D:PAI(A;;FA;;;LA)", "S-1-5-21-1111-2222-3333-1001"), // another account
        ("D:PAI(A;;FA;;;LA)", "S-1-5-21-1111-2222-3333-5000"), // RID 5000, not 500
        ("D:PAI(A;;FA;;;LA)", "S-1-5-18"),                     // SYSTEM
        ("D:PAI(A;;FA;;;LA)", "S-1-5-21-1-2-500"),             // malformed: 3 parts
        ("D:PAI(A;;FA;;;LG)", ADMIN),                          // the guest alias
        ("D:PAI(A;;FA;;;BA)", ADMIN),                          // the Administrators group
        ("D:AI(A;;FA;;;LA)", ADMIN),                           // not protected
        ("D:PAI(A;;FA;;;LA)(A;;FA;;;SY)", ADMIN),              // a second entry
        ("D:PAI(A;;FR;;;LA)", ADMIN),                          // not full control
    ] {
        assert!(!owner_only_sddl(sddl, sid), "{sddl} for {sid}");
    }
}
