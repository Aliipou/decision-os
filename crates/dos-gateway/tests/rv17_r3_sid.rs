//! Round-3 verifier probes: the SID comparison and the report parser must not be fooled.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_gateway::trusted::{owner_only_report, owner_only_sddl_in, sddl_sid};

const U: &str = "S-1-5-21-1-2-3-1001";

fn rep(user: &str, owner: &str, rule: &str) -> String {
    format!("USER {user}\nOWNER {owner}\nPROTECTED True\nRULE {rule}\nEND\n")
}

#[test]
fn rv17_r3_01_prefix_and_lookalike_sids_never_match() {
    // machine S-1-5-21-1-2-3 must not match S-1-5-21-1-2-30 or a domain with the same RID
    for sid in [
        "S-1-5-21-1-2-30-500",
        "S-1-5-21-1-2-3-5000",
        "S-1-5-21-1-2-3-500-1",
        "S-1-5-21-1-2-4-500",
        "S-1-5-21-1-2-3",
        "S-1-5-21-1-2-3-",
        "s-1-5-21-1-2-3-500",
        "S-1-5-21-1-2-3-+500",
        "S-1-5-21-1-2-3-0500",
    ] {
        assert!(
            !owner_only_sddl_in("D:PAI(A;;FA;;;LA)", sid, Some("S-1-5-21-1-2-3")),
            "{sid}"
        );
    }
    assert!(owner_only_sddl_in(
        "D:PAI(A;;FA;;;LA)",
        "S-1-5-21-1-2-3-500",
        Some("S-1-5-21-1-2-3")
    ));
    // a machine value that already ends in a RID must not make LA collapse onto it
    assert_eq!(sddl_sid("LA", Some("S-1-5-21-1-2-3-500")).as_deref(), Some("S-1-5-21-1-2-3-500-500"));
    // injection through the who field
    for who in ["S-1-5-18)(A;;FA;;;S-1-5-18", "SY)(A;;FA;;;SY", "sy", "S-1-5-18 "] {
        assert!(!owner_only_sddl_in(&format!("D:PAI(A;;FA;;;{who})"), "S-1-5-18", None), "{who}");
    }
}

#[test]
fn rv17_r3_02_report_lookalikes_are_refused() {
    let full = format!("{U} 2032127 Allow False");
    assert_eq!(owner_only_report(&rep(U, U, &full)), Ok(()));
    let bad = [
        rep(U, U, &format!("{U}0 2032127 Allow False")),
        rep(U, U, &format!("{U} 2032127 Allow False extra")),
        rep(U, U, &format!("{U}  2032127 Allow False")),
        rep(U, U, &format!("{U} 2032127 allow False")),
        rep(U, U, &format!("{U} 2032127 Allow false")),
        rep(U, "S-1-5-21-1-2-3-10010", &full),
        rep(U, &format!("{U}-1"), &full),
        rep("S-1-5-21-1-2-3-100", "S-1-5-21-1-2-3-1001", &full),
        format!("USER {U}\nUSER {U}\nOWNER {U}\nPROTECTED True\nRULE {full}\nEND\n"),
        format!("USER {U}\nOWNER {U}\nOWNER {U}\nPROTECTED True\nRULE {full}\nEND\n"),
        format!("USER {U}\nOWNER {U}\nPROTECTED True\nRULE {full}\nEND\nEND\n"),
        format!("USER {U}\nOWNER {U}\nPROTECTED True\nRULE {full}\nRULE {full}\nEND\n"),
    ];
    for b in bad {
        assert!(owner_only_report(&b).is_err(), "{b}");
    }
}
