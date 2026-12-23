//! Verifier round 2 (rv17-r2) hardening: the key check reads the descriptor as full SIDs
//! (no SDDL aliases, no temporary file) and also requires the current user as the owner.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_gateway::trusted::{owner_only_report, sddl_sid};

const U: &str = "S-1-5-21-1-2-3-1001";

fn report(owner: &str, protected: &str, rules: &[&str]) -> String {
    let mut s = format!("USER {U}\nOWNER {owner}\nPROTECTED {protected}\n");
    for r in rules {
        s.push_str(&format!("RULE {r}\n"));
    }
    s.push_str("END\n");
    s
}

#[test]
fn tp_key_acl_r4_01_only_an_owned_protected_single_full_control_entry_passes() {
    let full = format!("{U} 2032127 Allow False");
    assert_eq!(owner_only_report(&report(U, "True", &[&full])), Ok(()));
    let bad = [
        report("S-1-5-32-544", "True", &[&full]), // owned by Administrators
        report("S-1-5-18", "True", &[&full]),     // owned by SYSTEM
        report(U, "False", &[&full]),             // inherits
        report(U, "True", &[]),                   // no entry (nobody can read it)
        report(U, "True", &[&full, "S-1-5-18 2032127 Allow False"]), // SYSTEM too
        report(U, "True", &[&format!("{U} 2032127 Allow True")]), // inherited entry
        report(U, "True", &[&format!("{U} 1179817 Allow False")]), // read only
        report(U, "True", &[&format!("{U} 2032127 Deny False")]), // a deny entry
        report(U, "True", &["S-1-5-21-1-2-3-1002 2032127 Allow False"]), // another user
        report(U, "True", &[&full]).replace("END\n", ""), // truncated
        report(U, "True", &[&full]) + "RULE S-1-1-0 2032127 Allow False\n", // after END
        report(U, "True", &[&full]).replace(&format!("USER {U}"), "USER LA"), // alias user
        format!("OWNER {U}\nPROTECTED True\nRULE {full}\nEND\n"), // no user
        report(U, "True", &[&full]).replace("PROTECTED True", "PROTECTED True\nPROTECTED True"),
        String::new(),
    ];
    for b in bad {
        assert!(owner_only_report(&b).is_err(), "{b}");
    }
}

#[test]
fn tp_key_acl_r4_02_sddl_aliases_resolve_to_their_sids() {
    let m = Some("S-1-5-21-7-8-9");
    for (alias, sid) in [
        ("SY", "S-1-5-18"),
        ("LS", "S-1-5-19"),
        ("NS", "S-1-5-20"),
        ("BA", "S-1-5-32-544"),
        ("WD", "S-1-1-0"),
        ("LA", "S-1-5-21-7-8-9-500"),
        ("LG", "S-1-5-21-7-8-9-501"),
        ("S-1-5-21-7-8-9-1001", "S-1-5-21-7-8-9-1001"),
    ] {
        assert_eq!(sddl_sid(alias, m).as_deref(), Some(sid), "{alias}");
    }
    // Domain-relative and unknown aliases, LA without a machine SID, garbage: no SID.
    for field in ["DA", "DU", "EA", "XX", "", "S-1-", "S-1-5-x"] {
        assert_eq!(sddl_sid(field, m), None, "{field}");
    }
    assert_eq!(sddl_sid("LA", None), None);
    assert_eq!(sddl_sid("LA", Some("S-1-5-32")), None);
}

#[cfg(windows)]
#[test]
fn tp_key_acl_r4_03_the_created_key_is_owned_by_the_current_user() {
    use dos_gateway::trusted::{check_owner_only, current_user_sid, ensure_kernel_key};
    let root = std::env::temp_dir().join(format!("dos-tpacl4-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let dir = root.join("kernel");
    ensure_kernel_key(&dir).unwrap();
    let key = dir.join("kernel.key");
    assert_eq!(check_owner_only(&key), Ok(()));
    assert!(current_user_sid().unwrap().starts_with("S-1-5-"));
    // Non-vacuity: a plain file in the same directory fails the same check.
    let plain = dir.join("plain.txt");
    std::fs::write(&plain, "x").unwrap();
    assert!(check_owner_only(&plain).is_err());
    let _ = std::fs::remove_dir_all(&root);
}
