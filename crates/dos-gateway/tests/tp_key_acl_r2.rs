//! S3-2(a) round 2: the CI run of 2026-12-22 (windows-latest) showed that removing only
//! inherited entries leaves SYSTEM and Administrators on the key when its directory has
//! nothing inheritable (they come from the creator's default DACL). The key's DACL is now
//! replaced whole and read back, and a key that is not owner-only is refused at load.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_gateway::trusted::owner_only_sddl;

const SID: &str = "S-1-5-21-1-2-3-1001";

#[test]
fn tp_key_acl_r2_01_only_a_protected_single_full_control_entry_is_owner_only() {
    assert!(owner_only_sddl(&format!("D:PAI(A;;FA;;;{SID})"), SID));
    assert!(owner_only_sddl(&format!("D:P(A;;FA;;;{SID})"), SID));
    for bad in [
        format!("D:AI(A;;FA;;;{SID})"), // not protected: inherits later
        format!("D:PAI(A;;FA;;;{SID})(A;;FA;;;SY)"), // SYSTEM too
        format!("D:PAI(A;;FA;;;SY)(A;;FA;;;{SID})"), // SYSTEM first
        format!("D:PAI(A;;FA;;;{SID})(A;;FA;;;BA)"), // Administrators too
        format!("D:PAI(A;ID;FA;;;{SID})"), // an inherited entry
        format!("D:PAI(A;;FR;;;{SID})"), // not full control
        "D:PAI(A;;FA;;;S-1-5-21-9)".to_owned(), // another user
        format!("D:PAI(A;;FA;;;{SID})S:(AU;SA;FA;;;WD)"), // trailing section
        format!("O:BAD:PAI(A;;FA;;;{SID})"), // not a bare DACL
        "D:PAI".to_owned(),             // no entry at all
        "D:NO_ACCESS_CONTROL".to_owned(), // null DACL: everyone
        String::new(),
    ] {
        assert!(!owner_only_sddl(&bad, SID), "{bad}");
    }
}

#[cfg(windows)]
mod windows {
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use dos_gateway::trusted::{current_user_sid, dacl_sddl, ensure_kernel_key, owner_only_sddl};

    fn icacls(args: &[&str], path: &Path) {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        let exe = PathBuf::from(root).join("System32").join("icacls.exe");
        let out = Command::new(exe).arg(path).args(args).output().unwrap();
        assert!(out.status.success(), "{args:?}: {out:?}");
    }

    fn fresh(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("dos-tpacl2-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn tp_key_acl_r2_02_owner_only_even_where_nothing_is_inheritable() {
        // The CI condition: a parent with no inheritable entry, so new files get the
        // creator's default DACL as explicit entries.
        let root = fresh("noinherit");
        let sid = current_user_sid().unwrap();
        icacls(
            &["/inheritance:r", "/grant:r", &format!("*{sid}:(F)")],
            &root,
        );
        let probe = root.join("probe.txt");
        std::fs::write(&probe, "x").unwrap();
        let probe_sddl = dacl_sddl(&probe).unwrap();
        let dir = root.join("kernel");
        ensure_kernel_key(&dir).unwrap();
        let sddl = dacl_sddl(&dir.join("kernel.key")).unwrap();
        assert!(
            owner_only_sddl(&sddl, &sid),
            "{sddl} (a plain file: {probe_sddl})"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn tp_key_acl_r2_03_a_key_whose_acl_was_widened_is_refused_at_load() {
        let root = fresh("widened");
        let dir = root.join("kernel");
        let seed = ensure_kernel_key(&dir).unwrap();
        // Non-vacuity: the untouched key loads.
        assert_eq!(ensure_kernel_key(&dir).unwrap(), seed);
        // BUILTIN\Users may read it now.
        icacls(&["/grant", "*S-1-5-32-545:(R)"], &dir.join("kernel.key"));
        let err = ensure_kernel_key(&dir).unwrap_err();
        assert!(err.contains("not owner-only"), "{err}");
        let _ = std::fs::remove_dir_all(&root);
    }
}
