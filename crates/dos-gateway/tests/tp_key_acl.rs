//! S3-2(a) (PR #17 verifier): on Windows the kernel key gets an explicit owner-only ACL at
//! creation, wherever its directory is, instead of whatever it would inherit.
#![cfg(windows)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};
use std::process::Command;

use dos_gateway::trusted::{current_user_sid, dacl_sddl, ensure_kernel_key, owner_only_sddl};

fn system32(exe: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    PathBuf::from(root).join("System32").join(exe)
}

/// The access entries `icacls` lists for `path` (lines with `:(`).
fn aces(path: &Path) -> Vec<String> {
    let out = Command::new(system32("icacls.exe"))
        .arg(path)
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let p = path.to_string_lossy().into_owned();
    text.lines()
        .map(|l| l.replace(&p, "").trim().to_owned())
        .filter(|l| l.contains(":("))
        .collect()
}

fn whoami() -> String {
    let out = Command::new(system32("whoami.exe")).output().unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_lowercase()
}

#[test]
fn tp_key_acl_01_the_kernel_key_is_owner_only_and_not_inherited() {
    let root = std::env::temp_dir().join(format!("dos-tpacl-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let dir = root.join("kernel");
    let seed = ensure_kernel_key(&dir).unwrap();
    let key = dir.join("kernel.key");
    let got = aces(&key);
    assert_eq!(got.len(), 1, "{got:?}");
    let ace = got[0].to_lowercase();
    assert!(ace.starts_with(&format!("{}:", whoami())), "{got:?}");
    assert!(ace.contains("(f)") && !ace.contains("(i)"), "{got:?}");
    assert!(current_user_sid().unwrap().starts_with("S-1-"));
    // Non-vacuity: a file created the plain way in the same directory is not owner-only
    // (inherited entries locally; explicit SYSTEM and Administrators from the default DACL
    // on the CI runner, where nothing is inheritable).
    let plain = dir.join("plain.txt");
    std::fs::write(&plain, "x").unwrap();
    let sid = current_user_sid().unwrap();
    let plain_sddl = dacl_sddl(&plain).unwrap();
    assert!(!owner_only_sddl(&plain_sddl, &sid), "{plain_sddl}");
    assert!(aces(&plain).len() > 1, "{:?}", aces(&plain));
    // The key is still the one created: a second call reads it, never rewrites it.
    assert_eq!(ensure_kernel_key(&dir).unwrap(), seed);
    assert_eq!(aces(&key).len(), 1);
    // No temporary file is left behind.
    let names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(names.iter().all(|n| !n.ends_with(".tmp")), "{names:?}");
    let _ = std::fs::remove_dir_all(&root);
}
