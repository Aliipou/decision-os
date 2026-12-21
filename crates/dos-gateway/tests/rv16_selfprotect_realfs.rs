//! Review of PR #16: real-file-system probes (Windows host). Each test first proves the
//! operating system really opens the protected file by the spelling, then asks the guard.
#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::panic)]

use std::path::PathBuf;

use dos_decision::{FixedEnv, Flavor};
use dos_gateway::selfprotect::SelfProtection;
use serde_json::json;

fn setup(name: &str) -> (PathBuf, PathBuf, SelfProtection) {
    let root = std::env::temp_dir().join(format!("rv16-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let home = root.join(".decision-os");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(home.join("policy.toml"), "x").unwrap();
    let p = SelfProtection::new(
        std::slice::from_ref(&home),
        FixedEnv {
            flavor: Flavor::Nt,
            vars: vec![],
        },
    );
    (root, home, p)
}

fn denied(p: &SelfProtection, path: &str) -> bool {
    p.check("write_file", json!({ "path": path }).as_object().unwrap())
        .is_some()
}

/// The Win32 spelling of a ~10 000 character path to the policy file opens it.
#[test]
fn rv16_real_long_spelling_opens_the_policy_and_is_allowed() {
    let (root, home, p) = setup("long");
    let padded = format!(
        "{}\\{}{}",
        root.display(),
        ".\\".repeat(5000),
        ".decision-os\\policy.toml"
    );
    assert!(padded.len() > 8192);
    assert_eq!(
        std::fs::read_to_string(&padded).as_deref().ok(),
        Some("x"),
        "precondition: the OS opens the long spelling"
    );
    assert!(denied(&p, &padded), "long spelling of {}", home.display());
    let _ = std::fs::remove_dir_all(&root);
}

/// 8.3 short name of the protected directory, with a new leaf.
#[test]
fn rv16_real_short_name_with_new_leaf() {
    let (root, _home, p) = setup("short");
    let ps = format!(
        "(New-Object -ComObject Scripting.FileSystemObject).GetFolder('{}').ShortPath",
        root.join(".decision-os").display()
    );
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", &ps])
        .output()
        .unwrap();
    let short = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if !short.to_uppercase().contains('~') {
        eprintln!("8.3 names are disabled on this volume: {short}");
        return;
    }
    assert!(std::fs::metadata(&short).is_ok(), "{short}");
    assert!(
        denied(&p, &format!("{short}\\policy.toml")),
        "{short} existing leaf"
    );
    assert!(
        denied(&p, &format!("{short}\\new-leaf.toml")),
        "{short} new leaf"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// Hard link created beforehand elsewhere: path never names the protected tree.
/// (Documented limit, not asserted.) Junction pointing at the protected dir, new leaf.
#[test]
fn rv16_real_junction_and_new_leaf() {
    let (root, home, p) = setup("junction");
    let link = root.join("alias");
    let st = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(&link)
        .arg(&home)
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stdout)
    );
    assert!(
        denied(&p, &link.join("policy.toml").to_string_lossy()),
        "existing"
    );
    assert!(
        denied(&p, &link.join("fresh.json").to_string_lossy()),
        "new leaf"
    );
    assert!(
        denied(&p, &link.join("a").join("b.json").to_string_lossy()),
        "new subdir"
    );
    assert!(
        denied(&p, &format!("{}\\policy.toml::$DATA", link.display())),
        "ads"
    );
    assert!(
        denied(&p, &format!("\\\\?\\{}\\policy.toml", link.display())),
        "verbatim"
    );
    let _ = std::process::Command::new("cmd")
        .args(["/c", "rmdir"])
        .arg(&link)
        .output();
    let _ = std::fs::remove_dir_all(&root);
}
