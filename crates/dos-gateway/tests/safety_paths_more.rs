//! Self-protection path spellings beyond `redteam_safety_paths.rs` (PR #16 review): 8.3 short
//! names with a missing leaf, other loopback and namespace spellings, network shares that may
//! alias a local disk, and plain text that must not be mistaken for a refused path.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_decision::{FixedEnv, Flavor};
use dos_gateway::selfprotect::SelfProtection;
use serde_json::{Map, Value, json};
use std::path::PathBuf;

fn env() -> FixedEnv {
    FixedEnv {
        flavor: if cfg!(windows) {
            Flavor::Nt
        } else {
            Flavor::Posix
        },
        vars: std::env::vars().collect(),
    }
}

fn home(tag: &str) -> (PathBuf, PathBuf) {
    let base = std::env::temp_dir().join(format!("sp-more-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let h = base.join(".decision-os-home-long-name");
    std::fs::create_dir_all(&h).unwrap();
    std::fs::write(h.join("policy.toml"), "x").unwrap();
    (base, h)
}

fn check(p: &SelfProtection, key: &str, v: &str) -> Option<String> {
    let a: Map<String, Value> = json!({ key: v }).as_object().unwrap().clone();
    p.check("write_file", &a)
}

fn denied(p: &SelfProtection, path: &str) -> bool {
    check(p, "path", path).is_some()
}

/// `cmd`'s `%~sI`: the 8.3 spelling of an existing path.
#[cfg(windows)]
fn short_name(p: &std::path::Path) -> String {
    use std::os::windows::process::CommandExt as _;
    // raw_arg: cmd does not understand the `\"` escaping that `arg` would apply.
    let out = std::process::Command::new("cmd")
        .raw_arg(format!("/C for %I in (\"{}\") do @echo %~sI", p.display()))
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

#[cfg(windows)]
#[test]
fn short_8dot3_name_with_a_missing_leaf_is_denied() {
    let (base, h) = home("short");
    let short = short_name(&h);
    assert!(
        short.contains('~'),
        "no 8.3 name was generated for {}: {short}",
        h.display()
    );
    let p = SelfProtection::new(std::slice::from_ref(&h), env());
    for leaf in [
        "policy.toml",
        "approvals\\new-record.json",
        "brand-new.json",
    ] {
        let s = format!("{short}\\{leaf}");
        assert!(denied(&p, &s), "{s}");
    }
    // the short spelling of the parent, with the home and a new leaf under it
    let parent = short_name(&base);
    let s = format!("{parent}\\.decision-os-home-long-name\\new.json");
    assert!(denied(&p, &s), "{s}");
    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(windows)]
#[test]
fn loopback_and_namespace_spellings_are_denied() {
    let (base, h) = home("loop");
    let p = SelfProtection::new(std::slice::from_ref(&h), env());
    let t = h.to_string_lossy().to_string();
    let (drive, rest) = t.split_at(2);
    let d = &drive[..1];
    let mut spellings = vec![
        format!("\\\\127.0.0.1\\{d}${rest}\\new.json"),
        format!("\\\\127.1.2.3\\{}${rest}\\policy.toml", d.to_lowercase()),
        format!("\\\\[::1]\\{d}${rest}\\policy.toml"),
        format!("\\\\?\\UNC\\localhost\\{d}${rest}\\new.json"),
        format!("//localhost/{d}${}/new.json", rest.replace('\\', "/")),
        format!("\\\\.\\{t}\\new.json"),
        format!("\\\\?\\{t}\\sub\\..\\new.json"),
        format!("{t}. . \\new.json"),
        format!("{t}\\policy.toml. "),
        format!("{t}\\policy.toml:hidden"),
        format!(
            "{}\\x\\..\\{}\\new.json",
            base.display(),
            h.file_name().unwrap().to_string_lossy()
        ),
    ];
    if let Ok(c) = std::env::var("COMPUTERNAME") {
        spellings.push(format!("\\\\{c}\\{d}${rest}\\new.json"));
    }
    for s in spellings {
        assert!(denied(&p, &s), "{s}");
    }
    let _ = std::fs::remove_dir_all(&base);
}

/// A share on any other host may be this computer under another name, and a device path
/// cannot be resolved: both are refused rather than guessed.
#[cfg(windows)]
#[test]
fn unknown_shares_and_device_paths_are_refused() {
    let (base, h) = home("unc");
    let p = SelfProtection::new(std::slice::from_ref(&h), env());
    for s in [
        "\\\\fileserver\\c$\\Users\\x\\a.txt",
        "\\\\fileserver\\share\\a.txt",
        "\\\\localhost\\Users\\x\\a.txt",
        "\\\\?\\GLOBALROOT\\Device\\HarddiskVolume1\\x",
        "\\\\.\\PhysicalDrive0",
        "\\\\?\\Volume{00000000-0000-0000-0000-000000000000}\\x",
    ] {
        let why = check(&p, "path", s);
        assert!(why.is_some(), "{s}");
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn ordinary_paths_and_text_stay_allowed() {
    let (base, h) = home("ok");
    let p = SelfProtection::new(std::slice::from_ref(&h), env());
    let sibling = base.join("projects").join("a.txt");
    assert!(!denied(&p, &sibling.to_string_lossy()));
    let near = base.join(".decision-os-home-long-name-notes").join("a.txt");
    assert!(!denied(&p, &near.to_string_lossy()));
    for text in [
        "...",
        ":)",
        "note: hello",
        "a . b",
        "hello world",
        "v1.2.",
        "C# notes",
    ] {
        assert!(check(&p, "content", text).is_none(), "{text}");
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn symlink_into_home_then_missing_leaf_is_denied() {
    let (base, h) = home("ln");
    let link = base.join("ln");
    std::os::unix::fs::symlink(&h, &link).unwrap();
    let p = SelfProtection::new(std::slice::from_ref(&h), env());
    let s = format!("{}/deep/new.json", link.display());
    assert!(denied(&p, &s), "{s}");
    let _ = std::fs::remove_dir_all(&base);
}
