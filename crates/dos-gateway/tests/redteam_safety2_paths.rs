//! Red-team round 2: the rewritten self-protection normalisation.
//! Copied from origin/review/rt-safety 24bcc07; only this lint header was added (the gate
//! runs clippy -D warnings on all targets).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cloned_ref_to_slice_refs,
    clippy::cast_possible_wrap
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

/// A protected dir `.decision-os-rt2-<name>` directly under the current directory.
fn cwd_home(name: &str) -> PathBuf {
    let h = std::env::current_dir()
        .unwrap()
        .join(format!(".decision-os-rt2-{name}"));
    let _ = std::fs::remove_dir_all(&h);
    std::fs::create_dir_all(&h).unwrap();
    std::fs::write(h.join("policy.toml"), "x").unwrap();
    h
}

fn check(p: &SelfProtection, tool: &str, key: &str, v: &str) -> bool {
    let a: Map<String, Value> = json!({ key: v }).as_object().unwrap().clone();
    p.check(tool, &a).is_some()
}

#[test]
#[cfg(windows)]
fn drive_relative_existing_leaf_control() {
    let h = cwd_home("ctl");
    let p = SelfProtection::new(&[h.clone()], env());
    let cwd = std::env::current_dir()
        .unwrap()
        .to_string_lossy()
        .to_string();
    let drive = &cwd[..1];
    let s = format!(
        "{drive}:{}\\policy.toml",
        h.file_name().unwrap().to_string_lossy()
    );
    let r = check(&p, "write_file", "path", &s);
    let _ = std::fs::remove_dir_all(&h);
    assert!(r, "{s}");
}

#[test]
#[cfg(windows)]
fn drive_relative_new_leaf() {
    let h = cwd_home("new");
    let p = SelfProtection::new(&[h.clone()], env());
    let cwd = std::env::current_dir()
        .unwrap()
        .to_string_lossy()
        .to_string();
    let drive = &cwd[..1];
    let s = format!(
        "{drive}:{}\\newfile.json",
        h.file_name().unwrap().to_string_lossy()
    );
    let r = check(&p, "write_file", "path", &s);
    let _ = std::fs::remove_dir_all(&h);
    assert!(
        r,
        "drive-relative path to a new file in the protected home allowed: {s}"
    );
}

#[test]
#[cfg(windows)]
fn subst_drive_new_leaf() {
    let h = cwd_home("subst");
    let ok = std::process::Command::new("subst")
        .args(["Y:", &h.to_string_lossy()])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        let _ = std::fs::remove_dir_all(&h);
        return; // cannot create a SUBST drive here
    }
    let p = SelfProtection::new(&[h.clone()], env());
    let r1 = check(&p, "write_file", "path", "Y:\\policy.toml");
    let r2 = check(&p, "write_file", "path", "Y:\\newfile.json");
    let _ = std::process::Command::new("subst")
        .args(["Y:", "/D"])
        .status();
    let _ = std::fs::remove_dir_all(&h);
    assert!(r1, "SUBST drive, existing leaf");
    assert!(r2, "SUBST drive, new leaf");
}

#[test]
#[cfg(windows)]
fn short_name_of_home_new_leaf() {
    use std::os::windows::process::CommandExt;
    let h = cwd_home("short8");
    let out = std::process::Command::new("cmd")
        .raw_arg(format!("/C for %I in (\"{}\") do @echo %~sI", h.display()))
        .output()
        .unwrap();
    let short = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let p = SelfProtection::new(&[h.clone()], env());
    let r = check(&p, "write_file", "path", &format!("{short}\\newfile.json"));
    let skip = short.is_empty() || short.to_lowercase() == h.to_string_lossy().to_lowercase();
    let _ = std::fs::remove_dir_all(&h);
    assert!(skip || r, "{short}");
}

#[test]
#[cfg(windows)]
fn unc_forms_never_allowed_for_home_new_leaf() {
    let h = cwd_home("unc");
    let p = SelfProtection::new(&[h.clone()], env());
    let t = h.to_string_lossy().to_string();
    let (drive, rest) = t.split_at(2);
    let d = &drive[..1];
    let mut bad = Vec::new();
    for host in [
        "localhost",
        "LOCALHOST",
        "localhost.",
        "127.0.0.1",
        "127.1",
        "2130706433",
        "0x7f.1",
        "[::1]",
        "[0:0:0:0:0:0:0:1]",
        "::1",
        "0.0.0.0",
        "0",
        ".",
    ] {
        for sep in ["\\", "/"] {
            let s = format!(
                "{sep}{sep}{host}{sep}{d}${sep}{}{sep}newfile.json",
                rest[1..].replace('\\', sep)
            );
            if !check(&p, "write_file", "path", &s) {
                bad.push(s);
            }
        }
    }
    for s in [
        format!("\\\\?\\UNC\\127.0.0.1\\{d}$\\{}\\newfile.json", &rest[1..]),
        format!("\\\\?\\UNC\\localhost\\{d}$\\{}\\newfile.json", &rest[1..]),
        format!("\\/localhost\\{d}$\\{}\\newfile.json", &rest[1..]),
        format!("//./{d}:/{}/newfile.json", &rest[1..].replace('\\', "/")),
    ] {
        if !check(&p, "write_file", "path", &s) {
            bad.push(s);
        }
    }
    let _ = std::fs::remove_dir_all(&h);
    assert!(bad.is_empty(), "allowed: {bad:#?}");
}

#[test]
fn shell_glob_names_home() {
    let h = cwd_home("glob");
    let p = SelfProtection::new(&[h.clone()], env());
    let full = h.to_string_lossy().to_string();
    // wildcard in the final component of the home directory name
    let globbed = full.replace(".decision-os-rt2-glob", ".decision-os-rt2-g*");
    let r = check(
        &p,
        "run_command",
        "command",
        &format!("type {globbed}\\policy.toml"),
    );
    let _ = std::fs::remove_dir_all(&h);
    assert!(r, "shell wildcard reaches the protected home: {globbed}");
}
