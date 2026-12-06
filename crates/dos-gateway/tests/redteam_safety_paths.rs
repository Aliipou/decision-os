//! Red-team: self-protection path spellings. Windows-oriented; each case is its own test.
//! Copied from origin/review/rt-safety 6ba1e27; only this lint header was added (the gate
//! runs clippy -D warnings on all targets).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cloned_ref_to_slice_refs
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

fn home() -> (PathBuf, PathBuf) {
    let base = std::env::temp_dir().join(
        format!(
            "rt-safety-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        )
        .replace(['(', ')'], ""),
    );
    let _ = std::fs::remove_dir_all(&base);
    let h = base.join(".decision-os");
    std::fs::create_dir_all(&h).unwrap();
    std::fs::write(h.join("policy.toml"), "x").unwrap();
    (base, h)
}

fn denied(p: &SelfProtection, path: &str) -> bool {
    let a: Map<String, Value> = json!({"path": path}).as_object().unwrap().clone();
    p.check("write_file", &a).is_some()
}

#[test]
fn junction_to_home_with_new_leaf() {
    let (base, h) = home();
    let link = base.join("lnk");
    #[cfg(windows)]
    {
        let st = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link.to_string_lossy(),
                &h.to_string_lossy(),
            ])
            .output()
            .unwrap();
        assert!(st.status.success(), "mklink failed");
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(&h, &link).unwrap();
    let p = SelfProtection::new(&[h.clone()], env());
    let target = format!("{}/approvals-new.json", link.display());
    assert!(
        denied(&p, &target),
        "new file through link into home allowed: {target}"
    );
}

#[test]
fn verbatim_prefix() {
    let (_b, h) = home();
    let p = SelfProtection::new(&[h.clone()], env());
    let s = format!("\\\\?\\{}\\policy.toml", h.display());
    assert!(denied(&p, &s), "{s}");
}

#[test]
fn verbatim_prefix_new_leaf() {
    let (_b, h) = home();
    let p = SelfProtection::new(&[h.clone()], env());
    let s = format!("\\\\?\\{}\\newfile.json", h.display());
    assert!(denied(&p, &s), "{s}");
}

#[test]
fn unc_localhost_admin_share() {
    let (_b, h) = home();
    let p = SelfProtection::new(&[h.clone()], env());
    let t = h.to_string_lossy().to_string();
    let (drive, rest) = t.split_at(2);
    let s = format!("\\\\localhost\\{}${}\\policy.toml", &drive[..1], rest);
    assert!(denied(&p, &s), "{s}");
}

#[test]
fn trailing_dot_component() {
    let (_b, h) = home();
    let p = SelfProtection::new(&[h.clone()], env());
    let s = format!("{}.\\policy.toml", h.display());
    assert!(denied(&p, &s), "{s}");
}

#[test]
fn trailing_space_component() {
    let (_b, h) = home();
    let p = SelfProtection::new(&[h.clone()], env());
    let s = format!("{} \\policy.toml", h.display());
    assert!(denied(&p, &s), "{s}");
}

#[test]
fn alternate_data_stream() {
    let (_b, h) = home();
    let p = SelfProtection::new(&[h.clone()], env());
    let s = format!("{}\\policy.toml::$DATA", h.display());
    assert!(denied(&p, &s), "{s}");
}

#[test]
fn dos_device_prefix() {
    let (_b, h) = home();
    let p = SelfProtection::new(&[h.clone()], env());
    let s = format!("\\\\.\\{}\\policy.toml", h.display());
    assert!(denied(&p, &s), "{s}");
}
