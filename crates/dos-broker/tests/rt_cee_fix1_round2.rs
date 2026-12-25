//! RT round 2: attack the identity-based N2 guard.
#![cfg(windows)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use dos_broker::{Broker, ControlPlane, Manifest, verify_manifest};
use std::path::{Path, PathBuf};
use std::process::Command;

fn manifest(root: &Path) -> Manifest {
    verify_manifest(
        &seal(&fs_manifest(root), &owner()),
        &owner().verifying_key(),
    )
    .unwrap()
}

fn code(root: &Path, cp: &ControlPlane) -> Option<&'static str> {
    match Broker::open_guarded(manifest(root), cp) {
        Ok(_) => None,
        Err(e) => Some(e.code),
    }
}

fn home_in(sb: &Sandbox) -> PathBuf {
    let h = sb.root.clone();
    std::fs::write(h.join("policy.toml"), b"x").unwrap();
    h
}

#[test]
fn junction_root_to_home_refused() {
    let sb = sandbox("r2-junc");
    let home = home_in(&sb);
    let j = sb.outside.join("jn");
    let st = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&j)
        .arg(&home)
        .output()
        .unwrap();
    assert!(st.status.success());
    assert!(code(&j, &ControlPlane::home(&home)).is_some());
}

#[test]
fn subst_drive_to_home_refused() {
    let sb = sandbox("r2-subst");
    let home = home_in(&sb);
    let ok = Command::new("subst")
        .arg("R:")
        .arg(&home)
        .status()
        .unwrap()
        .success();
    assert!(ok);
    let r = code(Path::new(r"R:\"), &ControlPlane::home(&home));
    let r2 = code(Path::new(r"R:\projects"), &ControlPlane::home(&home));
    let _ = Command::new("subst").args(["R:", "/D"]).status();
    assert!(r.is_some(), "subst root accepted");
    assert!(r2.is_some(), "subst subdir accepted");
}

#[test]
fn globalroot_and_device_paths_refused_not_accepted() {
    let sb = sandbox("r2-dev");
    let home = home_in(&sb);
    let cp = ControlPlane::home(&home);
    for p in [
        r"\\?\GLOBALROOT\Device\HarddiskVolume1",
        r"\\.\C:\",
        r"\\?\Volume{00000000-0000-0000-0000-000000000000}\",
    ] {
        assert!(code(Path::new(p), &cp).is_some(), "{p} accepted");
    }
}

#[test]
fn disjoint_roots_on_other_volume_still_open() {
    let sb = sandbox("r2-vol");
    let home = home_in(&sb);
    let d = PathBuf::from(r"D:\tmp\rt-r2-root");
    std::fs::create_dir_all(&d).unwrap();
    let r = code(&d, &ControlPlane::home(&home));
    let _ = std::fs::remove_dir_all(&d);
    assert_eq!(r, None);
}

#[test]
fn root_given_with_verbatim_prefix_and_case_variant_refused() {
    let sb = sandbox("r2-case");
    let home = home_in(&sb);
    let s = format!(r"\\?\{}", home.to_string_lossy().to_uppercase());
    assert!(code(Path::new(&s), &ControlPlane::home(&home)).is_some());
}
