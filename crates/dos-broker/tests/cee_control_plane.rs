//! CEE N2 (`design/cee/design.md` 3): a permitted filesystem effect can never reach the
//! control plane (the gateway home: policy, keys, spent store, audit log, approvals). A grant
//! root that equals, contains or lies inside a control-plane path is refused when the broker
//! is opened, and every effect re-resolves its target and the control plane and refuses if
//! they meet (or if the control plane can no longer be resolved).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;
mod kernel;

use common::*;
use dos_broker::{Broker, Connectors, ControlPlane, Manifest, verify_manifest};
use kernel::{Kernel, refused};
use serde_json::json;
use std::path::Path;

fn manifest(root: &Path) -> Manifest {
    verify_manifest(
        &seal(&fs_manifest(root), &owner()),
        &owner().verifying_key(),
    )
    .unwrap()
}

/// A gateway home with the files a permitted effect must never write.
fn make_home(home: &Path) {
    for d in ["keys", "audit"] {
        std::fs::create_dir_all(home.join(d)).unwrap();
    }
    std::fs::write(home.join("policy.toml"), b"mode = \"strict\"").unwrap();
    std::fs::write(home.join("keys").join("owner.pub"), b"00").unwrap();
    std::fs::write(home.join("spent.db"), b"spent").unwrap();
    std::fs::write(home.join("audit").join("log.jsonl"), b"{}").unwrap();
}

fn open_code(root: &Path, cp: &ControlPlane) -> Option<&'static str> {
    Broker::open_guarded(manifest(root), cp)
        .err()
        .map(|e| e.code)
}

#[test]
fn grant_root_equal_to_the_home_is_refused_at_load() {
    let sb = sandbox("cp-equal");
    make_home(&sb.root);
    let cp = ControlPlane::home(&sb.root);
    assert_eq!(open_code(&sb.root, &cp), Some("control_plane"));
}

#[test]
fn grant_root_containing_the_home_is_refused_at_load() {
    let sb = sandbox("cp-contains");
    let home = sb.root.join("projects").join(".decision-os");
    make_home(&home);
    let cp = ControlPlane::home(&home);
    assert_eq!(open_code(&sb.root, &cp), Some("control_plane"));
    // Without the guard this grant could rewrite the policy with a valid decision. The
    // guarded set of connectors never holds such a broker.
    assert_eq!(
        Connectors::open(vec![manifest(&sb.root)], &cp)
            .err()
            .map(|e| e.code),
        Some("control_plane")
    );
}

#[test]
fn grant_root_inside_the_home_is_refused_at_load() {
    let sb = sandbox("cp-inside");
    make_home(&sb.root);
    let data = sb.root.join("audit");
    let cp = ControlPlane::home(&sb.root);
    assert_eq!(open_code(&data, &cp), Some("control_plane"));
}

#[test]
fn grant_root_spelled_differently_but_resolving_to_the_home_is_refused() {
    let sb = sandbox("cp-spelling");
    make_home(&sb.root);
    // `root/projects/..` is the home itself, spelled another way.
    let spelled = sb.root.join("projects").join("..");
    let cp = ControlPlane::home(&sb.root);
    assert_eq!(open_code(&spelled, &cp), Some("control_plane"));
}

#[test]
fn a_control_plane_that_cannot_be_resolved_refuses() {
    let sb = sandbox("cp-missing");
    let cp = ControlPlane::home(&sb.dir.path().join("no-such-home"));
    assert_eq!(open_code(&sb.root, &cp), Some("control_plane"));
}

#[test]
fn a_disjoint_grant_opens_and_works() {
    let sb = sandbox("cp-disjoint");
    let home = sb.dir.path().join("home");
    make_home(&home);
    let cp = ControlPlane::home(&home);
    let b = Broker::open_guarded(manifest(&sb.root), &cp).unwrap();
    let k = Kernel::new();
    let w = k.call(
        &b,
        "write_file",
        json!({"path": "projects/b.txt", "content": "ok"}),
    );
    assert!(w.is_ok(), "{w:?}");
    assert_eq!(
        std::fs::read(home.join("policy.toml")).unwrap(),
        b"mode = \"strict\""
    );
}

/// The home is disjoint when the broker opens, then is re-pointed into the grant (a junction
/// on Windows, a symlink on unix). The effect re-resolves both and refuses.
#[test]
fn a_path_that_resolves_into_the_home_at_effect_time_is_refused() {
    let sb = sandbox("cp-effect");
    let home = sb.dir.path().join("home");
    make_home(&home);
    let cp = ControlPlane::home(&home);
    let b = Broker::open_guarded(manifest(&sb.root), &cp).unwrap();
    // Re-point the configured home at a directory inside the grant.
    let inside = sb.root.join("projects");
    std::fs::write(inside.join("policy.toml"), b"mode = \"strict\"").unwrap();
    std::fs::remove_dir_all(&home).unwrap();
    #[cfg(windows)]
    {
        let st = std::process::Command::new("cmd")
            .arg("/C")
            .arg("mklink")
            .arg("/J")
            .arg(&home)
            .arg(&inside)
            .output()
            .unwrap();
        assert!(st.status.success(), "mklink /J failed: {st:?}");
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(&inside, &home).unwrap();
    let k = Kernel::new();
    let w = k.call(
        &b,
        "write_file",
        json!({"path": "projects/policy.toml", "content": "mode = \"off\""}),
    );
    assert_eq!(refused(w), "control_plane");
    let r = k.call(&b, "read_file", json!({"path": "projects/policy.toml"}));
    assert_eq!(refused(r), "control_plane");
    assert_eq!(
        std::fs::read(inside.join("policy.toml")).unwrap(),
        b"mode = \"strict\""
    );
    // The grant now holds the control plane: the whole connector stops (fail closed), also
    // for a file elsewhere in the grant.
    std::fs::create_dir_all(sb.root.join("other")).unwrap();
    assert_eq!(
        refused(k.call(
            &b,
            "write_file",
            json!({"path": "other/x.txt", "content": "no"})
        )),
        "control_plane"
    );
    assert!(!sb.root.join("other").join("x.txt").exists());
    #[cfg(windows)]
    let _ = std::fs::remove_dir(&home);
}

/// The home disappears after load: the control plane is uncertain, so no new effect.
#[test]
fn a_control_plane_that_vanishes_after_load_refuses_every_effect() {
    let sb = sandbox("cp-vanish");
    let home = sb.dir.path().join("home");
    make_home(&home);
    let cp = ControlPlane::home(&home);
    let b = Broker::open_guarded(manifest(&sb.root), &cp).unwrap();
    std::fs::remove_dir_all(&home).unwrap();
    let k = Kernel::new();
    let r = k.call(&b, "read_file", json!({"path": "projects/a.txt"}));
    assert_eq!(refused(r), "control_plane");
}
