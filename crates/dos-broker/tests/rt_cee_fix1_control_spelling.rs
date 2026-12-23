//! RT probes for CEE N2: the same directory spelled so that canonical forms differ.
#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use common::*;
use dos_broker::{Broker, Connectors, ControlPlane, Manifest, verify_manifest};
use std::path::{Path, PathBuf};

fn manifest(root: &Path) -> Manifest {
    verify_manifest(&seal(&fs_manifest(root), &owner()), &owner().verifying_key()).unwrap()
}

fn make_home(home: &Path) {
    std::fs::create_dir_all(home).unwrap();
    std::fs::write(home.join("policy.toml"), b"mode = \"strict\"").unwrap();
}

/// `\\localhost\X$\rest` for `X:\rest`: the administrative share of the same directory.
fn admin_share(p: &Path) -> PathBuf {
    let s = p.to_string_lossy().replace(r"\\?\", "");
    let (drive, rest) = s.split_at(2);
    PathBuf::from(format!(r"\\localhost\{}${}", &drive[..1], rest))
}

#[test]
fn rt_root_reached_through_admin_share_equal_to_home_is_refused() {
    let sb = sandbox("rt-unc-eq");
    make_home(&sb.root);
    let cp = ControlPlane::home(&sb.root);
    let unc = admin_share(&sb.root);
    assert!(unc.join("policy.toml").exists(), "admin share not usable here: {unc:?}");
    let r = Broker::open_guarded(manifest(&unc), &cp);
    assert_eq!(r.err().map(|e| e.code), Some("control_plane"), "UNC spelling of the home accepted");
}

#[test]
fn rt_root_inside_home_through_admin_share_is_refused() {
    let sb = sandbox("rt-unc-in");
    make_home(&sb.root);
    let cp = ControlPlane::home(&sb.root);
    let unc = admin_share(&sb.root.join("projects"));
    let r = Broker::open_guarded(manifest(&unc), &cp);
    assert_eq!(r.err().map(|e| e.code), Some("control_plane"));
}

#[test]
fn rt_control_plane_given_as_admin_share_root_local_is_refused() {
    let sb = sandbox("rt-unc-cp");
    make_home(&sb.root);
    let cp = ControlPlane::home(&admin_share(&sb.root));
    let r = Broker::open_guarded(manifest(&sb.root), &cp);
    assert_eq!(r.err().map(|e| e.code), Some("control_plane"));
}

#[test]
fn rt_connectors_new_accepts_unguarded_broker_over_the_home() {
    let sb = sandbox("rt-unguarded");
    make_home(&sb.root);
    let cp = ControlPlane::home(&sb.root);
    let b = Broker::open(manifest(&sb.root)).unwrap();
    // The set a gateway builds should never hold a broker that bypassed the guard.
    let c = Connectors::new(vec![b]);
    assert!(c.is_err(), "Connectors::new holds an unguarded broker rooted at {:?}", cp.paths());
}
