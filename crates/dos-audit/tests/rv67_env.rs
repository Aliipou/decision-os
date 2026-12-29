//! Review rv67: an unreadable DOS_AUDIT_MODE must not mean dev.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt as _;
use std::process::Command;

#[test]
fn child_reads_the_environment() {
    if std::env::var_os("RV67_CHILD").is_some() {
        let cfg = dos_audit::AnchorConfig::from_env();
        assert!(cfg.is_err(), "RV67-2: accepted as {cfg:?}");
    }
}

/// design/e10-audit.md: an unknown mode value is an error.
#[test]
fn non_utf8_audit_mode_is_refused() {
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_reads_the_environment", "--nocapture"])
        .env("RV67_CHILD", "1")
        .env("DOS_AUDIT_MODE", OsString::from_vec(b"production\xff".to_vec()))
        .env_remove("DOS_AUDIT_ANCHOR_URL")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
}
