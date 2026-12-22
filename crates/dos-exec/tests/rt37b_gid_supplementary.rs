//! RT37b-3: the "tool gid is not the gateway's gid" check ignores the gateway's supplementary
//! groups.
//!
//! `plan` (boundary/linux.rs) refuses a tool gid equal to the gateway's real or effective gid
//! only. A gateway that holds a group as a supplementary group (for example `ssl-cert`,
//! `shadow`, `docker`, a group owning its data) is allowed to hand that very group to a tool.
//! The tool then reads whatever the gateway reads through that group, inside any read root
//! (`/etc` is one). Landlock does not help: the file is under an allowed root.
//!
//! The test gives the gateway process supplementary group G, creates `root:G 0640` file in a
//! read root, and asks for a tool with gid G. A fixed `spawn` refuses (or the tool cannot read
//! the file). Non-vacuity: a tool with another gid cannot read it.
//!
//! Needs root. Run by CI workflow rt37b.yml.
#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_exec::boundary::OsBoundary;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const PROBE: &str = env!("CARGO_BIN_EXE_dos-exec-probe");
const NOBODY: u32 = 65534;
const GATEWAY_GROUP: u32 = 4242;
const OTHER_GROUP: u32 = 4243;

fn mode(p: &Path, m: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
}

fn read_as(work: &Path, probe: &Path, gid: u32, secret: &Path, roots: &Path) -> Option<String> {
    // Its own uid: another test's leftover tool may hold nobody.
    let b = OsBoundary::new(work, NOBODY, gid)
        .uid_range(61201, 61201)
        .allow_read(roots);
    match b.spawn(
        probe,
        &["read".to_owned(), secret.to_string_lossy().into_owned()],
    ) {
        Err(e) => {
            eprintln!("gid {gid}: spawn refused: {e}");
            None
        }
        Ok(c) => {
            let o = c.child.wait_with_output().unwrap();
            Some(String::from_utf8_lossy(&o.stdout).trim().to_owned())
        }
    }
}

#[test]
#[ignore = "needs root: run by the rt37b CI job"]
fn a_tool_cannot_get_a_group_the_gateway_holds_as_a_supplementary_group() {
    assert!(nix::unistd::geteuid().is_root(), "needs root");
    assert_ne!(nix::unistd::getgid().as_raw(), GATEWAY_GROUP);
    let root = std::env::temp_dir().join(format!("dos-rt37b-gid-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let (work, roots, bin) = (root.join("work"), root.join("roots"), root.join("bin"));
    for d in [&root, &work, &roots, &bin] {
        std::fs::create_dir_all(d).unwrap();
        mode(d, 0o755);
    }
    nix::unistd::chown(&work, Some(NOBODY.into()), Some(NOBODY.into())).unwrap();
    let probe = bin.join("probe");
    std::fs::copy(PROBE, &probe).unwrap();
    mode(&probe, 0o755);
    let secret = roots.join("group-secret");
    std::fs::write(&secret, "SECRET").unwrap();
    nix::unistd::chown(&secret, Some(0.into()), Some(GATEWAY_GROUP.into())).unwrap();
    mode(&secret, 0o640);

    // The gateway holds G as a supplementary group, as a service started with `Groups=`.
    nix::unistd::setgroups(&[nix::unistd::Gid::from_raw(GATEWAY_GROUP)]).unwrap();
    assert!(
        nix::unistd::getgroups()
            .unwrap()
            .iter()
            .any(|g| g.as_raw() == GATEWAY_GROUP),
        "setup: the gateway has no supplementary group"
    );
    assert_eq!(nix::unistd::getegid().as_raw(), 0, "setup: egid is 0");

    // Non-vacuity: a group the gateway does not hold cannot read the file.
    let other = read_as(&work, &probe, OTHER_GROUP, &secret, &roots);
    // The attack.
    let same = read_as(&work, &probe, GATEWAY_GROUP, &secret, &roots);
    let _ = nix::unistd::setgroups(&[]);
    let _ = std::fs::remove_dir_all(&root);
    eprintln!("other gid: {other:?}; the gateway's supplementary gid: {same:?}");
    assert_eq!(other.as_deref(), Some("ERR 13"), "control: expected EACCES");
    assert!(
        same.as_deref() != Some("OK"),
        "a tool was started with the gateway's supplementary gid {GATEWAY_GROUP} and read a \
         group-readable file under a read root"
    );
}
