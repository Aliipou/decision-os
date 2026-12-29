//! The trusted launcher `dos-confine-launch` (RT37b-1, RT37b-3, RT37b-4), run directly and
//! unprivileged. The privileged end-to-end tests are rt37b_*.rs and os_boundary_*.rs.
//!
//! * a descriptor without close-on-exec, open when the launcher starts, never reaches the
//!   program it execs (or the launcher refuses before exec);
//! * it refuses to exec when its ids are not the ones it was told, or when a supplementary
//!   group other than its gid is present;
//! * `reap` refuses to run as another uid than the one it reaps, and never as root.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Read;
use std::process::{Command, Output, Stdio};

const LAUNCH: &str = env!("CARGO_BIN_EXE_dos-confine-launch");

fn ids() -> (u32, u32) {
    (
        nix::unistd::getuid().as_raw(),
        nix::unistd::getgid().as_raw(),
    )
}

fn run(args: &[&str]) -> Output {
    Command::new(LAUNCH)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[test]
fn an_inherited_descriptor_never_reaches_the_tool() {
    let (uid, gid) = ids();
    if uid == 0 {
        eprintln!("skipped as root: the root suites cover this");
        return;
    }
    // Plain pipe(2): no close-on-exec, so the launcher inherits the write end.
    let (r, w) = nix::unistd::pipe().unwrap();
    let n = std::os::fd::AsRawFd::as_raw_fd(&w).to_string();
    let script = format!("echo LEAK >&{n} && echo WROTE");
    let (u, g) = (uid.to_string(), gid.to_string());
    let o = run(&["exec", &u, &g, "/bin/sh", "-c", &script]);
    drop(w);
    let mut leaked = String::new();
    std::fs::File::from(r).read_to_string(&mut leaked).unwrap();
    let stdout = String::from_utf8_lossy(&o.stdout);
    let stderr = String::from_utf8_lossy(&o.stderr);
    eprintln!("status {:?} stdout {stdout:?} stderr {stderr:?}", o.status);
    assert!(
        leaked.is_empty(),
        "the tool wrote into an inherited fd: {leaked:?}"
    );
    let groups = nix::unistd::getgroups().unwrap();
    if groups.iter().all(|x| x.as_raw() == gid) {
        // The tool ran and its write failed: the descriptor was closed.
        assert!(!stdout.contains("WROTE"), "fd {n} was open in the tool");
        assert!(stderr.contains("Bad file descriptor") || !o.status.success());
    } else {
        // The runner user has supplementary groups: the launcher must refuse before exec.
        assert_eq!(o.status.code(), Some(126), "{stderr}");
        assert!(stderr.contains("supplementary group"), "{stderr}");
    }
    // Control: the same script without the launcher writes into the descriptor.
    let (r2, w2) = nix::unistd::pipe().unwrap();
    let n2 = std::os::fd::AsRawFd::as_raw_fd(&w2).to_string();
    let c = Command::new("/bin/sh")
        .args(["-c", &format!("echo LEAK >&{n2}")])
        .status()
        .unwrap();
    drop(w2);
    let mut ctl = String::new();
    std::fs::File::from(r2).read_to_string(&mut ctl).unwrap();
    assert!(
        c.success() && ctl.trim() == "LEAK",
        "control did not leak: {ctl:?}"
    );
}

#[test]
fn wrong_ids_refuse_before_exec() {
    let (uid, gid) = ids();
    let marker = std::env::temp_dir().join(format!("dos-launch-{}", std::process::id()));
    let touch = format!("touch {}", marker.display());
    for (u, g) in [
        (uid.wrapping_add(1), gid),
        (uid, gid.wrapping_add(1)),
        (0, gid),
    ] {
        let (us, gs) = (u.to_string(), g.to_string());
        let o = run(&["exec", &us, &gs, "/bin/sh", "-c", &touch]);
        assert_eq!(o.status.code(), Some(126), "ids {u}/{g}: {o:?}");
        assert!(!marker.exists(), "the program ran with wrong ids {u}/{g}");
    }
    for bad in [
        &["exec"][..],
        &["exec", "x", "1", "/bin/true"],
        &["nope"],
        &[],
    ] {
        assert_eq!(run(bad).status.code(), Some(126), "{bad:?}");
    }
}

#[test]
fn reap_refuses_another_uid_and_root() {
    let (uid, _) = ids();
    let other = if uid == 0 { 61999 } else { uid + 1 };
    assert_eq!(run(&["reap", &other.to_string()]).status.code(), Some(126));
    assert_eq!(run(&["reap", "0"]).status.code(), Some(126));
}
