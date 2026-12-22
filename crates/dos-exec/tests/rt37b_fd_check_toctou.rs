//! RT37b-1: the "no inheritable descriptor" check is a time-of-check/time-of-use race.
//!
//! `check_fds` (boundary/linux.rs) lists the gateway's descriptors once, on the throwaway
//! thread, right after `unshare`. Landlock setup, the seccomp install and the fork/exec follow.
//! The gateway process has other threads. A descriptor that is not close-on-exec and that one
//! of them opens after the check, but before the fork, is inherited by the tool. std's Command
//! closes nothing >= 3. Design: "No other descriptor is inheritable: the spawn refuses if any
//! gateway fd >= 3 lacks FD_CLOEXEC"; Lean `inherited_only_pep`. An inherited writable
//! descriptor bypasses Landlock, which checks at open time.
//!
//! The race is made deterministic: many read roots stretch the Landlock phase, and the test
//! opens its non-CLOEXEC pipe only after the Landlock ruleset descriptor exists (which is after
//! the check). A fixed spawn either refuses or does not hand the descriptor over.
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
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

const NOBODY: u32 = 65534;

fn landlock_fd_open() -> bool {
    let Ok(rd) = std::fs::read_dir("/proc/self/fd") else {
        return false;
    };
    rd.flatten().any(|e| {
        std::fs::read_link(e.path()).is_ok_and(|t| t.to_string_lossy().contains("landlock"))
    })
}

#[test]
#[ignore = "needs root: run by the rt37b CI job"]
fn a_descriptor_opened_after_the_cloexec_check_is_not_inherited() {
    assert!(nix::unistd::geteuid().is_root(), "needs root");
    let work = std::env::temp_dir().join(format!("dos-rt37b-fd-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).unwrap();
    std::fs::set_permissions(&work, std::fs::Permissions::from_mode(0o755)).unwrap();
    nix::unistd::chown(&work, Some(NOBODY.into()), Some(NOBODY.into())).unwrap();

    // Stretch the Landlock phase: one rule syscall pair per root.
    let mut b = OsBoundary::new(&work, NOBODY, NOBODY);
    for _ in 0..40_000 {
        b = b.allow_read("/usr/lib");
    }
    let script = "i=3; while [ $i -le 80 ]; do echo LEAK$i 2>/dev/null >&$i; i=$((i+1)); done; exit 0"
        .to_owned();
    let t = std::thread::spawn(move || {
        b.spawn(Path::new("/bin/sh"), &["-c".to_owned(), script])
    });

    // Wait until the check is certainly over: the ruleset descriptor exists.
    let deadline = Instant::now() + Duration::from_secs(60);
    while !landlock_fd_open() {
        assert!(
            Instant::now() < deadline && !t.is_finished(),
            "never saw the Landlock ruleset descriptor (spawn finished too early)"
        );
    }
    // A gateway thread opens a descriptor WITHOUT close-on-exec (plain pipe(2), as any C
    // library or a raw pipe() would).
    // nix::unistd::pipe is plain pipe(2): no O_CLOEXEC.
    let (r, w) = nix::unistd::pipe().unwrap();

    let res = t.join().unwrap();
    let leaked = match res {
        // Refusing is the correct outcome for a gateway with such a descriptor.
        Err(e) => {
            eprintln!("spawn refused: {e}");
            String::new()
        }
        Ok(c) => {
            let _ = c.child.wait_with_output().unwrap();
            drop(w);
            let mut s = String::new();
            let mut f = std::fs::File::from(r);
            f.read_to_string(&mut s).unwrap();
            s
        }
    };
    let _ = std::fs::remove_dir_all(&work);
    eprintln!("tool wrote into the gateway's descriptors: {leaked:?}");
    assert!(
        leaked.is_empty(),
        "the confined tool inherited a gateway descriptor opened after the check: {leaked:?}"
    );
}
