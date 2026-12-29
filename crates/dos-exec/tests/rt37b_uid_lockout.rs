//! RT37b-4: a confined tool can lock the gateway out of its own uid range.
//!
//! `pick_uid` treats a uid as busy while ANY process owns it (design: "a descendant that
//! outlived it"). A tool that forks a background process and exits keeps its uid busy for as
//! long as that process lives. The gateway has reaped the tool (`wait`), the tool is dead, yet
//! its uid stays allocated; the gateway cannot free it (it never kills what a dead tool left
//! behind). With a range of N uids, N such calls leave every later tool start refusing with
//! "no free tool uid". The tool controls the lockout, not the gateway: S2.
//!
//! A fixed boundary reclaims the uid when the tool has been reaped (kills the leftovers) or
//! otherwise does not let one tool exhaust the range for good.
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
use std::path::{Path, PathBuf};

const PROBE: &str = env!("CARGO_BIN_EXE_dos-exec-probe");
const LO: u32 = 61101;
const HI: u32 = 61102;

fn mode(p: &Path, m: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
}

/// Pids of every process whose real uid is in `LO..=HI`.
fn tool_pids() -> Vec<i32> {
    let mut v = Vec::new();
    for e in std::fs::read_dir("/proc").unwrap().flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<i32>().ok()) else {
            continue;
        };
        let Ok(st) = std::fs::read_to_string(e.path().join("status")) else {
            continue;
        };
        let uid: Option<u32> = st
            .lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .and_then(|l| l.split_whitespace().next())
            .and_then(|u| u.parse().ok());
        if uid.is_some_and(|u| (LO..=HI).contains(&u)) {
            v.push(pid);
        }
    }
    v
}

struct Cleanup(PathBuf);
impl Drop for Cleanup {
    fn drop(&mut self) {
        for p in tool_pids() {
            let _ = nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(p),
                nix::sys::signal::Signal::SIGKILL,
            );
        }
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
#[ignore = "needs root: run by the rt37b CI job"]
fn a_dead_tool_does_not_keep_its_uid_forever() {
    assert!(nix::unistd::geteuid().is_root(), "needs root");
    let root = std::env::temp_dir().join(format!("dos-rt37b-uid-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let _guard = Cleanup(root.clone());
    let (work, bin) = (root.join("work"), root.join("bin"));
    for d in [&root, &work, &bin] {
        std::fs::create_dir_all(d).unwrap();
        mode(d, 0o755);
    }
    mode(&work, 0o777);
    let probe = bin.join("probe");
    std::fs::copy(PROBE, &probe).unwrap();
    mode(&probe, 0o755);
    let b = OsBoundary::new(&work, 65534, 65534)
        .uid_range(LO, HI)
        .allow_exec(&probe);

    // The attacker tool: start a background process that outlives it, then exit.
    let script = format!(
        "{} sleep 60 </dev/null >/dev/null 2>&1 &",
        probe.to_string_lossy()
    );
    for i in 0..(HI - LO + 1) {
        let mut c = b
            .spawn(Path::new("/bin/sh"), &["-c".to_owned(), script.clone()])
            .unwrap_or_else(|e| panic!("attacker tool {i} refused: {e}"));
        // Reaped: the tool is dead from the gateway's point of view.
        let st = c.child.wait().unwrap();
        eprintln!("attacker tool {i} (uid {}) exited: {st}", c.uid);
    }
    std::thread::sleep(std::time::Duration::from_millis(500));
    assert!(
        tool_pids().len() >= 2,
        "setup: the background processes are not running: {:?}",
        tool_pids()
    );

    // An honest tool now: the gateway has every uid of its range leaked.
    let r = b.spawn(&probe, &["ids".to_owned()]);
    let msg = match &r {
        Ok(_) => "started".to_owned(),
        Err(e) => format!("refused: {e}"),
    };
    if let Ok(c) = r {
        let _ = c.child.wait_with_output();
    }
    eprintln!("honest tool: {msg}");
    assert_eq!(
        msg, "started",
        "every tool uid in {LO}..={HI} is held by a process of tools that are already dead: \
         the gateway can start no tool any more"
    );
}
