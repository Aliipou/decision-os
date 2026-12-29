//! The trusted launcher `dos-confine-launch` of the OS boundary (design/os-boundary.md,
//! "Post-fork descriptor closing", RT37b-1, RT37b-3, RT37b-4). Safe Rust only, no `unsafe`.
//!
//! The gateway never execs a tool directly. Its confined spawn (network namespace, Landlock,
//! seccomp, uid/gid drop, PEP pipes at fds 0-2) execs this program, by descriptor, and this
//! program, as the first thing it does, closes every descriptor >= 3 and checks its
//! credentials, then execs the tool. A descriptor of the gateway that another gateway thread
//! opened without close-on-exec at any time before the fork is closed here, in the child,
//! after the fork and before the tool runs: inheritance is impossible by construction, not
//! by a snapshot check.
//!
//! Modes (argv from the gateway only):
//!
//! ```text
//! exec <uid> <gid> <prog> [args...]   close fds >= 3, check ids and groups, exec prog
//! reap <uid>                          run as <uid>: SIGKILL every process of <uid>
//! ```
//!
//! Every failure exits 126 with one line on stderr (the tool's log channel); the tool never
//! runs after a failed step.
//!
//! The binary is shipped by both `dos-exec` and `dos-cli` (so `cargo install` of the
//! `decision-os` binary puts it beside the gateway, where the boundary looks for it); both
//! binaries are this function and nothing else.

use std::process::ExitCode;

/// The launcher's `main`: argv from the process, exit code 126 on any refusal.
pub fn main_entry() -> ExitCode {
    let argv: Vec<String> = std::env::args().collect();
    #[cfg(target_os = "linux")]
    {
        match linux::run(&argv) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("dos-confine-launch: refused: {e}");
                ExitCode::from(126)
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = argv;
        eprintln!("dos-confine-launch: refused: Linux only");
        ExitCode::from(126)
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use nix::errno::Errno;
    use nix::sys::resource::{Resource, getrlimit};
    use nix::sys::signal::{Signal, kill};
    use nix::unistd::{Pid, close, getegid, geteuid, getgid, getgroups, getuid};
    use std::os::unix::process::CommandExt;
    use std::process::{Command, ExitCode};
    use std::time::{Duration, Instant};

    /// Highest descriptor bound we close up to: the kernel never hands out a descriptor at or
    /// above `fs.nr_open` (at most 2^30), and RLIMIT_NOFILE cannot exceed it. A larger hard
    /// limit than this refuses rather than loop for minutes.
    const MAX_FD_BOUND: u64 = 1 << 24;

    fn num(s: Option<&String>, what: &str) -> Result<u32, String> {
        s.ok_or_else(|| format!("missing {what}"))?
            .parse()
            .map_err(|_| format!("bad {what}"))
    }

    pub(super) fn run(argv: &[String]) -> Result<ExitCode, String> {
        match argv.get(1).map(String::as_str) {
            Some("exec") => exec(argv),
            Some("reap") => reap(num(argv.get(2), "uid")?),
            _ => Err("usage: exec <uid> <gid> <prog> [args...] | reap <uid>".into()),
        }
    }

    /// Closes every descriptor from 3 up to the hard RLIMIT_NOFILE (the same table the gateway
    /// had at the fork). `close` on a number that is not open is EBADF and ignored; any other
    /// error refuses.
    fn close_from_3() -> Result<(), String> {
        let (_, hard) =
            getrlimit(Resource::RLIMIT_NOFILE).map_err(|e| format!("getrlimit: {e}"))?;
        if hard > MAX_FD_BOUND {
            return Err(format!(
                "RLIMIT_NOFILE hard limit {hard} is above {MAX_FD_BOUND}: lower it for the gateway"
            ));
        }
        let hi = i32::try_from(hard).map_err(|_| "descriptor bound overflow".to_owned())?;
        for fd in 3..hi {
            match close(fd) {
                // Linux closes the descriptor even when close reports EINTR.
                Ok(()) | Err(Errno::EBADF | Errno::EINTR) => {}
                Err(e) => return Err(format!("close({fd}): {e}")),
            }
        }
        Ok(())
    }

    fn exec(argv: &[String]) -> Result<ExitCode, String> {
        // First action: nothing of the gateway's descriptor table beyond 0-2 survives.
        close_from_3()?;
        let uid = num(argv.get(2), "uid")?;
        let gid = num(argv.get(3), "gid")?;
        let prog = argv.get(4).ok_or("missing program")?;
        let ids = (getuid().as_raw(), geteuid().as_raw());
        let gids = (getgid().as_raw(), getegid().as_raw());
        if uid == 0 || ids != (uid, uid) {
            return Err(format!("running as uid {ids:?}, expected {uid}"));
        }
        if gids != (gid, gid) {
            return Err(format!("running as gid {gids:?}, expected {gid}"));
        }
        // RT37b-3: no supplementary group but (at most) the tool's own gid.
        let groups = getgroups().map_err(|e| format!("getgroups: {e}"))?;
        if let Some(g) = groups.iter().find(|g| g.as_raw() != gid) {
            return Err(format!("supplementary group {g} present"));
        }
        let err = Command::new(prog).args(argv.iter().skip(5)).exec();
        Err(format!("exec {prog}: {err}"))
    }

    /// True if any process other than this one, not a zombie, has `uid` as one of its uids.
    fn live_process_of(uid: u32) -> bool {
        let me = std::process::id().to_string();
        let Ok(rd) = std::fs::read_dir("/proc") else {
            return true;
        };
        for e in rd.flatten() {
            let name = e.file_name();
            let Some(n) = name.to_str() else { continue };
            if n == me || !n.bytes().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let Ok(st) = std::fs::read_to_string(e.path().join("status")) else {
                continue;
            };
            let zombie = st
                .lines()
                .find_map(|l| l.strip_prefix("State:"))
                .is_some_and(|s| s.trim_start().starts_with('Z'));
            let owns = st
                .lines()
                .find_map(|l| l.strip_prefix("Uid:"))
                .is_some_and(|l| l.split_whitespace().any(|u| u == uid.to_string()));
            if owns && !zombie {
                return true;
            }
        }
        false
    }

    /// RT37b-4: SIGKILL every process of `uid`. Runs as `uid` (the gateway starts it so) with
    /// no capabilities: `kill(-1)` then reaches exactly the processes whose real or saved uid
    /// is `uid`, all of them in one call, with no pid that could be reused in between.
    /// Repeats until none is left alive (a fork in flight is caught by the next round).
    fn reap(uid: u32) -> Result<ExitCode, String> {
        let ids = (getuid().as_raw(), geteuid().as_raw());
        if uid == 0 || ids != (uid, uid) {
            return Err(format!("reap must run as uid {uid}, runs as {ids:?}"));
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            match kill(Pid::from_raw(-1), Signal::SIGKILL) {
                Err(Errno::ESRCH) => return Ok(ExitCode::SUCCESS),
                Ok(()) => {}
                Err(e) => return Err(format!("kill(-1): {e}")),
            }
            if !live_process_of(uid) {
                return Ok(ExitCode::SUCCESS);
            }
            if Instant::now() > deadline {
                return Err(format!("processes of uid {uid} survive SIGKILL"));
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}
