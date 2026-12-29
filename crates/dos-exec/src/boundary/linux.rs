//! Linux implementation of the OS boundary. Before the thread: the plan (paths, uid range,
//! gid, the opened and checked launcher) and, under the start lock, a uid of the range that
//! owns no process (reclaiming the uids of ended tools when the range is exhausted). Order on
//! the throwaway thread: network namespace, the inheritable-fd check (defence in depth),
//! Landlock, seccomp, then the spawn with the uid/gid drop and the three PEP pipes at fds 0,
//! 1, 2, which execs the trusted launcher `dos-confine-launch` by descriptor. The launcher
//! closes every fd >= 3, checks its uid, gid and groups, and execs the tool. Each step
//! refuses; nothing is left behind on refusal.

use super::{BoundaryError, Confined, OsBoundary, SPAWN_LOCK, free_uid, seccomp};
use landlock::{
    ABI, Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, LandlockStatus,
    PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus, Scope,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// File names of the trusted launcher, in lookup order: dos-exec's `dos-confine-launch` and
/// the copy shipped with the `decision-os` binary (dos-cli), `decision-os-confine-launch`.
/// Both are `dos_exec::confine_launch::main_entry` and nothing else.
const LAUNCHER: &str = "dos-confine-launch";
const LAUNCHER_CLI: &str = "decision-os-confine-launch";

/// Read-only system roots, used when they exist. Secrets must not live here.
pub(super) const SYSTEM_READ: &[&str] =
    &["/usr", "/lib", "/lib64", "/lib32", "/bin", "/sbin", "/etc"];
/// Device files: read-write, then read-only.
pub(super) const DEV_RW: &[&str] = &["/dev/null"];
pub(super) const DEV_R: &[&str] = &["/dev/zero", "/dev/urandom", "/dev/random"];
/// ELF loaders the kernel opens for execution of a dynamic binary.
pub(super) const LOADERS: &[&str] = &["/lib64/ld-linux-x86-64.so.2"];
/// The newest Landlock ABI this crate version knows; handled best effort.
pub(super) const LATEST: ABI = ABI::V10;
/// Required: every filesystem right of ABI 3 (incl. `Refer` and `Truncate`).
pub(super) const REQUIRED: ABI = ABI::V3;

/// O_CLOEXEC in `/proc/self/fdinfo/<fd>` "flags:" (octal).
const O_CLOEXEC_OCTAL: u32 = 0o2_000_000;

pub(super) fn cfg_err(m: impl Into<String>) -> BoundaryError {
    BoundaryError::Config(m.into())
}

pub(super) fn canon(p: &Path) -> Result<PathBuf, BoundaryError> {
    std::fs::canonicalize(p).map_err(|e| cfg_err(format!("{}: {e}", p.display())))
}

/// Canonical form of a path that may not exist yet: the longest existing ancestor,
/// canonicalised, plus the rest.
pub(super) fn canon_lenient(p: &Path) -> Result<PathBuf, BoundaryError> {
    let mut tail = Vec::new();
    let mut cur = p;
    loop {
        if let Ok(c) = std::fs::canonicalize(cur) {
            return Ok(tail.iter().rev().fold(c, |acc: PathBuf, n| acc.join(n)));
        }
        match (cur.file_name(), cur.parent()) {
            (Some(n), Some(up)) => {
                tail.push(n.to_owned());
                cur = up;
            }
            _ => return Err(cfg_err(format!("{}: cannot resolve", p.display()))),
        }
    }
}

/// What the ruleset grants, all canonical.
pub(super) struct Plan {
    prog: PathBuf,
    /// The launcher, opened (close-on-exec) and checked; executed as /proc/self/fd/N.
    launcher: Arc<File>,
    workdir: PathBuf,
    read: Vec<PathBuf>,
    exec: Vec<PathBuf>,
    dev_rw: Vec<PathBuf>,
    dev_r: Vec<PathBuf>,
}

pub(super) fn plan(b: &OsBoundary, prog: &Path) -> Result<Plan, BoundaryError> {
    let (lo, hi) = b.uids;
    if lo > hi {
        return Err(cfg_err(format!("the tool uid range {lo}..={hi} is empty")));
    }
    if lo == 0 || b.gid == 0 {
        return Err(cfg_err("the tool must not run as uid or gid 0"));
    }
    for me in [nix::unistd::getuid(), nix::unistd::geteuid()] {
        let me = me.as_raw();
        if (lo..=hi).contains(&me) {
            return Err(cfg_err(format!(
                "the tool uid range {lo}..={hi} contains the gateway's own uid {me}; \
                 use separate uids"
            )));
        }
    }
    for me in [nix::unistd::getgid(), nix::unistd::getegid()] {
        if b.gid == me.as_raw() {
            return Err(cfg_err(format!(
                "the tool gid {} is the gateway's own (real or effective) gid; use a \
                 separate gid",
                b.gid
            )));
        }
    }
    // RT37b-3: nor one of its supplementary groups.
    let groups = nix::unistd::getgroups()
        .map_err(|e| cfg_err(format!("cannot list the gateway's groups: {e}")))?;
    if groups.iter().any(|g| g.as_raw() == b.gid) {
        return Err(cfg_err(format!(
            "the tool gid {} is a supplementary group of the gateway; use a separate gid",
            b.gid
        )));
    }
    if !prog.is_absolute() {
        return Err(cfg_err(format!(
            "the tool program must be an absolute path: {}",
            prog.display()
        )));
    }
    let workdir = canon(&b.workdir)?;
    if !workdir.is_dir() {
        return Err(cfg_err(format!(
            "workdir {} is not a directory",
            workdir.display()
        )));
    }
    let prog = canon(prog)?;
    let (launcher_path, launcher) = open_launcher(b.launcher.as_deref())?;
    let mut exec = vec![prog.clone(), launcher_path];
    for p in &b.exec {
        exec.push(canon(p)?);
    }
    for l in LOADERS {
        if let Ok(c) = std::fs::canonicalize(l) {
            exec.push(c);
        }
    }
    let mut read = Vec::new();
    for r in SYSTEM_READ {
        if let Ok(c) = std::fs::canonicalize(r)
            && !read.contains(&c)
        {
            read.push(c);
        }
    }
    for p in &b.read {
        read.push(canon(p)?);
    }
    let existing = |l: &[&str]| {
        l.iter()
            .filter_map(|d| std::fs::canonicalize(d).ok())
            .collect()
    };
    let plan = Plan {
        prog,
        launcher: Arc::new(launcher),
        workdir,
        read,
        exec,
        dev_rw: existing(DEV_RW),
        dev_r: existing(DEV_R),
    };
    for p in &b.protected {
        let p = canon_lenient(p)?;
        let roots = std::iter::once(&plan.workdir)
            .chain(&plan.read)
            .chain(&plan.exec);
        for r in roots {
            if r.starts_with(&p) || p.starts_with(r) {
                return Err(cfg_err(format!(
                    "protected path {} overlaps the allowed path {}",
                    p.display(),
                    r.display()
                )));
            }
        }
    }
    Ok(plan)
}

/// Finds, opens and checks the trusted launcher. The opened file is what runs (by descriptor),
/// so the checks hold for the executed bytes: a regular file, owned by root or by the owner
/// of the gateway executable, executable by others (the tool uid), writable by nobody else.
pub(super) fn open_launcher(explicit: Option<&Path>) -> Result<(PathBuf, File), BoundaryError> {
    let lerr = |m: String| cfg_err(format!("launcher {LAUNCHER}: {m}"));
    let exe = std::env::current_exe().map_err(|e| lerr(format!("no current executable: {e}")))?;
    let exe_owner = std::fs::metadata(&exe)
        .map_err(|e| lerr(format!("{}: {e}", exe.display())))?
        .uid();
    let candidates: Vec<PathBuf> = match explicit {
        Some(p) => vec![p.to_path_buf()],
        None => {
            let dir = exe
                .parent()
                .ok_or_else(|| lerr("the gateway executable has no directory".into()))?;
            let mut v = vec![dir.join(LAUNCHER), dir.join(LAUNCHER_CLI)];
            // cargo puts test binaries in target/<profile>/deps, binaries one level up.
            if dir.file_name().is_some_and(|n| n == "deps")
                && let Some(up) = dir.parent()
            {
                v.push(up.join(LAUNCHER));
                v.push(up.join(LAUNCHER_CLI));
            }
            v
        }
    };
    let path = candidates.iter().find(|p| p.is_file()).ok_or_else(|| {
        lerr(format!(
            "not found (looked at {candidates:?}); install it beside the gateway or set \
                 OsBoundary::launcher"
        ))
    })?;
    if !path.is_absolute() {
        return Err(lerr(format!("{} is not an absolute path", path.display())));
    }
    let path = canon(path)?;
    let f = File::open(&path).map_err(|e| lerr(format!("{}: {e}", path.display())))?;
    let m = f
        .metadata()
        .map_err(|e| lerr(format!("{}: {e}", path.display())))?;
    if !m.is_file() {
        return Err(lerr(format!("{} is not a regular file", path.display())));
    }
    if m.uid() != 0 && m.uid() != exe_owner {
        return Err(lerr(format!(
            "{} is owned by uid {}, neither root nor the gateway executable's owner {exe_owner}",
            path.display(),
            m.uid()
        )));
    }
    if m.mode() & 0o022 != 0 {
        return Err(lerr(format!(
            "{} is writable by group or others (mode {:o})",
            path.display(),
            m.mode() & 0o7777
        )));
    }
    if m.mode() & 0o001 == 0 {
        return Err(lerr(format!(
            "{} is not executable by others (mode {:o})",
            path.display(),
            m.mode() & 0o7777
        )));
    }
    Ok((path, f))
}

/// The tools this gateway started, by uid: the tool's pid and start time (so a reused pid is
/// not mistaken for it), its gid and the launcher (which also reaps).
struct ToolRecord {
    pid: u32,
    start: u64,
    gid: u32,
    launcher: Arc<File>,
}

static TOOLS: Mutex<BTreeMap<u32, ToolRecord>> = Mutex::new(BTreeMap::new());

/// `(start time, is a zombie)` of `pid` from `/proc/<pid>/stat`, or `None` if it is gone.
fn proc_stat(pid: u32) -> Option<(u64, bool)> {
    let st = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // Fields after the command name, which ends at the last ')': state is field 3, the start
    // time field 22.
    let rest = st.get(st.rfind(')')? + 1..)?;
    let mut f = rest.split_whitespace();
    let state = f.next()?;
    let start = f.nth(18)?.parse().ok()?;
    Some((start, state == "Z"))
}

/// The tool itself has ended (exited, whether or not it has been waited for).
fn ended(r: &ToolRecord) -> bool {
    proc_stat(r.pid).is_none_or(|(start, zombie)| start != r.start || zombie)
}

/// Runs the launcher's `reap` mode as `uid`: `kill(-1, SIGKILL)` from inside the uid, which
/// reaches exactly that uid's processes with no pid race. If it does not succeed (a leftover
/// could kill the reaper, it runs as the same uid), the gateway kills each process of the uid
/// it finds in /proc itself. True if no live process of the uid is left.
fn reap_uid(uid: u32, r: &ToolRecord) -> bool {
    let fd = format!("/proc/self/fd/{}", r.launcher.as_raw_fd());
    let ok = match Command::new(&fd)
        .arg("reap")
        .arg(uid.to_string())
        .env_clear()
        .current_dir("/")
        .uid(uid)
        .gid(r.gid)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
    {
        Ok(mut c) => {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                match c.try_wait() {
                    Ok(Some(st)) => break st.success(),
                    Ok(None) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    _ => {
                        let _ = c.kill();
                        let _ = c.wait();
                        break false;
                    }
                }
            }
        }
        Err(e) => {
            eprintln!("decision-os: cannot start the reaper for uid {uid}: {e}");
            false
        }
    };
    if ok {
        return true;
    }
    for _ in 0..50 {
        let pids = live_pids_of(uid);
        if pids.is_empty() {
            return true;
        }
        for p in pids {
            if let Ok(p) = i32::try_from(p) {
                let _ = nix::sys::signal::kill(
                    nix::unistd::Pid::from_raw(p),
                    nix::sys::signal::Signal::SIGKILL,
                );
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    live_pids_of(uid).is_empty()
}

/// Pids of live (non-zombie) processes that have `uid` as one of their uids.
fn live_pids_of(uid: u32) -> Vec<u32> {
    let mut v = Vec::new();
    let Ok(rd) = std::fs::read_dir("/proc") else {
        return v;
    };
    let want = uid.to_string();
    for e in rd.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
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
            .is_some_and(|l| l.split_whitespace().any(|u| u == want));
        if owns && !zombie {
            v.push(pid);
        }
    }
    v
}

/// Reaps every uid in `lo..=hi` whose tool has ended; returns how many were released. A uid
/// whose leftovers could not be killed stays recorded (and busy) and is tried again later.
pub(super) fn reap_ended(lo: u32, hi: u32) -> usize {
    let done: Vec<(u32, ToolRecord)> = {
        let mut t = TOOLS.lock().unwrap_or_else(PoisonError::into_inner);
        let uids: Vec<u32> = t
            .iter()
            .filter(|(u, r)| (lo..=hi).contains(*u) && ended(r))
            .map(|(u, _)| *u)
            .collect();
        uids.into_iter()
            .filter_map(|u| t.remove(&u).map(|r| (u, r)))
            .collect()
    };
    let mut n = 0;
    for (uid, r) in done {
        if reap_uid(uid, &r) {
            n += 1;
        } else {
            eprintln!("decision-os: processes of tool uid {uid} survive; the uid stays in use");
            TOOLS
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .entry(uid)
                .or_insert(r);
        }
    }
    n
}

/// Every uid that owns a process right now (real, effective, saved or filesystem uid), read
/// from `/proc`. A uid still in use, for example by a descendant that outlived its tool, is
/// not handed to another tool. Any error refuses.
fn busy_uids() -> Result<BTreeSet<u32>, BoundaryError> {
    let busy_err = |m: String| cfg_err(format!("cannot list the uids in use: {m}"));
    let mut busy = BTreeSet::new();
    for ent in std::fs::read_dir("/proc").map_err(|e| busy_err(e.to_string()))? {
        let ent = ent.map_err(|e| busy_err(e.to_string()))?;
        let name = ent.file_name();
        if !name
            .to_str()
            .is_some_and(|n| n.bytes().all(|c| c.is_ascii_digit()))
        {
            continue;
        }
        let status = match std::fs::read_to_string(ent.path().join("status")) {
            Ok(s) => s,
            // Exited since the listing.
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) => continue,
            Err(e) => return Err(busy_err(format!("{}: {e}", ent.path().display()))),
        };
        let uids = status
            .lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .ok_or_else(|| busy_err(format!("{}: no Uid line", ent.path().display())))?;
        for u in uids.split_whitespace() {
            busy.insert(
                u.parse()
                    .map_err(|_| busy_err(format!("{}: bad uid {u}", ent.path().display())))?,
            );
        }
    }
    Ok(busy)
}

/// A uid from the configured range that owns no process, or refuses. Call with
/// `SPAWN_LOCK` held.
fn pick_uid(b: &OsBoundary) -> Result<u32, BoundaryError> {
    pick_uid_in(b.uids.0, b.uids.1)
}

/// As [`pick_uid`], for an explicit range. Call with `SPAWN_LOCK` held.
pub(super) fn pick_uid_in(lo: u32, hi: u32) -> Result<u32, BoundaryError> {
    if let Some(u) = free_uid(lo, hi, &busy_uids()?) {
        return Ok(u);
    }
    // Exhausted: release the uids of tools that have ended (RT37b-4), then wait briefly for
    // the killed leftovers to be reaped by their new parent; a uid is never handed out while
    // any process, zombie included, owns it.
    if reap_ended(lo, hi) > 0 {
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if let Some(u) = free_uid(lo, hi, &busy_uids()?) {
                return Ok(u);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    Err(cfg_err(format!(
        "no free tool uid in {lo}..={hi}: every uid owns a process (a running tool, or a \
         descendant or zombie that could not be reclaimed); refusing to share a uid between \
         tools"
    )))
}

/// Refuses if any descriptor >= 3 of the gateway would be inherited by the tool: an open
/// writable descriptor would bypass Landlock, which checks at open time. Defence in depth
/// only: it is a snapshot, and a descriptor another thread opens after it (RT37b-1) is closed
/// by the launcher in the child, after the fork, before the tool runs.
pub(super) fn check_fds() -> Result<(), BoundaryError> {
    let dir = std::fs::read_dir("/proc/self/fd")
        .map_err(|e| BoundaryError::InheritableFd(format!("cannot list /proc/self/fd: {e}")))?;
    for ent in dir {
        let ent = ent.map_err(|e| BoundaryError::InheritableFd(e.to_string()))?;
        let name = ent.file_name();
        let Some(fd) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if fd < 3 {
            continue;
        }
        let info = match std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}")) {
            Ok(s) => s,
            // Closed since the listing (e.g. the listing's own descriptor).
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(BoundaryError::InheritableFd(format!("fd {fd}: {e}"))),
        };
        let flags = info
            .lines()
            .find_map(|l| l.strip_prefix("flags:"))
            .and_then(|v| u32::from_str_radix(v.trim(), 8).ok())
            .ok_or_else(|| BoundaryError::InheritableFd(format!("fd {fd}: no flags")))?;
        if flags & O_CLOEXEC_OCTAL == 0 {
            let target = std::fs::read_link(format!("/proc/self/fd/{fd}"))
                .map(|t| t.display().to_string())
                .unwrap_or_default();
            return Err(BoundaryError::InheritableFd(format!(
                "fd {fd} ({target}) is not close-on-exec"
            )));
        }
    }
    Ok(())
}

pub(super) fn ll(e: impl std::fmt::Display) -> BoundaryError {
    BoundaryError::Landlock(e.to_string())
}

/// Maps the enforced status to the ABI number, refusing anything short of enforcement.
pub(super) fn check_status(
    ruleset: &RulesetStatus,
    no_new_privs: bool,
    landlock: LandlockStatus,
) -> Result<i32, BoundaryError> {
    if *ruleset == RulesetStatus::NotEnforced {
        return Err(ll("the ruleset is not enforced by this kernel"));
    }
    if !no_new_privs {
        return Err(ll("no_new_privs could not be set"));
    }
    let LandlockStatus::Available { effective_abi, .. } = landlock else {
        return Err(ll(format!("Landlock is not available ({landlock:?})")));
    };
    if effective_abi < REQUIRED {
        return Err(ll(format!("Landlock {effective_abi:?} < {REQUIRED:?}")));
    }
    Ok(match effective_abi {
        ABI::V3 => 3,
        ABI::V4 => 4,
        ABI::V5 => 5,
        ABI::V6 => 6,
        ABI::V7 => 7,
        ABI::V8 => 8,
        ABI::V9 => 9,
        _ => 10,
    })
}

fn landlock(plan: &Plan) -> Result<i32, BoundaryError> {
    let all = AccessFs::from_all(LATEST);
    let file_rights = AccessFs::from_file(LATEST);
    let read: BitFlags<AccessFs> = AccessFs::ReadFile | AccessFs::ReadDir;
    let work: BitFlags<AccessFs> = AccessFs::from_all(REQUIRED) & !AccessFs::Execute;
    let rules: Vec<(&PathBuf, BitFlags<AccessFs>)> = std::iter::empty()
        .chain(plan.read.iter().map(|p| (p, read)))
        .chain(std::iter::once((&plan.workdir, work)))
        .chain(
            plan.exec
                .iter()
                .map(|p| (p, AccessFs::Execute | AccessFs::ReadFile)),
        )
        .chain(
            plan.dev_rw
                .iter()
                .map(|p| (p, AccessFs::ReadFile | AccessFs::WriteFile)),
        )
        .chain(
            plan.dev_r
                .iter()
                .map(|p| (p, BitFlags::from(AccessFs::ReadFile))),
        )
        .collect();
    let mut rs = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(REQUIRED))
        .map_err(ll)?
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(all)
        .map_err(ll)?
        .handle_access(AccessNet::from_all(LATEST))
        .map_err(ll)?
        .scope(Scope::from_all(LATEST))
        .map_err(ll)?
        .create()
        .map_err(ll)?;
    for (p, access) in rules {
        let fd = PathFd::new(p).map_err(|e| ll(format!("{}: {e}", p.display())))?;
        let access = if p.is_dir() {
            access
        } else {
            access & file_rights
        };
        rs = rs
            .add_rule(PathBeneath::new(fd, access))
            .map_err(|e| ll(format!("{}: {e}", p.display())))?;
    }
    let st = rs.restrict_self().map_err(ll)?;
    check_status(&st.ruleset, st.no_new_privs, st.landlock)
}

/// Runs on the throwaway thread: everything here restricts this thread and its children.
fn confine_and_spawn(
    plan: &Plan,
    b: &OsBoundary,
    uid: u32,
    args: &[String],
) -> Result<Confined, BoundaryError> {
    nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNET)
        .map_err(|e| BoundaryError::Netns(format!("unshare(CLONE_NEWNET): {e}")))?;
    // Before Landlock, which makes /proc unreadable to this thread.
    check_fds()?;
    let abi = landlock(plan)?;
    seccomp::install().map_err(BoundaryError::Seccomp)?;
    // std drops supplementary groups (setgroups(0)) only when the real uid is 0; the launcher
    // checks that none is left before the tool runs (RT37b-3).
    if !nix::unistd::getuid().is_root() {
        return Err(cfg_err(
            "strict mode needs a gateway started as root (real uid 0) to drop to the tool uid",
        ));
    }
    // The launcher runs by descriptor: no path lookup as the tool uid (its directory need not
    // be searchable by it) and no swap between the check and the exec.
    let mut cmd = Command::new(format!("/proc/self/fd/{}", plan.launcher.as_raw_fd()));
    cmd.arg("exec")
        .arg(uid.to_string())
        .arg(b.gid.to_string())
        .arg(&plan.prog)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("HOME", &plan.workdir)
        .env("TMPDIR", &plan.workdir)
        .envs(b.env.iter().map(|(k, v)| (k, v)))
        .current_dir(&plan.workdir)
        .uid(uid)
        .gid(b.gid)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = cmd
        .spawn()
        .map_err(|e| BoundaryError::Spawn(format!("{}: {e}", plan.prog.display())))?;
    Ok(Confined {
        child,
        landlock_abi: abi,
        uid,
    })
}

pub(super) fn spawn(
    b: &OsBoundary,
    prog: &Path,
    args: &[String],
) -> Result<Confined, BoundaryError> {
    let plan = plan(b, prog)?;
    // Held until the tool runs as its uid (std's spawn returns after execve), so the next
    // start sees that uid in use.
    let _start = SPAWN_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let uid = pick_uid(b)?;
    let launcher = Arc::clone(&plan.launcher);
    let gid = b.gid;
    let b = b.clone();
    let args = args.to_vec();
    let t = std::thread::Builder::new()
        .name("dos-confine".into())
        .spawn(move || confine_and_spawn(&plan, &b, uid, &args))
        .map_err(|e| BoundaryError::Spawn(format!("cannot start the confinement thread: {e}")))?;
    let c = t
        .join()
        .map_err(|_| BoundaryError::Spawn("the confinement thread failed".into()))??;
    record_tool(uid, c.child.id(), gid, launcher);
    Ok(c)
}

/// Records a started tool (or agent) so its uid can be reclaimed once it has ended. Without
/// a readable start time it is not recorded: its uid is then never reclaimed (fail closed),
/// never wrongly so.
pub(super) fn record_tool(uid: u32, pid: u32, gid: u32, launcher: Arc<File>) {
    if let Some((start, _)) = proc_stat(pid) {
        TOOLS.lock().unwrap_or_else(PoisonError::into_inner).insert(
            uid,
            ToolRecord {
                pid,
                start,
                gid,
                launcher,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_short_of_enforcement_refuses() {
        let ok = LandlockStatus::Available {
            effective_abi: ABI::V4,
            kernel_abi: None,
        };
        assert!(matches!(
            check_status(&RulesetStatus::FullyEnforced, true, ok),
            Ok(4)
        ));
        assert!(check_status(&RulesetStatus::NotEnforced, true, ok).is_err());
        assert!(check_status(&RulesetStatus::FullyEnforced, false, ok).is_err());
        assert!(
            check_status(
                &RulesetStatus::FullyEnforced,
                true,
                LandlockStatus::NotEnabled
            )
            .is_err()
        );
        assert!(
            check_status(
                &RulesetStatus::FullyEnforced,
                true,
                LandlockStatus::NotImplemented
            )
            .is_err()
        );
        let old = LandlockStatus::Available {
            effective_abi: ABI::V2,
            kernel_abi: None,
        };
        assert!(check_status(&RulesetStatus::PartiallyEnforced, true, old).is_err());
    }

    #[test]
    fn lenient_canon_keeps_the_missing_tail() {
        let base = std::env::temp_dir();
        let p = base.join("dos-no-such-dir").join("x");
        let c = canon_lenient(&p).unwrap_or_default();
        assert!(c.ends_with("dos-no-such-dir/x"), "{}", c.display());
    }
}
