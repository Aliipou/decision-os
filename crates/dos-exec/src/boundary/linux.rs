//! Linux implementation of the OS boundary. Order on the throwaway thread: network
//! namespace, the inheritable-fd check, Landlock, seccomp, then the spawn with the uid/gid
//! drop. Each step refuses.

use super::{BoundaryError, Confined, OsBoundary, seccomp};
use landlock::{
    ABI, Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, LandlockStatus,
    PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus, Scope,
};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Read-only system roots, used when they exist. Secrets must not live here.
const SYSTEM_READ: &[&str] = &["/usr", "/lib", "/lib64", "/lib32", "/bin", "/sbin", "/etc"];
/// Device files: read-write, then read-only.
const DEV_RW: &[&str] = &["/dev/null"];
const DEV_R: &[&str] = &["/dev/zero", "/dev/urandom", "/dev/random"];
/// ELF loaders the kernel opens for execution of a dynamic binary.
const LOADERS: &[&str] = &["/lib64/ld-linux-x86-64.so.2"];
/// The newest Landlock ABI this crate version knows; handled best effort.
const LATEST: ABI = ABI::V10;
/// Required: every filesystem right of ABI 3 (incl. `Refer` and `Truncate`).
const REQUIRED: ABI = ABI::V3;

/// O_CLOEXEC in `/proc/self/fdinfo/<fd>` "flags:" (octal).
const O_CLOEXEC_OCTAL: u32 = 0o2_000_000;

fn cfg_err(m: impl Into<String>) -> BoundaryError {
    BoundaryError::Config(m.into())
}

fn canon(p: &Path) -> Result<PathBuf, BoundaryError> {
    std::fs::canonicalize(p).map_err(|e| cfg_err(format!("{}: {e}", p.display())))
}

/// Canonical form of a path that may not exist yet: the longest existing ancestor,
/// canonicalised, plus the rest.
fn canon_lenient(p: &Path) -> Result<PathBuf, BoundaryError> {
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
    workdir: PathBuf,
    read: Vec<PathBuf>,
    exec: Vec<PathBuf>,
    dev_rw: Vec<PathBuf>,
    dev_r: Vec<PathBuf>,
}

pub(super) fn plan(b: &OsBoundary, prog: &Path) -> Result<Plan, BoundaryError> {
    let me = nix::unistd::geteuid().as_raw();
    if b.uid == 0 || b.gid == 0 {
        return Err(cfg_err("the tool must not run as uid or gid 0"));
    }
    if b.uid == me {
        return Err(cfg_err(format!(
            "the tool uid {} is the gateway's own uid; use a separate uid",
            b.uid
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
    let mut exec = vec![prog.clone()];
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

/// Refuses if any descriptor >= 3 of the gateway would be inherited by the tool: an open
/// writable descriptor would bypass Landlock, which checks at open time.
fn check_fds() -> Result<(), BoundaryError> {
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

fn ll(e: impl std::fmt::Display) -> BoundaryError {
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
    args: &[String],
) -> Result<Confined, BoundaryError> {
    nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNET)
        .map_err(|e| BoundaryError::Netns(format!("unshare(CLONE_NEWNET): {e}")))?;
    // Before Landlock, which makes /proc unreadable to this thread.
    check_fds()?;
    let abi = landlock(plan)?;
    seccomp::install().map_err(BoundaryError::Seccomp)?;
    // std drops supplementary groups (setgroups(0)) only when the real uid is 0.
    if !nix::unistd::getuid().is_root() {
        return Err(cfg_err(
            "strict mode needs a gateway started as root (real uid 0) to drop to the tool uid",
        ));
    }
    let mut cmd = Command::new(&plan.prog);
    cmd.args(args)
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("HOME", &plan.workdir)
        .env("TMPDIR", &plan.workdir)
        .envs(b.env.iter().map(|(k, v)| (k, v)))
        .current_dir(&plan.workdir)
        .uid(b.uid)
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
        uid: b.uid,
    })
}

pub(super) fn spawn(
    b: &OsBoundary,
    prog: &Path,
    args: &[String],
) -> Result<Confined, BoundaryError> {
    let plan = plan(b, prog)?;
    let b = b.clone();
    let args = args.to_vec();
    let t = std::thread::Builder::new()
        .name("dos-confine".into())
        .spawn(move || confine_and_spawn(&plan, &b, &args))
        .map_err(|e| BoundaryError::Spawn(format!("cannot start the confinement thread: {e}")))?;
    t.join()
        .map_err(|_| BoundaryError::Spawn("the confinement thread failed".into()))?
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
