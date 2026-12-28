//! Agent mode on Linux x86_64 (design/os-boundary.md, "Agent mode"). The gate (this process,
//! started as root) confines the agent itself:
//!
//! Before the thread: the plan (paths canonical, protected paths overlapping no allowed root,
//! the launcher opened and checked, ids refused if 0 or the gate's own), and, under the start
//! lock, the agent uid must own no process. On a throwaway thread: `unshare(CLONE_NEWNET)`;
//! the loopback interface of the new namespace is brought up (netlink `RTM_NEWLINK`) and the
//! gate binds one listener per egress port on `127.0.0.1` there; the inheritable-fd check;
//! Landlock (agent rules); the agent seccomp filters (which set `no_new_privs`); then the
//! spawn of the trusted launcher by descriptor with the uid/gid drop, which closes every
//! descriptor from 3 up, checks ids and groups and execs the agent. Back on the gate's threads (host
//! namespace) each listener is served: a connection from the agent is relayed to its
//! configured target, the gate's own socket. Nothing else is reachable from the namespace.
//! Every step refuses; no agent process exists after a refusal.

use super::linux::{
    DEV_R, DEV_RW, LATEST, LOADERS, REQUIRED, SYSTEM_READ, canon, canon_lenient, cfg_err,
    check_fds, check_status, ll, open_launcher, pick_uid_in, record_tool,
};
use super::{AgentBoundary, AgentRun, BoundaryError, EgressTarget, SPAWN_LOCK, seccomp};
use landlock::{
    Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, NetPort, PathBeneath, PathFd,
    Ruleset, RulesetAttr, RulesetCreatedAttr, Scope,
};
use std::fs::File;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError};
use std::time::Duration;

/// Device files an agent with a terminal needs, read-write (its controlling terminal).
const DEV_TTY: &[&str] = &["/dev/tty"];
/// Most relayed connections open at once, over all egress ports; more are closed at once.
const MAX_RELAYED: usize = 64;
/// Environment variables passed through from the gate's own environment (no secrets: the
/// terminal type and locale only). Everything else must be set with `AgentBoundary::env`.
const PASS_ENV: &[&str] = &["TERM", "COLORTERM", "LANG", "LC_ALL", "LC_CTYPE", "TZ"];

struct Plan {
    prog: PathBuf,
    launcher: Arc<File>,
    workdir: PathBuf,
    write: Vec<PathBuf>,
    /// Read and execute.
    exec: Vec<PathBuf>,
    /// Read only.
    read: Vec<PathBuf>,
    dev_rw: Vec<PathBuf>,
    dev_r: Vec<PathBuf>,
}

fn plan(b: &AgentBoundary, prog: &Path) -> Result<Plan, BoundaryError> {
    if b.uid == 0 || b.gid == 0 {
        return Err(cfg_err("the agent must not run as uid or gid 0"));
    }
    for me in [nix::unistd::getuid(), nix::unistd::geteuid()] {
        if b.uid == me.as_raw() {
            return Err(cfg_err(format!(
                "the agent uid {} is the gate's own uid; use a separate uid",
                b.uid
            )));
        }
    }
    for me in [nix::unistd::getgid(), nix::unistd::getegid()] {
        if b.gid == me.as_raw() {
            return Err(cfg_err(format!(
                "the agent gid {} is the gate's own gid; use a separate gid",
                b.gid
            )));
        }
    }
    let groups = nix::unistd::getgroups()
        .map_err(|e| cfg_err(format!("cannot list the gate's groups: {e}")))?;
    if groups.iter().any(|g| g.as_raw() == b.gid) {
        return Err(cfg_err(format!(
            "the agent gid {} is a supplementary group of the gate; use a separate gid",
            b.gid
        )));
    }
    if !prog.is_absolute() {
        return Err(cfg_err(format!(
            "the agent program must be an absolute path: {}",
            prog.display()
        )));
    }
    let mut ports = std::collections::BTreeSet::new();
    for (p, _) in &b.egress {
        if *p == 0 || !ports.insert(*p) {
            return Err(cfg_err(format!("egress port {p} is 0 or given twice")));
        }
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
    let mut exec = Vec::new();
    for r in SYSTEM_READ {
        if let Ok(c) = std::fs::canonicalize(r)
            && !exec.contains(&c)
        {
            exec.push(c);
        }
    }
    for l in LOADERS {
        if let Ok(c) = std::fs::canonicalize(l) {
            exec.push(c);
        }
    }
    exec.push(launcher_path);
    exec.push(prog.clone());
    for p in &b.exec {
        exec.push(canon(p)?);
    }
    let mut write = Vec::new();
    for p in &b.write {
        write.push(canon(p)?);
    }
    let mut read = Vec::new();
    for p in &b.read {
        read.push(canon(p)?);
    }
    // /proc: node and shells read /proc/self; other processes' memory, environ and fds stay
    // out of reach (ptrace access checks across uids and out of the Landlock domain).
    if let Ok(c) = std::fs::canonicalize("/proc") {
        read.push(c);
    }
    let existing = |l: &[&str]| {
        l.iter()
            .filter_map(|d| std::fs::canonicalize(d).ok())
            .collect::<Vec<_>>()
    };
    let mut dev_rw = existing(DEV_RW);
    dev_rw.extend(existing(DEV_TTY));
    let plan = Plan {
        prog,
        launcher: Arc::new(launcher),
        workdir,
        write,
        exec,
        read,
        dev_rw,
        dev_r: existing(DEV_R),
    };
    for p in &b.protected {
        let p = canon_lenient(p)?;
        let roots = std::iter::once(&plan.workdir)
            .chain(&plan.write)
            .chain(&plan.exec)
            .chain(&plan.read);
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

/// Brings up the loopback interface of the calling thread's (new) network namespace with one
/// netlink `RTM_NEWLINK` request and checks the kernel's acknowledgement.
fn loopback_up() -> Result<(), BoundaryError> {
    use nix::sys::socket::{
        AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType, recv, sendto,
        socket,
    };
    let nerr = |m: String| BoundaryError::Netns(format!("loopback up: {m}"));
    let idx = nix::net::if_::if_nametoindex("lo").map_err(|e| nerr(format!("lo: {e}")))?;
    let idx = i32::try_from(idx).map_err(|_| nerr("lo index overflow".into()))?;
    let fd = socket(
        AddressFamily::Netlink,
        SockType::Raw,
        SockFlag::SOCK_CLOEXEC,
        SockProtocol::NetlinkRoute,
    )
    .map_err(|e| nerr(format!("socket: {e}")))?;
    // struct nlmsghdr (16 bytes) + struct ifinfomsg (16 bytes).
    let mut m: Vec<u8> = Vec::with_capacity(32);
    m.extend(32u32.to_ne_bytes());
    m.extend(libc::RTM_NEWLINK.to_ne_bytes());
    m.extend(((libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16).to_ne_bytes());
    m.extend(1u32.to_ne_bytes());
    m.extend(0u32.to_ne_bytes());
    m.extend([libc::AF_UNSPEC as u8, 0]);
    m.extend(0u16.to_ne_bytes());
    m.extend(idx.to_ne_bytes());
    m.extend((libc::IFF_UP as u32).to_ne_bytes());
    m.extend((libc::IFF_UP as u32).to_ne_bytes());
    sendto(
        fd.as_raw_fd(),
        &m,
        &NetlinkAddr::new(0, 0),
        MsgFlags::empty(),
    )
    .map_err(|e| nerr(format!("send: {e}")))?;
    let mut buf = [0u8; 256];
    let n = recv(fd.as_raw_fd(), &mut buf, MsgFlags::empty())
        .map_err(|e| nerr(format!("recv: {e}")))?;
    let ack = buf.get(..n).unwrap_or_default();
    let ty = ack
        .get(4..6)
        .and_then(|b| <[u8; 2]>::try_from(b).ok())
        .map(u16::from_ne_bytes);
    let code = ack
        .get(16..20)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map(i32::from_ne_bytes);
    match (ty, code) {
        (Some(t), Some(0)) if i32::from(t) == libc::NLMSG_ERROR => Ok(()),
        (Some(t), Some(c)) if i32::from(t) == libc::NLMSG_ERROR => {
            Err(nerr(format!("kernel refused: errno {}", -c)))
        }
        _ => Err(nerr(format!("unexpected reply of {n} bytes"))),
    }
}

/// Landlock for the agent: read+execute on the system roots, the loader, the launcher, the
/// agent binary and the extra exec roots; read-write-execute on the workdir and the extra
/// write roots (no `Refer` out of them: link/rename across roots is refused); read on the
/// extra read roots and `/proc`; the devices. TCP connect only to the egress ports (ABI >= 4,
/// best effort: the namespace already holds nothing else), no TCP bind, signals and abstract
/// UNIX sockets scoped to the domain (ABI >= 6, best effort).
fn landlock(plan: &Plan, ports: &[u16]) -> Result<i32, BoundaryError> {
    let file_rights = AccessFs::from_file(LATEST);
    let rx: BitFlags<AccessFs> = AccessFs::ReadFile | AccessFs::ReadDir | AccessFs::Execute;
    let r: BitFlags<AccessFs> = AccessFs::ReadFile | AccessFs::ReadDir;
    let rwx: BitFlags<AccessFs> = AccessFs::from_all(REQUIRED);
    let rules: Vec<(&PathBuf, BitFlags<AccessFs>)> = std::iter::empty()
        .chain(plan.exec.iter().map(|p| (p, rx)))
        .chain(plan.read.iter().map(|p| (p, r)))
        .chain(std::iter::once((&plan.workdir, rwx)))
        .chain(plan.write.iter().map(|p| (p, rwx)))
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
        .handle_access(AccessFs::from_all(LATEST))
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
    for port in ports {
        rs = rs
            .add_rule(NetPort::new(*port, AccessNet::ConnectTcp))
            .map_err(|e| ll(format!("port {port}: {e}")))?;
    }
    let st = rs.restrict_self().map_err(ll)?;
    check_status(&st.ruleset, st.no_new_privs, st.landlock)
}

/// What the confinement thread hands back: the agent, the ABI, and the listeners it bound in
/// the agent's namespace.
type Started = (std::process::Child, i32, Vec<(TcpListener, EgressTarget)>);

fn confine_and_spawn(
    plan: &Plan,
    b: &AgentBoundary,
    args: &[String],
) -> Result<Started, BoundaryError> {
    nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNET)
        .map_err(|e| BoundaryError::Netns(format!("unshare(CLONE_NEWNET): {e}")))?;
    let mut listeners = Vec::new();
    if !b.egress.is_empty() {
        loopback_up()?;
        for (port, to) in &b.egress {
            // Bound in the agent's namespace; served later from the gate's own namespace.
            let l = TcpListener::bind(("127.0.0.1", *port)).map_err(|e| {
                BoundaryError::Netns(format!("listen on 127.0.0.1:{port} in the namespace: {e}"))
            })?;
            listeners.push((l, to.clone()));
        }
    }
    check_fds()?;
    let ports: Vec<u16> = b.egress.iter().map(|(p, _)| *p).collect();
    let abi = landlock(plan, &ports)?;
    seccomp::install_agent().map_err(BoundaryError::Seccomp)?;
    if !nix::unistd::getuid().is_root() {
        return Err(cfg_err(
            "agent confinement needs the gate started as root (real uid 0) to drop to the \
             agent uid",
        ));
    }
    let mut cmd = Command::new(format!("/proc/self/fd/{}", plan.launcher.as_raw_fd()));
    cmd.arg("exec")
        .arg(b.uid.to_string())
        .arg(b.gid.to_string())
        .arg(&plan.prog)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("HOME", &plan.workdir)
        .env("TMPDIR", &plan.workdir);
    for k in PASS_ENV {
        if let Some(v) = std::env::var_os(k) {
            cmd.env(k, v);
        }
    }
    cmd.envs(b.env.iter().map(|(k, v)| (k, v)))
        .current_dir(&plan.workdir)
        .uid(b.uid)
        .gid(b.gid);
    if b.piped {
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
    }
    let child = cmd
        .spawn()
        .map_err(|e| BoundaryError::Spawn(format!("{}: {e}", plan.prog.display())))?;
    Ok((child, abi, listeners))
}

/// Copies one direction until EOF or error, then half-closes the write side.
fn pump(mut from: impl Read, mut to: impl Write, done: impl FnOnce()) {
    let _ = std::io::copy(&mut from, &mut to);
    let _ = to.flush();
    done();
}

static RELAYED: AtomicUsize = AtomicUsize::new(0);

/// Relays one accepted connection from the agent to `to`; both directions on their own
/// threads. A failed upstream connect closes the agent's connection.
fn relay(agent: TcpStream, to: &EgressTarget) {
    if RELAYED.fetch_add(1, Ordering::SeqCst) >= MAX_RELAYED {
        RELAYED.fetch_sub(1, Ordering::SeqCst);
        let _ = agent.shutdown(Shutdown::Both);
        return;
    }
    let release = || {
        RELAYED.fetch_sub(1, Ordering::SeqCst);
    };
    match to {
        EgressTarget::Tcp(a) => match TcpStream::connect_timeout(a, Duration::from_secs(10)) {
            Ok(up) => {
                let (Ok(a2), Ok(u2)) = (agent.try_clone(), up.try_clone()) else {
                    release();
                    return;
                };
                let _ = std::thread::Builder::new()
                    .name("dos-egress-up".into())
                    .spawn(move || {
                        pump(a2, &u2, || {
                            let _ = u2.shutdown(Shutdown::Write);
                        });
                    });
                let _ = std::thread::Builder::new()
                    .name("dos-egress-down".into())
                    .spawn(move || {
                        pump(up, &agent, || {
                            let _ = agent.shutdown(Shutdown::Both);
                        });
                        release();
                    });
            }
            Err(_) => {
                let _ = agent.shutdown(Shutdown::Both);
                release();
            }
        },
        EgressTarget::Unix(p) => match UnixStream::connect(p) {
            Ok(up) => {
                let (Ok(a2), Ok(u2)) = (agent.try_clone(), up.try_clone()) else {
                    release();
                    return;
                };
                let _ = std::thread::Builder::new()
                    .name("dos-egress-up".into())
                    .spawn(move || {
                        pump(a2, &u2, || {
                            let _ = u2.shutdown(Shutdown::Write);
                        });
                    });
                let _ = std::thread::Builder::new()
                    .name("dos-egress-down".into())
                    .spawn(move || {
                        pump(up, &agent, || {
                            let _ = agent.shutdown(Shutdown::Both);
                        });
                        release();
                    });
            }
            Err(_) => {
                let _ = agent.shutdown(Shutdown::Both);
                release();
            }
        },
    }
}

fn serve(l: TcpListener, to: EgressTarget) {
    let _ = std::thread::Builder::new()
        .name("dos-egress".into())
        .spawn(move || {
            for c in l.incoming() {
                match c {
                    Ok(s) => relay(s, &to),
                    Err(_) => std::thread::sleep(Duration::from_millis(50)),
                }
            }
        });
}

pub(super) fn launch(
    b: &AgentBoundary,
    prog: &Path,
    args: &[String],
) -> Result<AgentRun, BoundaryError> {
    let plan = plan(b, prog)?;
    let _start = SPAWN_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    // The agent's uid must be its own: no process may hold it already.
    let uid = pick_uid_in(b.uid, b.uid)?;
    let launcher = Arc::clone(&plan.launcher);
    let bb = b.clone();
    let argv = args.to_vec();
    let t = std::thread::Builder::new()
        .name("dos-confine-agent".into())
        .spawn(move || confine_and_spawn(&plan, &bb, &argv))
        .map_err(|e| BoundaryError::Spawn(format!("cannot start the confinement thread: {e}")))?;
    let (child, abi, listeners) = t
        .join()
        .map_err(|_| BoundaryError::Spawn("the confinement thread failed".into()))??;
    record_tool(uid, child.id(), b.gid, launcher);
    for (l, to) in listeners {
        serve(l, to);
    }
    let ports: Vec<String> = b
        .egress
        .iter()
        .map(|(p, t)| format!("127.0.0.1:{p} -> {t}"))
        .collect();
    Ok(AgentRun {
        child,
        landlock_abi: abi,
        enforced: format!(
            "Linux: uid {uid} gid {}, own network namespace (egress only {}), Landlock ABI {abi} \
             (fs; TCP connect only to egress ports from ABI 4), seccomp agent allowlist, \
             no_new_privs, cleared environment",
            b.gid,
            if ports.is_empty() {
                "none".to_owned()
            } else {
                ports.join(", ")
            }
        ),
        scratch: None,
    })
}
