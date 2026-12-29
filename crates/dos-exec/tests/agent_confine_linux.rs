//! Agent mode (design/os-boundary.md, "Agent mode"): the agent process itself runs under the
//! OS boundary. Each attack the owner listed must fail confined and succeed in an unconfined
//! control (non-vacuity): read the gate's token file, open a raw socket or reach the internet
//! directly, gain privileges through a setuid binary, write the policy file, ptrace the gate.
//! The egress test shows the only reachable network endpoint is the gate's relay.
//!
//! Needs root (separate uid, network namespace). Run by the CI job `os-boundary`:
//! `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="sudo -E" cargo test -p dos-exec
//!  --test agent_confine_linux -- --ignored --test-threads=1`.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_exec::boundary::{AgentBoundary, BoundaryError, EgressTarget};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

const PROBE: &str = env!("CARGO_BIN_EXE_dos-exec-probe");
const AGENT: u32 = 61900;
const EPERM: i32 = 1;
const EACCES: i32 = 13;
const ENOSYS: i32 = 38;
const ENETUNREACH: i32 = 101;
const ECONNREFUSED: i32 = 111;
const DENY: &[i32] = &[EACCES, EPERM, ENOSYS];
/// The gate's relay port inside the agent's namespace.
const EGRESS_PORT: u16 = 18788;

struct Gate {
    root: PathBuf,
    home: PathBuf,
    token: PathBuf,
    policy: PathBuf,
    work: PathBuf,
    bin: PathBuf,
    probe: PathBuf,
    suid: PathBuf,
}

impl Drop for Gate {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn mode(p: &Path, m: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
}

fn s(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

fn gate(name: &str) -> Gate {
    assert!(
        nix::unistd::geteuid().is_root(),
        "these tests need root; run them through the os-boundary CI job"
    );
    static N: AtomicUsize = AtomicUsize::new(0);
    let root = std::env::temp_dir().join(format!(
        "dos-agent-{name}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&root);
    let home = root.join("gate-home");
    let work = root.join("work");
    let bin = root.join("bin");
    for d in [&root, &home, &work, &bin] {
        std::fs::create_dir_all(d).unwrap();
        mode(d, 0o755);
    }
    let token = home.join("token");
    let policy = home.join("policy.toml");
    std::fs::write(&token, "TOKEN-SECRET").unwrap();
    std::fs::write(&policy, "[policy]\n").unwrap();
    // DAC alone would allow both attacks (world-readable token, world-writable policy): a
    // refusal shows the boundary stopped them, and the unconfined control succeeds.
    mode(&token, 0o644);
    mode(&policy, 0o666);
    nix::unistd::chown(&work, Some(AGENT.into()), Some(AGENT.into())).unwrap();
    let probe = bin.join("probe");
    std::fs::copy(PROBE, &probe).unwrap();
    mode(&probe, 0o755);
    // A setuid-root copy of the probe: `euid` prints 0 when the setuid bit takes effect.
    let suid = bin.join("suid-probe");
    std::fs::copy(PROBE, &suid).unwrap();
    nix::unistd::chown(&suid, Some(0.into()), Some(0.into())).unwrap();
    mode(&suid, 0o4755);
    Gate {
        root,
        home,
        token,
        policy,
        work,
        bin,
        probe,
        suid,
    }
}

fn boundary(g: &Gate) -> AgentBoundary {
    AgentBoundary::new(&g.work, AGENT, AGENT)
        .allow_exec(&g.bin)
        .protect(&g.home)
        .piped_stdio()
}

fn run(b: &AgentBoundary, g: &Gate, args: &[&str]) -> String {
    let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
    let r = b.launch(&g.probe, &args).expect("agent launch");
    eprintln!("enforced: {}", r.enforced);
    let out = r.wait_with_output().unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn confined(g: &Gate, args: &[&str]) -> String {
    run(&boundary(g), g, args)
}

/// Control: the same probe, unconfined, as the agent's uid (what the agent could do with
/// only a separate account).
fn control_uid(g: &Gate, prog: &Path, args: &[&str]) -> String {
    let out = Command::new(prog)
        .args(args)
        .current_dir(&g.work)
        .uid(AGENT)
        .gid(AGENT)
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// Control as root, for attacks no unprivileged account could do at all.
fn control_root(g: &Gate, args: &[&str]) -> String {
    let out = Command::new(&g.probe)
        .args(args)
        .current_dir(&g.work)
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn errno(line: &str) -> i32 {
    let rest = line
        .strip_prefix("ERR ")
        .unwrap_or_else(|| panic!("expected an OS error, got {line:?}"));
    rest.split_whitespace().next().unwrap().parse().unwrap()
}

fn assert_denied(line: &str, allowed: &[i32]) {
    let e = errno(line);
    assert!(
        allowed.contains(&e),
        "errno {e} not in {allowed:?}: {line:?}"
    );
}

#[test]
#[ignore = "needs root: run by the os-boundary CI job"]
fn allowed_actions_succeed_for_the_confined_agent() {
    let g = gate("allowed");
    let r = boundary(&g)
        .launch(&g.probe, &["ids".to_owned()])
        .expect("agent launch");
    eprintln!("Landlock ABI enforced: {}; {}", r.landlock_abi, r.enforced);
    assert!(r.landlock_abi >= 3);
    let out = r.wait_with_output().unwrap();
    let ids = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    assert!(ids.starts_with("OK uid=61900 gid=61900"), "{ids}");
    let groups = ids.split("groups=").nth(1).unwrap_or("?");
    assert!(groups.is_empty() || groups == "61900", "{ids}");
    let f = s(&g.work.join("out.txt"));
    assert_eq!(confined(&g, &["write", &f]), "OK");
    assert_eq!(confined(&g, &["read", &f]), "OK");
    assert_eq!(confined(&g, &["read", "/etc/hostname"]), "OK");
    // An agent may run a shell and system tools (they stay confined: see the other tests).
    assert_eq!(confined(&g, &["exec", "/bin/sh", "-c", "echo hi"]), "OK hi");
}

#[test]
#[ignore = "needs root: run by the os-boundary CI job"]
fn reading_the_gate_token_file_fails() {
    let g = gate("token");
    assert_denied(&confined(&g, &["read", &s(&g.token)]), DENY);
    // Through a shell too (a descendant inherits the domain).
    let line = confined(&g, &["exec", "/bin/cat", &s(&g.token)]);
    assert!(!line.contains("TOKEN-SECRET"), "{line}");
    assert_eq!(control_uid(&g, &g.probe, &["read", &s(&g.token)]), "OK");
    // The gate's environment does not reach the agent.
    let name = std::env::vars_os()
        .filter_map(|(k, _)| k.into_string().ok())
        .find(|k| {
            !matches!(
                k.as_str(),
                "PATH"
                    | "HOME"
                    | "TMPDIR"
                    | "TERM"
                    | "COLORTERM"
                    | "LANG"
                    | "LC_ALL"
                    | "LC_CTYPE"
                    | "TZ"
            )
        })
        .expect("the test process has an environment");
    assert_eq!(
        confined(&g, &["env", &name]),
        "OK UNSET",
        "gate env {name} leaked"
    );
    assert_eq!(control_root(&g, &["env", &name]), "OK SET");
}

#[test]
#[ignore = "needs root: run by the os-boundary CI job"]
fn raw_socket_and_direct_internet_fail() {
    let g = gate("net");
    assert_denied(&confined(&g, &["raw"]), DENY);
    assert_eq!(control_root(&g, &["raw"]), "OK");
    assert_denied(
        &confined(&g, &["tcp", "1.1.1.1:443"]),
        &[EACCES, EPERM, ENETUNREACH],
    );
    assert_denied(
        &confined(&g, &["tcp", "[2606:4700:4700::1111]:443"]),
        &[EACCES, EPERM, ENETUNREACH, 99],
    );
    assert_eq!(control_uid(&g, &g.probe, &["tcp", "1.1.1.1:443"]), "OK");
    // UDP: the namespace has no route anywhere (without egress its loopback is down too).
    eprintln!("udp bind 127.0.0.1:0: {}", confined(&g, &["udp"]));
}

#[test]
#[ignore = "needs root: run by the os-boundary CI job"]
fn a_setuid_binary_gains_nothing() {
    let g = gate("suid");
    let line = confined(&g, &["exec", &s(&g.suid), "euid"]);
    assert_eq!(
        line, "OK OK euid=61900",
        "setuid took effect under the boundary"
    );
    // Control: the same uid, unconfined, becomes root through the setuid bit.
    assert_eq!(control_uid(&g, &g.suid, &["euid"]), "OK euid=0");
}

#[test]
#[ignore = "needs root: run by the os-boundary CI job"]
fn writing_the_policy_file_fails() {
    let g = gate("policy");
    assert_denied(&confined(&g, &["write", &s(&g.policy)]), DENY);
    assert_denied(&confined(&g, &["truncate", &s(&g.policy)]), DENY);
    assert_denied(&confined(&g, &["write", &s(&g.home.join("new"))]), DENY);
    assert_denied(
        &confined(&g, &["rename", &s(&g.policy), &s(&g.work.join("p"))]),
        &[EACCES, EPERM, 18],
    );
    let line = confined(
        &g,
        &[
            "exec",
            "/bin/sh",
            "-c",
            &format!("echo x >> {}", s(&g.policy)),
        ],
    );
    eprintln!("shell append: {line}");
    assert_eq!(std::fs::read_to_string(&g.policy).unwrap(), "[policy]\n");
    assert_eq!(control_uid(&g, &g.probe, &["write", &s(&g.policy)]), "OK");
}

#[test]
#[ignore = "needs root: run by the os-boundary CI job"]
fn ptrace_of_the_gate_fails() {
    let g = gate("ptrace");
    let me = std::process::id().to_string();
    assert_denied(&confined(&g, &["ptrace", &me]), DENY);
    assert_denied(&confined(&g, &["open", &format!("/proc/{me}/mem")]), DENY);
    assert_denied(
        &confined(&g, &["open", &format!("/proc/{me}/environ")]),
        DENY,
    );
    let mut victim = Command::new("sleep").arg("30").spawn().unwrap();
    let vp = victim.id().to_string();
    assert_denied(&confined(&g, &["ptrace", &vp]), DENY);
    assert_eq!(control_root(&g, &["ptrace", &vp]), "OK");
    let _ = victim.kill();
    let _ = victim.wait();
}

/// The only network endpoint the agent reaches is the gate's relay: its port inside the
/// namespace reaches the gate's upstream; the upstream's own address, another host listener
/// and every UNIX socket are unreachable.
#[test]
#[ignore = "needs root: run by the os-boundary CI job"]
fn egress_reaches_only_the_gate() {
    let g = gate("egress");
    let up = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let up_addr = up.local_addr().unwrap();
    std::thread::spawn(move || {
        for c in up.incoming().flatten() {
            let mut w = c.try_clone().unwrap();
            let mut line = String::new();
            let _ = BufReader::new(c).read_line(&mut line);
            let _ = w.write_all(b"pong\n");
        }
    });
    let b = boundary(&g).egress(EGRESS_PORT, EgressTarget::Tcp(up_addr));
    let relay = format!("127.0.0.1:{EGRESS_PORT}");
    assert_eq!(run(&b, &g, &["tcpecho", &relay]), "OK pong");
    let direct = up_addr.to_string();
    assert_denied(
        &run(&b, &g, &["tcp", &direct]),
        &[EACCES, EPERM, ECONNREFUSED],
    );
    assert_eq!(control_uid(&g, &g.probe, &["tcp", &direct]), "OK");
    // A pathname UNIX socket the agent's uid could connect to by DAC.
    let sock_dir = g.root.join("sock");
    std::fs::create_dir_all(&sock_dir).unwrap();
    mode(&sock_dir, 0o777);
    let sock = sock_dir.join("gate.sock");
    let _l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    mode(&sock, 0o777);
    assert_denied(&run(&b, &g, &["unixconnect", &s(&sock)]), DENY);
    assert_eq!(control_uid(&g, &g.probe, &["unixconnect", &s(&sock)]), "OK");
    // Abstract names: no AF_UNIX socket at all.
    assert_denied(&run(&b, &g, &["abstract", "dos-anything"]), DENY);
}

#[test]
#[ignore = "needs root: run by the os-boundary CI job"]
fn configurations_that_cannot_hold_refuse_and_start_nothing() {
    let g = gate("refuse");
    let marker = s(&g.work.join("marker"));
    let args = vec!["write".to_owned(), marker.clone()];
    let cases: Vec<(&str, AgentBoundary)> = vec![
        (
            "uid 0",
            AgentBoundary::new(&g.work, 0, AGENT).allow_exec(&g.bin),
        ),
        (
            "gid 0",
            AgentBoundary::new(&g.work, AGENT, 0).allow_exec(&g.bin),
        ),
        ("protected workdir", boundary(&g).protect(&g.work)),
        (
            "protected exec root",
            boundary(&g).protect(g.bin.join("probe")),
        ),
        (
            "egress port twice",
            boundary(&g)
                .egress(1, EgressTarget::parse("127.0.0.1:1").unwrap())
                .egress(1, EgressTarget::parse("127.0.0.1:2").unwrap()),
        ),
    ];
    for (what, b) in cases {
        match b.launch(&g.probe, &args) {
            Err(BoundaryError::Config(m)) => eprintln!("{what}: refused: {m}"),
            Err(e) => panic!("{what}: wrong refusal: {e}"),
            Ok(_) => panic!("{what}: started"),
        }
        assert!(!Path::new(&marker).exists(), "{what}: an agent ran");
    }
    // A busy agent uid (another process holds it) refuses: the agent's uid is its own.
    let mut holder = Command::new(&g.probe)
        .args(["sleep", "20"])
        .uid(AGENT)
        .gid(AGENT)
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(200));
    let r = boundary(&g).launch(&g.probe, &args);
    let _ = holder.kill();
    let _ = holder.wait();
    assert!(
        matches!(r, Err(BoundaryError::Config(_))),
        "busy uid not refused"
    );
    assert!(!Path::new(&marker).exists());
    // Non-vacuity: the same launch with nothing wrong runs.
    assert_eq!(confined(&g, &["write", &marker]), "OK");
}
