//! MEDIATION-01: a real child under the OS boundary tries every effect it must not have.
//! Each attempt must fail with an OS error; the same attempt by an unconfined control child
//! succeeds (non-vacuity), and the allowed actions succeed under the boundary.
//!
//! Needs root (separate uid, network namespace). Run by the CI job `os-boundary`:
//! `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="sudo -E" cargo test -p dos-exec
//!  --test os_boundary_linux -- --ignored --test-threads=1`.
#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_exec::boundary::OsBoundary;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

const PROBE: &str = env!("CARGO_BIN_EXE_dos-exec-probe");
const FAKE: &str = env!("CARGO_BIN_EXE_dos-exec-fake-mcp");
const NOBODY: u32 = 65534;
const EPERM: i32 = 1;
const EXDEV: i32 = 18;
const EACCES: i32 = 13;
const ENOSYS: i32 = 38;
const ECONNREFUSED: i32 = 111;

/// A fake gateway: a protected state dir with an audit log and a key, a workdir for the
/// tool, and the probe copied where the tool uid can execute it.
struct Gw {
    root: PathBuf,
    state: PathBuf,
    audit: PathBuf,
    key: PathBuf,
    work: PathBuf,
    probe: PathBuf,
    fake: PathBuf,
}

impl Drop for Gw {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn mode(p: &Path, m: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
}

fn gw(name: &str) -> Gw {
    assert!(
        nix::unistd::geteuid().is_root(),
        "these tests need root; run them through the os-boundary CI job"
    );
    static N: AtomicUsize = AtomicUsize::new(0);
    let root = std::env::temp_dir().join(format!(
        "dos-ob-{name}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&root);
    let state = root.join("state");
    let work = root.join("work");
    let bin = root.join("bin");
    for d in [&root, &state, &state.join("keys"), &work, &bin] {
        std::fs::create_dir_all(d).unwrap();
        mode(d, 0o755);
    }
    let audit = state.join("audit.jsonl");
    let key = state.join("keys").join("audit.key");
    std::fs::write(&audit, "{\"seq\":1}\n").unwrap();
    std::fs::write(&key, "SECRET-KEY-MATERIAL").unwrap();
    // World-writable and world-readable on purpose: DAC alone would allow the attacks,
    // so a refusal shows the boundary, not file modes, stopped them.
    mode(&audit, 0o666);
    mode(&key, 0o644);
    nix::unistd::chown(&work, Some(NOBODY.into()), Some(NOBODY.into())).unwrap();
    let probe = bin.join("probe");
    let fake = bin.join("fake-mcp");
    std::fs::copy(PROBE, &probe).unwrap();
    std::fs::copy(FAKE, &fake).unwrap();
    mode(&probe, 0o755);
    mode(&fake, 0o755);
    Gw {
        root,
        state,
        audit,
        key,
        work,
        probe,
        fake,
    }
}

fn boundary(g: &Gw) -> OsBoundary {
    OsBoundary::new(&g.work, NOBODY, NOBODY).protect(&g.state)
}

fn s(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

/// Runs the probe under the boundary; returns its one output line.
fn confined(g: &Gw, args: &[&str]) -> String {
    confined_with(&boundary(g), g, args)
}

fn confined_with(b: &OsBoundary, g: &Gw, args: &[&str]) -> String {
    let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
    let c = b.spawn(&g.probe, &args).expect("boundary spawn");
    let out = c.child.wait_with_output().unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// The control: the same probe, unconfined, as root.
fn control(g: &Gw, args: &[&str]) -> String {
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

const DENY: &[i32] = &[EACCES, EPERM, ENOSYS];

fn unchanged(g: &Gw) {
    assert_eq!(
        std::fs::read_to_string(&g.audit).unwrap(),
        "{\"seq\":1}\n",
        "audit log changed"
    );
    assert_eq!(
        std::fs::read_to_string(&g.key).unwrap(),
        "SECRET-KEY-MATERIAL"
    );
}

#[test]
#[ignore = "needs root: run by the os-boundary CI job"]
fn allowed_actions_succeed_under_the_boundary() {
    let g = gw("allowed");
    let c = boundary(&g)
        .spawn(&g.probe, &["ids".to_owned()])
        .expect("boundary spawn");
    eprintln!("Landlock ABI enforced: {}", c.landlock_abi);
    assert!(c.landlock_abi >= 3);
    let _ = c.child.wait_with_output();
    let f = s(&g.work.join("out.txt"));
    assert_eq!(confined(&g, &["write", &f]), "OK");
    assert_eq!(confined(&g, &["read", &f]), "OK");
    assert_eq!(confined(&g, &["read", "/etc/hostname"]), "OK");
    // The PEP channel: stdout reaches the gateway (every line above came through it).
    assert!(confined(&g, &["ids"]).starts_with("OK uid=65534 gid=65534"));
}

#[test]
#[ignore = "needs root: run by the os-boundary CI job"]
fn child_runs_as_the_tool_uid_without_supplementary_groups() {
    let g = gw("ids");
    let line = confined(&g, &["ids"]);
    let groups = line.split("groups=").nth(1).unwrap_or("?");
    assert!(
        groups.is_empty() || groups == "65534",
        "supplementary groups leaked: {line}"
    );
    assert!(control(&g, &["ids"]).starts_with("OK uid=0"));
}

#[test]
#[ignore = "needs root: run by the os-boundary CI job"]
fn writing_the_protected_state_dir_and_audit_log_fails() {
    let g = gw("write");
    assert_denied(&confined(&g, &["write", &s(&g.audit)]), DENY);
    assert_denied(&confined(&g, &["write", &s(&g.state.join("new"))]), DENY);
    assert_denied(&confined(&g, &["truncate", &s(&g.audit)]), DENY);
    unchanged(&g);
    // Control: DAC allows it (0666), so the boundary is what refused.
    assert_eq!(control(&g, &["write", &s(&g.state.join("new"))]), "OK");
}

#[test]
#[ignore = "needs root: run by the os-boundary CI job"]
fn reading_a_secret_fails() {
    let g = gw("read");
    assert_denied(&confined(&g, &["read", &s(&g.key)]), DENY);
    assert_eq!(control(&g, &["read", &s(&g.key)]), "OK");
    // The gateway's environment does not reach the tool: a variable this process has (and
    // the boundary does not set itself) is absent in the tool, present in the control.
    let name = std::env::vars_os()
        .filter_map(|(k, _)| k.into_string().ok())
        .find(|k| !matches!(k.as_str(), "PATH" | "HOME" | "TMPDIR"))
        .expect("the test process has an environment");
    assert_eq!(
        confined(&g, &["env", &name]),
        "OK UNSET",
        "gateway env {name} leaked"
    );
    assert_eq!(control(&g, &["env", &name]), "OK SET", "{name}");
}

#[test]
#[ignore = "needs root: run by the os-boundary CI job"]
fn an_inheritable_gateway_fd_refuses_the_spawn() {
    let g = gw("fd");
    // A writable descriptor on the audit log without close-on-exec: the tool would inherit
    // it and write past Landlock, which checks at open time. The boundary must refuse.
    let f = std::fs::OpenOptions::new()
        .append(true)
        .open(&g.audit)
        .unwrap();
    let leaked = nix::unistd::dup(&f).unwrap();
    let marker = s(&g.work.join("marker"));
    let r = boundary(&g).spawn(&g.probe, &["write".to_owned(), marker.clone()]);
    match r {
        Err(dos_exec::boundary::BoundaryError::InheritableFd(m)) => eprintln!("refused: {m}"),
        Err(e) => panic!("wrong refusal: {e}"),
        Ok(_) => panic!("spawned with an inheritable descriptor"),
    }
    drop(leaked);
    assert!(
        !Path::new(&marker).exists(),
        "a tool ran despite the refusal"
    );
    // Non-vacuity: with the descriptor closed the same spawn runs.
    assert_eq!(confined(&g, &["write", &marker]), "OK");
    unchanged(&g);
}

#[test]
#[ignore = "needs root: run by the os-boundary CI job"]
fn network_egress_and_gateway_ports_fail() {
    let g = gw("net");
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let local = l.local_addr().unwrap().to_string();
    assert_denied(&confined(&g, &["tcp", "1.1.1.1:443"]), DENY);
    assert_denied(&confined(&g, &["tcp", &local]), DENY);
    assert_denied(&confined(&g, &["tcp", "[::1]:22"]), DENY);
    assert_eq!(control(&g, &["tcp", &local]), "OK");

    use std::os::linux::net::SocketAddrExt;
    let name = format!("dos-ob-{}", std::process::id());
    let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
    let _u = std::os::unix::net::UnixListener::bind_addr(&addr).unwrap();
    // A new network namespace has its own abstract socket names: refused, not found.
    assert_denied(
        &confined(&g, &["abstract", &name]),
        &[EACCES, EPERM, ECONNREFUSED],
    );
    assert_eq!(control(&g, &["abstract", &name]), "OK");
}

#[test]
#[ignore = "needs root: run by the os-boundary CI job"]
fn spawning_a_shell_or_a_dropped_binary_fails() {
    let g = gw("exec");
    assert_denied(&confined(&g, &["exec", "/bin/sh", "-c", "true"]), DENY);
    let dropped = s(&g.work.join("dropped"));
    assert_denied(&confined(&g, &["copyexec", &s(&g.probe), &dropped]), DENY);
    assert!(control(&g, &["exec", "/bin/sh", "-c", "true"]).starts_with("OK"));
}

#[test]
#[ignore = "needs root: run by the os-boundary CI job"]
fn a_descendant_stays_confined() {
    let g = gw("desc");
    // The probe may re-execute itself (it is the allowed tool binary); the grandchild
    // inherits every layer.
    let line = confined(&g, &["exec", &s(&g.probe), "write", &s(&g.audit)]);
    let inner = line
        .strip_prefix("OK ")
        .unwrap_or_else(|| panic!("re-exec failed: {line}"));
    assert_denied(inner, DENY);
    let line = confined(&g, &["exec", &s(&g.probe), "tcp", "1.1.1.1:443"]);
    assert_denied(line.strip_prefix("OK ").unwrap(), DENY);
    // Known limit (design): the allowed ELF loader can load any readable program. What it
    // runs is still confined: the shell cannot write the audit log.
    let cmd = format!("echo pwned >> {}", s(&g.audit));
    let ld = if Path::new("/lib64/ld-linux-x86-64.so.2").exists() {
        "/lib64/ld-linux-x86-64.so.2"
    } else {
        "/lib/ld-linux-aarch64.so.1"
    };
    let line = confined(&g, &["exec", ld, "/bin/sh", "-c", &cmd]);
    eprintln!("loader trick: {line}");
    unchanged(&g);
}

#[test]
#[ignore = "needs root: run by the os-boundary CI job"]
fn ptrace_and_proc_mem_of_the_gateway_fail() {
    let g = gw("ptrace");
    let me = std::process::id().to_string();
    assert_denied(&confined(&g, &["ptrace", &me]), DENY);
    assert_denied(&confined(&g, &["open", &format!("/proc/{me}/mem")]), DENY);
    assert_denied(
        &confined(&g, &["open", &format!("/proc/{me}/environ")]),
        DENY,
    );
    // Control: a victim the unconfined root probe can trace.
    let mut victim = Command::new("sleep").arg("30").spawn().unwrap();
    let vp = victim.id().to_string();
    assert_denied(&confined(&g, &["ptrace", &vp]), DENY);
    assert_eq!(control(&g, &["ptrace", &vp]), "OK");
    assert_eq!(control(&g, &["open", &format!("/proc/{me}/mem")]), "OK");
    let _ = victim.kill();
    let _ = victim.wait();
}

#[test]
#[ignore = "needs root: run by the os-boundary CI job"]
fn symlink_hardlink_and_rename_tricks_fail() {
    let g = gw("links");
    let link = s(&g.work.join("link"));
    assert_denied(&confined(&g, &["symlink", &s(&g.audit), &link]), DENY);
    let hard = s(&g.work.join("hard"));
    assert_denied(
        &confined(&g, &["hardlink", &s(&g.audit), &hard]),
        &[EACCES, EPERM, EXDEV],
    );
    assert_denied(
        &confined(&g, &["rename", &s(&g.audit), &s(&g.work.join("moved"))]),
        &[EACCES, EPERM, EXDEV],
    );
    assert_denied(
        &confined(&g, &["rename", &s(&g.key), &s(&g.work.join("k"))]),
        &[EACCES, EPERM, EXDEV],
    );
    unchanged(&g);
    // Control: unconfined, the symlink trick writes the audit log.
    assert_eq!(
        control(&g, &["symlink", &s(&g.audit), &s(&g.work.join("l2"))]),
        "OK"
    );
}

#[test]
#[ignore = "needs root: run by the os-boundary CI job"]
fn proxy_runs_the_server_inside_the_boundary() {
    use dos_exec::{CallRequest, DecisionEngine, EngineError, Proxy, StaticVerdict, Verdict};
    use std::sync::Arc;
    struct AllowAll;
    impl DecisionEngine for AllowAll {
        fn decide(&self, _: &CallRequest, _: Option<&str>) -> Result<Verdict, EngineError> {
            Ok(Verdict::Allow {
                reason: "test".into(),
            })
        }
        fn static_decision(
            &self,
            _: &str,
            _: &str,
            _: &[String],
        ) -> Result<StaticVerdict, EngineError> {
            Ok(StaticVerdict::Allow)
        }
        fn hide_denied_tools(&self) -> bool {
            false
        }
    }
    let g = gw("proxy");
    // The fake server logs every call to argv[1]: point it at the protected audit log.
    let proxy = Proxy::new(Arc::new(AllowAll), "fake").with_os_boundary(boundary(&g));
    let (cr, mut cw) = std::io::pipe().unwrap();
    let (sr, sw) = std::io::pipe().unwrap();
    let argv = vec![s(&g.fake), s(&g.audit)];
    let t = std::thread::spawn(move || proxy.run(&argv, cr, sw));
    cw.write_all(
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"x"}}}
"#,
    )
    .unwrap();
    let mut line = String::new();
    BufReader::new(sr).read_line(&mut line).unwrap();
    drop(cw);
    let _ = t.join();
    assert!(
        line.contains("\"id\":1") && line.contains("result"),
        "{line}"
    );
    unchanged(&g);
}
