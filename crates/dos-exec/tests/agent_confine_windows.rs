//! Agent mode on Windows (design/os-boundary.md, "Agent mode", per-platform table): the agent
//! runs at Low integrity. Pins exactly what that enforces (no write to the gate's files, no
//! termination of a Medium process) with unconfined controls that succeed, and what it does
//! NOT enforce (reading user-readable files; the network: an egress configuration refuses).
//! Runs unprivileged on any Windows host (`cargo test -p dos-exec --test agent_confine_windows`).
#![cfg(windows)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_exec::boundary::{AgentBoundary, BoundaryError, EgressTarget};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

const PROBE: &str = env!("CARGO_BIN_EXE_dos-exec-probe");
/// ERROR_ACCESS_DENIED.
const ACCESS_DENIED: &str = "ERR 5";

struct Gate {
    root: PathBuf,
    home: PathBuf,
    token: PathBuf,
    policy: PathBuf,
    work: PathBuf,
}

impl Drop for Gate {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn s(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

fn gate(name: &str) -> Gate {
    static N: AtomicUsize = AtomicUsize::new(0);
    let root = std::env::temp_dir().join(format!(
        "dos-agentw-{name}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&root);
    let home = root.join("gate-home");
    let work = root.join("work");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&work).unwrap();
    let token = home.join("token");
    let policy = home.join("policy.toml");
    std::fs::write(&token, "TOKEN-SECRET").unwrap();
    std::fs::write(&policy, "[policy]\n").unwrap();
    Gate {
        root,
        home,
        token,
        policy,
        work,
    }
}

fn boundary(g: &Gate) -> AgentBoundary {
    AgentBoundary::new(&g.work, 0, 0)
        .protect(&g.home)
        .piped_stdio()
}

fn confined(g: &Gate, args: &[&str]) -> String {
    let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
    let r = boundary(g)
        .launch(Path::new(PROBE), &args)
        .expect("agent launch");
    eprintln!("enforced: {}", r.enforced);
    let out = r.wait_with_output().unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn control(g: &Gate, args: &[&str]) -> String {
    let out = Command::new(PROBE)
        .args(args)
        .current_dir(&g.work)
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn system32(exe: &str) -> String {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    format!("{root}\\System32\\{exe}")
}

#[test]
fn the_agent_runs_at_low_integrity_and_works_in_its_workdir() {
    let g = gate("il");
    let line = confined(&g, &["exec", &system32("whoami.exe"), "/groups"]);
    assert!(line.contains("Low Mandatory Level"), "{line}");
    let c = control(&g, &["exec", &system32("whoami.exe"), "/groups"]);
    assert!(!c.contains("Low Mandatory Level"), "control: {c}");
    let f = s(&g.work.join("out.txt"));
    assert_eq!(confined(&g, &["write", &f]), "OK");
    assert_eq!(confined(&g, &["read", &f]), "OK");
}

#[test]
fn writing_the_policy_file_fails() {
    let g = gate("policy");
    assert_eq!(confined(&g, &["write", &s(&g.policy)]), ACCESS_DENIED);
    assert_eq!(
        confined(&g, &["write", &s(&g.home.join("new"))]),
        ACCESS_DENIED
    );
    // A child of the agent (cmd.exe) inherits Low.
    let cmd = format!("echo x>> \"{}\"", s(&g.policy));
    let line = confined(&g, &["exec", &system32("cmd.exe"), "/c", &cmd]);
    eprintln!("cmd append: {line}");
    assert_eq!(std::fs::read_to_string(&g.policy).unwrap(), "[policy]\n");
    assert_eq!(control(&g, &["write", &s(&g.home.join("control"))]), "OK");
}

#[test]
fn terminating_a_medium_process_fails() {
    let g = gate("kill");
    let mut victim = Command::new(PROBE).args(["sleep", "60"]).spawn().unwrap();
    let vp = victim.id().to_string();
    let line = confined(&g, &["exec", &system32("taskkill.exe"), "/F", "/PID", &vp]);
    eprintln!("confined taskkill: {line}");
    assert!(
        !line.starts_with("OK 0"),
        "the Low agent killed a Medium process: {line}"
    );
    assert!(victim.try_wait().unwrap().is_none(), "victim died");
    let c = control(&g, &["exec", &system32("taskkill.exe"), "/F", "/PID", &vp]);
    assert!(c.starts_with("OK 0"), "control: {c}");
    let _ = victim.wait();
}

/// Pinned limits: Low integrity does not stop reads of user-readable files, and the network
/// is not confined (an egress configuration is refused rather than silently ignored).
#[test]
fn not_enforced_on_windows_reads_and_network() {
    let g = gate("limits");
    assert_eq!(
        confined(&g, &["read", &s(&g.token)]),
        "OK",
        "if this now fails, update the design's Windows row"
    );
    eprintln!("NOT ENFORCED on Windows: the Low agent read the gate's token file");
    let r = boundary(&g)
        .egress(8788, EgressTarget::parse("127.0.0.1:8788").unwrap())
        .launch(
            Path::new(PROBE),
            &["write".to_owned(), s(&g.work.join("m"))],
        );
    assert!(
        matches!(r, Err(BoundaryError::Unsupported(_))),
        "egress accepted"
    );
    assert!(!g.work.join("m").exists());
}

#[test]
fn configurations_that_cannot_hold_refuse_and_start_nothing() {
    let g = gate("refuse");
    let marker = g.work.join("marker");
    let args = vec!["write".to_owned(), s(&marker)];
    // The workdir inside the protected home, and the home inside the workdir.
    let r = AgentBoundary::new(&g.home, 0, 0)
        .protect(&g.home)
        .launch(Path::new(PROBE), &args);
    assert!(
        matches!(r, Err(BoundaryError::Config(_))),
        "overlap accepted"
    );
    let r = AgentBoundary::new(&g.root, 0, 0)
        .protect(&g.home)
        .launch(Path::new(PROBE), &args);
    assert!(
        matches!(r, Err(BoundaryError::Config(_))),
        "overlap accepted"
    );
    // A protected path that already carries a Low label (a Low agent could write it).
    let low = g.root.join("low-home");
    std::fs::create_dir_all(&low).unwrap();
    let st = Command::new(system32("icacls.exe"))
        .arg(&low)
        .args(["/setintegritylevel", "(OI)(CI)L"])
        .output()
        .unwrap();
    assert!(st.status.success());
    let r = boundary(&g).protect(&low).launch(Path::new(PROBE), &args);
    assert!(
        matches!(r, Err(BoundaryError::Config(_))),
        "Low-labelled protected path accepted"
    );
    // Not an .exe, or a relative path.
    let r = boundary(&g).launch(&g.policy, &args);
    assert!(matches!(r, Err(BoundaryError::Config(_))));
    let r = boundary(&g).launch(Path::new("dos-exec-probe.exe"), &args);
    assert!(matches!(r, Err(BoundaryError::Config(_))));
    assert!(!marker.exists(), "an agent ran");
    // Non-vacuity.
    assert_eq!(confined(&g, &["write", &s(&marker)]), "OK");
}
