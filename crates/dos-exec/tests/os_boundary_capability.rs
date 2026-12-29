//! RT37-1 fix (design/os-boundary.md, "Capability channel"): a confined tool holds no ambient
//! authority. It cannot create a socket of any family (so no pathname, abstract or network
//! endpoint is reachable), it inherits no descriptor but the PEP channel (fds 0, 1, 2), it
//! cannot watch files (inotify, fanotify), and concurrent tools run as distinct uids from a
//! configured range, so they cannot signal each other.
//!
//! Needs root. Run by the CI job `os-boundary` with `--ignored --test-threads=1`.
#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_exec::boundary::{BoundaryError, Confined, OsBoundary};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

const PROBE: &str = env!("CARGO_BIN_EXE_dos-exec-probe");
const NOBODY: u32 = 65534;
const EPERM: i32 = 1;

struct Gw {
    root: PathBuf,
    state: PathBuf,
    work: PathBuf,
    probe: PathBuf,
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
    assert!(nix::unistd::geteuid().is_root(), "needs root");
    static N: AtomicUsize = AtomicUsize::new(0);
    let root = std::env::temp_dir().join(format!(
        "dos-cap-{name}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&root);
    let (state, work, bin) = (root.join("state"), root.join("work"), root.join("bin"));
    for d in [&root, &state, &work, &bin] {
        std::fs::create_dir_all(d).unwrap();
        mode(d, 0o755);
    }
    mode(&work, 0o777);
    let probe = bin.join("probe");
    std::fs::copy(PROBE, &probe).unwrap();
    mode(&probe, 0o755);
    Gw {
        root,
        state,
        work,
        probe,
    }
}

fn s(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

fn args(a: &[&str]) -> Vec<String> {
    a.iter().map(|x| (*x).to_owned()).collect()
}

fn boundary(g: &Gw) -> OsBoundary {
    OsBoundary::new(&g.work, NOBODY, NOBODY).protect(&g.state)
}

fn out(c: Confined) -> String {
    let o = c.child.wait_with_output().unwrap();
    String::from_utf8_lossy(&o.stdout).trim().to_owned()
}

fn confined(b: &OsBoundary, g: &Gw, a: &[&str]) -> String {
    out(b.spawn(&g.probe, &args(a)).expect("boundary spawn"))
}

fn control(g: &Gw, a: &[&str]) -> String {
    let o = Command::new(&g.probe)
        .args(a)
        .current_dir(&g.work)
        .output()
        .unwrap();
    String::from_utf8_lossy(&o.stdout).trim().to_owned()
}

fn assert_eperm(line: &str) {
    assert!(
        line.starts_with(&format!("ERR {EPERM}")),
        "expected EPERM from seccomp, got {line:?}"
    );
}

#[test]
#[ignore = "needs root: run by the os-boundary CI job"]
fn the_tool_cannot_create_any_socket() {
    let g = gw("sock");
    let b = boundary(&g);
    let sock = g.state.join("gw.sock");
    let _l = UnixListener::bind(&sock).unwrap();
    mode(&sock, 0o666);
    let (sockp, bindp) = (s(&sock), s(&g.work.join("own.sock")));
    let attacks: [&[&str]; 5] = [
        &["unixconnect", &sockp],
        &["unixbind", &bindp],
        &["unixpair"],
        &["udp"],
        &["tcp", "1.1.1.1:443"],
    ];
    for a in attacks {
        let line = confined(&b, &g, a);
        eprintln!("confined {a:?}: {line}");
        assert_eperm(&line);
    }
    // Controls: unconfined, every one of these works (non-vacuity).
    assert_eq!(control(&g, &["unixconnect", &sockp]), "OK");
    assert_eq!(control(&g, &["unixpair"]), "OK");
    assert_eq!(control(&g, &["udp"]), "OK");
    assert_eq!(control(&g, &["unixbind", &s(&g.work.join("c.sock"))]), "OK");
}

#[test]
#[ignore = "needs root: run by the os-boundary CI job"]
fn the_only_inherited_descriptors_are_the_pep_channel() {
    let g = gw("fds");
    let c = boundary(&g)
        .spawn(&g.probe, &args(&["sleep", "3"]))
        .expect("boundary spawn");
    let pid = c.child.id();
    // Between fork and execve the child still holds std's close-on-exec error pipe: look
    // only once the probe image runs (its cmdline is the probe's argv).
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while !std::fs::read(format!("/proc/{pid}/cmdline"))
        .unwrap_or_default()
        .windows(5)
        .any(|w| w == b"sleep")
    {
        assert!(std::time::Instant::now() < deadline, "the probe never ran");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    std::thread::sleep(std::time::Duration::from_millis(100));
    let mut fds: Vec<(u32, String)> = std::fs::read_dir(format!("/proc/{pid}/fd"))
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            let n: u32 = e.file_name().to_str().unwrap().parse().unwrap();
            (
                n,
                std::fs::read_link(e.path())
                    .map_or_else(|err| format!("<{err}>"), |t| t.display().to_string()),
            )
        })
        .collect();
    fds.sort();
    eprintln!("tool fds: {fds:?}");
    let _ = out(c);
    let nums: Vec<u32> = fds.iter().map(|f| f.0).collect();
    assert_eq!(nums, vec![0, 1, 2], "unexpected descriptors: {fds:?}");
    for (n, t) in &fds {
        assert!(t.starts_with("pipe:["), "fd {n} is not a PEP pipe: {t}");
    }
}

#[test]
#[ignore = "needs root: run by the os-boundary CI job"]
fn inotify_and_fanotify_are_refused() {
    let g = gw("watch");
    let b = boundary(&g);
    assert_eperm(&confined(&b, &g, &["inotify"]));
    assert_eperm(&confined(&b, &g, &["fanotify"]));
    assert_eq!(control(&g, &["inotify"]), "OK");
    assert_eq!(control(&g, &["fanotify"]), "OK");
}

#[test]
#[ignore = "needs root: run by the os-boundary CI job"]
fn concurrent_tools_get_distinct_uids_and_cannot_signal_each_other() {
    let g = gw("uids");
    let b = boundary(&g).uid_range(61001, 61002);
    let mut a = b.spawn(&g.probe, &args(&["sleep", "20"])).expect("tool A");
    let mut c = b.spawn(&g.probe, &args(&["sleep", "20"])).expect("tool B");
    eprintln!("uids: A {} B {}", a.uid, c.uid);
    assert_ne!(a.uid, c.uid, "two concurrent tools share a uid");
    for u in [a.uid, c.uid] {
        assert!((61001..=61002).contains(&u), "uid {u} outside the range");
    }
    // The range is exhausted while both run: refuse, do not share.
    match b.spawn(&g.probe, &args(&["ids"])) {
        Err(BoundaryError::Config(m)) => eprintln!("third tool refused: {m}"),
        Err(e) => panic!("wrong refusal: {e}"),
        Ok(x) => panic!("a third concurrent tool got uid {}", x.uid),
    }
    let _ = c.child.kill();
    let _ = c.child.wait();
    drop(c);
    // B's uid is free again; the new tool (another uid than A) cannot signal A.
    let victim = a.child.id().to_string();
    let k = b
        .spawn(&g.probe, &args(&["kill", &victim]))
        .expect("tool C");
    assert_ne!(k.uid, a.uid);
    let line = out(k);
    eprintln!("kill A from another tool: {line}");
    assert_eperm(&line);
    assert!(a.child.try_wait().unwrap().is_none(), "tool A was killed");
    // Control: the same signal, unconfined, kills A.
    assert_eq!(control(&g, &["kill", &victim]), "OK");
    let st = a.child.wait().unwrap();
    assert!(!st.success());
}
