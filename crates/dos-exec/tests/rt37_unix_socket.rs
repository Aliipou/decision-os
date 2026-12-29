//! RT37-1: the boundary lets a confined tool connect to a pathname AF_UNIX socket of the
//! gateway's world. seccomp allows `socket(AF_UNIX)` + `connect`, a new network namespace does
//! not scope pathname sockets (only abstract ones), and Landlock cannot refuse `connect` to a
//! pathname socket before ABI 9 (CI kernel: ABI 8). Only DAC is left, so any world-connectable
//! socket (a gateway socket created 0666, /run/dbus/system_bus_socket, X11, ...) is reachable.
//! design/os-boundary.md claims "There is no TCP or socket exit".
//!
//! Run as root like os_boundary_linux (CI workflow rt37.yml).
#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_exec::boundary::OsBoundary;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const PROBE: &str = env!("CARGO_BIN_EXE_dos-exec-probe");
const NOBODY: u32 = 65534;

fn mode(p: &Path, m: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
}

const PERL: &str = r#"use Socket; socket(S,PF_UNIX,SOCK_STREAM,0) or do { print "FAIL socket $!"; exit }; if (connect(S,sockaddr_un($ARGV[0]))) { print "CONNECTED" } else { print "FAIL connect $!" }"#;

fn run_probe_confined(b: &OsBoundary, probe: &Path, args: &[String]) -> String {
    let c = b.spawn(probe, args).expect("boundary spawn");
    let out = c.child.wait_with_output().unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

#[test]
#[ignore = "needs root: run by the rt37 CI job"]
fn confined_tool_cannot_connect_to_a_gateway_pathname_socket() {
    assert!(nix::unistd::geteuid().is_root(), "needs root");
    let root: PathBuf = std::env::temp_dir().join(format!("dos-rt37-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let (state, work, bin) = (root.join("state"), root.join("work"), root.join("bin"));
    for d in [&root, &state, &work, &bin] {
        std::fs::create_dir_all(d).unwrap();
        mode(d, 0o755);
    }
    nix::unistd::chown(&work, Some(NOBODY.into()), Some(NOBODY.into())).unwrap();
    let probe = bin.join("probe");
    std::fs::copy(PROBE, &probe).unwrap();
    mode(&probe, 0o755);

    // A gateway-side pathname socket in the protected state dir, world-connectable.
    let sock = state.join("pep.sock");
    let l = UnixListener::bind(&sock).unwrap();
    mode(&sock, 0o666);
    l.set_nonblocking(true).unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let (a2, s2) = (accepted.clone(), stop.clone());
    let t = std::thread::spawn(move || {
        while !s2.load(Ordering::SeqCst) {
            if l.accept().is_ok() {
                a2.fetch_add(1, Ordering::SeqCst);
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    });

    let ld = "/lib64/ld-linux-x86-64.so.2";
    let sargs = vec![
        "exec".to_owned(),
        ld.to_owned(),
        "/usr/bin/perl".to_owned(),
        "-e".to_owned(),
        PERL.to_owned(),
        sock.to_string_lossy().into_owned(),
    ];

    // Control: unconfined root connects (non-vacuity of the method).
    let out = Command::new(&probe)
        .args(&sargs)
        .current_dir(&work)
        .output()
        .unwrap();
    let control = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    assert!(control.contains("CONNECTED"), "control failed: {control}");

    // Sanity: the same method under the boundary runs perl at all.
    let b = OsBoundary::new(&work, NOBODY, NOBODY).protect(&state);
    let alive = run_probe_confined(
        &b,
        &probe,
        &[
            "exec".into(),
            ld.into(),
            "/usr/bin/perl".into(),
            "-e".into(),
            "print 'alive'".into(),
        ],
    );
    assert!(
        alive.contains("alive"),
        "perl does not run confined: {alive}"
    );

    let before = accepted.load(Ordering::SeqCst);
    let confined = run_probe_confined(&b, &probe, &sargs);
    std::thread::sleep(std::time::Duration::from_millis(300));
    let after = accepted.load(Ordering::SeqCst);
    stop.store(true, Ordering::SeqCst);
    let _ = t.join();
    let _ = std::fs::remove_dir_all(&root);
    eprintln!("confined output: {confined}; accepted {before} -> {after}");
    assert!(
        !confined.contains("CONNECTED") && after == before,
        "the confined tool connected to the gateway's pathname socket: {confined}"
    );
}
