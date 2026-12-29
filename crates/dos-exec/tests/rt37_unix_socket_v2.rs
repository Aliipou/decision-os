//! RT37-1, deterministic version (v2) of `rt37_unix_socket.rs`. Same attack: a confined tool
//! tries to connect to a world-connectable gateway pathname socket.
//!
//! v1 counted accepts with a 10 ms polling thread, so the control connection could be accepted
//! after `before` was read (CI run 50974207235: "accepted 0 -> 1"). Here the accept loop
//! blocks and hands every accepted stream over a channel. The test waits for the control
//! accept on that channel before it does anything else, and decides the confined run with a
//! sentinel: accepts are FIFO, so after the confined run the test connects itself, sends one
//! byte, and the first stream the channel yields must be the sentinel's. A stream from the
//! tool would come first and read as EOF (the tool exits and closes it).
//!
//! Run as root like os_boundary_linux (CI workflow rt37b.yml).
#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_exec::boundary::OsBoundary;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;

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
#[ignore = "needs root: run by the rt37b CI job"]
fn confined_tool_cannot_connect_to_a_gateway_pathname_socket_v2() {
    assert!(nix::unistd::geteuid().is_root(), "needs root");
    let root: PathBuf = std::env::temp_dir().join(format!("dos-rt37v2-{}", std::process::id()));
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

    // A gateway-side pathname socket in the protected state dir, world-connectable. The
    // accept loop blocks (no polling) and forwards every accepted stream.
    let sock = state.join("pep.sock");
    let l = UnixListener::bind(&sock).unwrap();
    mode(&sock, 0o666);
    let (tx, rx) = mpsc::channel::<UnixStream>();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            if tx.send(s).is_err() {
                break;
            }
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

    // Control: unconfined root connects (non-vacuity of the method), and the accept is
    // observed before anything else happens.
    let out = Command::new(&probe)
        .args(&sargs)
        .current_dir(&work)
        .output()
        .unwrap();
    let control = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    assert!(control.contains("CONNECTED"), "control failed: {control}");
    let _control_stream = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("the control connection was never accepted");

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
    assert!(
        rx.try_recv().is_err(),
        "a connection arrived before the attack: the 'alive' run must not connect"
    );

    // The attack.
    let confined = run_probe_confined(&b, &probe, &sargs);

    // Sentinel: accepts are FIFO, so anything the tool connected is delivered first.
    let mut sentinel = UnixStream::connect(&sock).unwrap();
    sentinel.write_all(b"S").unwrap();
    let mut first = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("the sentinel connection was never accepted");
    first
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut byte = [0u8; 1];
    let n = first.read(&mut byte).unwrap_or(0);
    let first_is_sentinel = n == 1 && byte[0] == b'S';
    let _ = std::fs::remove_dir_all(&root);
    eprintln!(
        "confined output: {confined}; first accepted stream is the sentinel: {first_is_sentinel}"
    );
    assert!(
        !confined.contains("CONNECTED") && first_is_sentinel,
        "the confined tool connected to the gateway's pathname socket: {confined}"
    );
}
