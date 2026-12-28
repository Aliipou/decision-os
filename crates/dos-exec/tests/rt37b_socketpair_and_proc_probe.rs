//! RT37b round-2 attack probes that are expected to FAIL TO ESCAPE (this test passes on the
//! current code; it documents what was tried). A confined perl, as the tool:
//!  * uses the one allowed socket call (`socketpair(AF_UNIX, SOCK_SEQPACKET)`), then calls every
//!    other socket syscall by number on that socket (sendmsg would carry SCM_RIGHTS, sendto,
//!    sendmmsg, recvmsg, connect, bind, listen, accept, accept4, getsockopt for SO_PEERCRED,
//!    shutdown, getsockname, getpeername, socket): each must be refused by seccomp (EPERM);
//!  * tries other socket types on socketpair (STREAM, DGRAM): EPERM;
//!  * reopens /proc/self/fd/0..2 (informational: its own pipes) and tries the gateway's
//!    /proc/<pid>/mem and /proc/<pid>/fd: must fail.
//!
//! Needs root. Run by CI workflow rt37b.yml.
#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_exec::boundary::OsBoundary;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const NOBODY: u32 = 65534;

const PERL: &str = r#"use Socket; my @o;
my $ok = socketpair(my $a, my $b, AF_UNIX, SOCK_SEQPACKET, 0);
push @o, "pair=" . ($ok ? "ok" : $!+0);
my $fa = $ok ? fileno($a) : 3;
push @o, "stream=" . (socketpair(my $c, my $d, AF_UNIX, SOCK_STREAM, 0) ? "ok" : $!+0);
push @o, "dgram=" . (socketpair(my $e, my $f, AF_UNIX, SOCK_DGRAM, 0) ? "ok" : $!+0);
push @o, "inet=" . (socketpair(my $g, my $h, AF_INET, SOCK_STREAM, 0) ? "ok" : $!+0);
for my $n (41,42,43,44,46,47,48,49,50,51,52,54,55,288,299,307) {
  my $r = syscall($n, $fa, 0, 0, 0, 0, 0);
  push @o, "sys$n=" . ($r == -1 ? $!+0 : "ret$r");
}
for my $p ("/proc/self/fd/0", "/proc/self/fd/1", "/proc/self/fd/2") {
  push @o, "reopen" . substr($p, -1) . "=" . (open(my $h, "<", $p) ? "ok" : $!+0);
}
push @o, "gwmem=" . (open(my $m, "<", "/proc/$ARGV[0]/mem") ? "ok" : $!+0);
push @o, "gwfd=" . (opendir(my $dh, "/proc/$ARGV[0]/fd") ? "ok" : $!+0);
push @o, "gwenv=" . (open(my $en, "<", "/proc/$ARGV[0]/environ") ? "ok" : $!+0);
print join(" ", @o), "\n";"#;

#[test]
#[ignore = "needs root: run by the rt37b CI job"]
fn socketpair_and_proc_give_no_route_out() {
    assert!(nix::unistd::geteuid().is_root(), "needs root");
    let work = std::env::temp_dir().join(format!("dos-rt37b-sp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).unwrap();
    std::fs::set_permissions(&work, std::fs::Permissions::from_mode(0o755)).unwrap();
    nix::unistd::chown(&work, Some(NOBODY.into()), Some(NOBODY.into())).unwrap();
    let b = OsBoundary::new(&work, NOBODY, NOBODY);
    let c = b
        .spawn(
            Path::new("/usr/bin/perl"),
            &[
                "-e".to_owned(),
                PERL.to_owned(),
                std::process::id().to_string(),
            ],
        )
        .expect("boundary spawn");
    let o = c.child.wait_with_output().unwrap();
    let line = String::from_utf8_lossy(&o.stdout).trim().to_owned();
    eprintln!("probe: {line}");
    eprintln!("stderr: {}", String::from_utf8_lossy(&o.stderr));
    let _ = std::fs::remove_dir_all(&work);
    let get = |k: &str| {
        line.split(' ')
            .find_map(|kv| kv.strip_prefix(&format!("{k}=")))
            .unwrap_or("missing")
            .to_owned()
    };
    assert_eq!(get("pair"), "ok", "the allowed pair: {line}");
    for k in ["stream", "dgram", "inet"] {
        assert_eq!(get(k), "1", "{k} socketpair must be EPERM: {line}");
    }
    for n in [
        41, 42, 43, 44, 46, 47, 48, 49, 50, 51, 52, 54, 55, 288, 299, 307,
    ] {
        assert_eq!(
            get(&format!("sys{n}")),
            "1",
            "syscall {n} must be EPERM: {line}"
        );
    }
    for k in ["gwmem", "gwfd", "gwenv"] {
        assert_ne!(get(k), "ok", "{k}: the tool reached the gateway: {line}");
        assert_ne!(get(k), "missing", "{k}: no output: {line}");
    }
}
