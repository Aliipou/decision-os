//! RT37 round 2: the tool's gid must differ from the gateway's real and effective gid, and a
//! uid range must not contain uid 0 or the gateway's uids, nor be empty. Each refuses before
//! any setup (`Config`), and no tool runs. Unprivileged, in the normal matrix and the
//! os-boundary job.
#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_exec::boundary::{BoundaryError, OsBoundary};
use std::path::{Path, PathBuf};

const PROBE: &str = env!("CARGO_BIN_EXE_dos-exec-probe");

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dir(name: &str) -> Dir {
    let d = std::env::temp_dir().join(format!("dos-obi-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("work")).unwrap();
    Dir(d)
}

fn refused(b: &OsBoundary, marker: &Path) -> String {
    let a = vec!["write".to_owned(), marker.to_string_lossy().into_owned()];
    match b.spawn(Path::new(PROBE), &a) {
        Err(BoundaryError::Config(m)) => m,
        Err(e) => panic!("wrong refusal (expected Config): {e}"),
        Ok(_) => panic!("spawned"),
    }
}

#[test]
fn tool_gid_equal_to_the_gateway_gid_refuses() {
    let d = dir("gid");
    let marker = d.0.join("work").join("marker");
    let gids = [
        nix::unistd::getgid().as_raw(),
        nix::unistd::getegid().as_raw(),
    ];
    assert!(gids.iter().any(|g| *g != 0), "run unprivileged");
    for gid in gids {
        let m = refused(&OsBoundary::new(d.0.join("work"), 65534, gid), &marker);
        eprintln!("gid {gid}: {m}");
        assert!(m.contains("gid"), "{m}");
    }
    assert!(!marker.exists());
}

#[test]
fn a_uid_range_with_root_or_the_gateway_uid_refuses() {
    let d = dir("range");
    let marker = d.0.join("work").join("marker");
    let me = nix::unistd::getuid().as_raw();
    for (lo, hi) in [
        (0, 10),
        (me.saturating_sub(1).max(1), me + 1),
        (61002, 61001),
    ] {
        let b = OsBoundary::new(d.0.join("work"), 65534, 65534).uid_range(lo, hi);
        let m = refused(&b, &marker);
        eprintln!("range {lo}..={hi}: {m}");
        assert!(m.contains("uid"), "{m}");
    }
    assert!(!marker.exists());
}
