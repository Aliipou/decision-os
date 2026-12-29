//! Perf baseline (ci/perf-baseline): FileSink append (sign + hash chain + fsync + anchor).
//! FileSink always fsyncs (`sync_all`); there is no switch, and this harness does not add
//! one. "fsync off" is approximated by putting the log on tmpfs (`PERF_TMPFS_DIR`, e.g.
//! /dev/shm), where fsync returns without touching a device.
//! Ignored by default; run with `cargo test --release -p dos-audit --test perf_micro -- --ignored`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[path = "../../../perf/stats.rs"]
mod stats;

use dos_audit::FileSink;
use dos_core::store::AuditSink;
use std::hint::black_box;
use std::path::PathBuf;

const SECRET: [u8; 32] = [7u8; 32];

fn fresh(dir: &str, name: &str) -> PathBuf {
    let d = PathBuf::from(dir).join(format!("dos-perf-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.join("audit.jsonl")
}

fn run(dir: &str, label: &str) {
    let entry = br#"{"actor":"a","tool":"fake/read_file","verdict":"ALLOW","executed":true}"#;
    let p = fresh(dir, &format!("{label}-anchor"));
    let sink = FileSink::open(&p, &SECRET).unwrap();
    stats::bench("micro", &format!("audit.filesink_append.anchor.{label}"), 1, |_| {
        black_box(sink.append(black_box(entry)).unwrap());
    });
    let _ = std::fs::remove_dir_all(p.parent().unwrap());
    let p = fresh(dir, &format!("{label}-noanchor"));
    let sink = FileSink::open_with_anchor(&p, &SECRET, None).unwrap();
    stats::bench("micro", &format!("audit.filesink_append.noanchor.{label}"), 1, |_| {
        black_box(sink.append(black_box(entry)).unwrap());
    });
    let _ = std::fs::remove_dir_all(p.parent().unwrap());
}

#[test]
#[ignore = "perf baseline; run explicitly"]
fn perf_filesink_append() {
    let disk = std::env::var("PERF_DISK_DIR").unwrap_or_else(|_| std::env::temp_dir().to_string_lossy().into_owned());
    run(&disk, "disk_fsync");
    if let Ok(tmpfs) = std::env::var("PERF_TMPFS_DIR") {
        run(&tmpfs, "tmpfs_fsync_noop");
    }
}
