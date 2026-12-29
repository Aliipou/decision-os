//! RT37b-2: the gateway buffers a confined tool's stderr line without a bound.
//!
//! `relay_stderr` (proxy.rs) reads `BufReader::new(err).split(b'\n')`: a line is accumulated
//! in memory until the newline, however long it is. The sanitiser (`tool_stderr_line`) then
//! runs on the whole line. A tool that writes stderr without ever writing a newline makes the
//! gateway's memory grow with the bytes written (a confined tool is allowed to write to fd 2,
//! that is the log channel). The gateway is the process that gates every other tool call, so
//! this takes it down (OOM) or starves it. A fixed relay caps the line (and truncates or
//! splits it), so the gateway's memory stays bounded.
//!
//! The tool writes 128 MiB of 'A' with no newline, then marks completion by creating a file in
//! its workdir and sleeps. The test measures its own (the gateway's) RSS growth. It needs root.
//! Run by CI workflow rt37b.yml.
#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_exec::boundary::OsBoundary;
use dos_exec::{CallRequest, DecisionEngine, EngineError, Proxy, StaticVerdict, Verdict};
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::{Duration, Instant};

const NOBODY: u32 = 65534;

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

fn rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))
        .and_then(|v| v.split_whitespace().next().map(str::to_owned))
        .and_then(|v| v.parse().ok())
        .unwrap()
}

#[test]
#[ignore = "needs root: run by the rt37b CI job"]
fn tool_stderr_without_newline_does_not_grow_gateway_memory() {
    assert!(nix::unistd::geteuid().is_root(), "needs root");
    let work = std::env::temp_dir().join(format!("dos-rt37b-err-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).unwrap();
    std::fs::set_permissions(&work, std::fs::Permissions::from_mode(0o755)).unwrap();
    nix::unistd::chown(&work, Some(NOBODY.into()), Some(NOBODY.into())).unwrap();

    let proxy = Proxy::new(Arc::new(AllowAll), "noisy")
        .with_os_boundary(OsBoundary::new(&work, NOBODY, NOBODY));
    let (cr, cw) = std::io::pipe().unwrap();
    let (_sr, sw) = std::io::pipe().unwrap();
    let script = r#"$|=1; print STDERR ("A" x 134217728); open(F, ">$ENV{TMPDIR}/done"); close(F); sleep 40;"#;
    let argv = vec![
        "/usr/bin/perl".to_owned(),
        "-e".to_owned(),
        script.to_owned(),
    ];

    let before = rss_kib();
    let t = std::thread::spawn(move || proxy.run(&argv, cr, sw));

    let done = work.join("done");
    let deadline = Instant::now() + Duration::from_secs(90);
    while !done.exists() {
        assert!(
            Instant::now() < deadline && !t.is_finished(),
            "the tool never finished writing (setup problem, not the finding)"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    std::thread::sleep(Duration::from_millis(500));
    let after = rss_kib();
    let grown_mib = after.saturating_sub(before) / 1024;
    eprintln!("gateway RSS grew by {grown_mib} MiB for 128 MiB of newline-free stderr");
    drop(cw); // lets run() finish; the tool is killed by the proxy
    let _ = std::fs::remove_dir_all(&work);
    assert!(
        grown_mib < 32,
        "gateway memory grew by {grown_mib} MiB: a tool's stderr line is buffered without a bound"
    );
}
