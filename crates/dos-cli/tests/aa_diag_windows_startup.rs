//! DIAGNOSTIC ONLY. Lives on branch `d01/diag-windows-startup` and is never merged.
//! It measures how long `mcp-proxy` takes, on this OS, from spawn to a pending approval
//! (the moment the e2e ask tests wait for), on a fresh home and on a reused one, one at a
//! time and four at once. It also times bare process launches. It always fails, so that CI
//! prints the report.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr
)]

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_decision-os");

fn fake_server() -> PathBuf {
    let exe = PathBuf::from(BIN);
    let name = format!("dos-exec-fake-mcp{}", std::env::consts::EXE_SUFFIX);
    exe.parent().unwrap().join(name)
}

fn fresh(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dos-diag-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("home")).unwrap();
    std::fs::write(
        d.join("home").join("policy.toml"),
        "ask_timeout_seconds = 60\n",
    )
    .unwrap();
    d
}

/// Spawns `mcp-proxy` on `<d>/home`, sends one Ask call and polls `approvals` until a
/// request shows (at most 90 s). One report line.
fn time_to_ask(tag: &str, d: &Path) -> String {
    let home = d.join("home");
    let t = Instant::now();
    let mut child = Command::new(BIN)
        .args(["mcp-proxy", "--home"])
        .arg(&home)
        .args(["--client", "t", "--server", "fake", "--"])
        .arg(fake_server())
        .arg(d.join("server.log"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut si = child.stdin.take().unwrap();
    writeln!(si, r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{{"name":"write_file","arguments":{{"path":"/tmp/x","content":"hi"}}}}}}"#).unwrap();
    si.flush().unwrap();
    let (mut polls, mut poll_ms, mut seen, mut exited) = (0u32, 0u128, None, None);
    while t.elapsed() < Duration::from_secs(90) {
        if let Some(st) = child.try_wait().unwrap() {
            exited = Some(st);
            break;
        }
        let p = Instant::now();
        let o = Command::new(BIN)
            .arg("approvals")
            .arg("--home")
            .arg(&home)
            .output()
            .unwrap();
        poll_ms += p.elapsed().as_millis();
        polls += 1;
        if String::from_utf8_lossy(&o.stdout).lines().next().is_some() {
            seen = Some(t.elapsed().as_millis());
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let total = t.elapsed().as_millis();
    let _ = child.kill();
    drop(si);
    let mut err = String::new();
    if let Some(mut e) = child.stderr.take() {
        let _ = e.read_to_string(&mut err);
    }
    let _ = child.wait();
    let avg = poll_ms.checked_div(u128::from(polls)).unwrap_or(0);
    format!(
        "{tag}: ask_seen_ms={seen:?} exited={exited:?} total_ms={total} polls={polls} \
         avg_poll_ms={avg} e2e_budget_100_polls_ms~={} stderr={:?}",
        100 * (avg + 50),
        err.trim()
    )
}

fn time_launch(tag: &str, program: &Path, args: &[&str]) -> String {
    let mut v = Vec::new();
    for _ in 0..3 {
        let t = Instant::now();
        let ok = Command::new(program)
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success());
        v.push(format!("{}ms({ok:?})", t.elapsed().as_millis()));
    }
    format!("{tag}: {}", v.join(" "))
}

#[test]
fn diag_report() {
    assert!(fake_server().exists(), "fake server missing");
    let mut r = Vec::new();
    r.push(time_launch(
        "launch decision-os --help",
        Path::new(BIN),
        &["--help"],
    ));
    #[cfg(windows)]
    {
        let root = PathBuf::from(std::env::var_os("SystemRoot").unwrap());
        let ps = root
            .join("System32")
            .join("WindowsPowerShell\\v1.0\\powershell.exe");
        r.push(time_launch(
            "launch powershell (exit 0)",
            &ps,
            &["-NoProfile", "-NonInteractive", "-Command", "exit 0"],
        ));
    }
    let d = fresh("seq");
    r.push(time_to_ask("sequential, fresh home (key created)", &d));
    r.push(time_to_ask("sequential, same home again (key exists)", &d));
    let hs: Vec<_> = (0..4)
        .map(|i| {
            std::thread::spawn(move || {
                let d = fresh(&format!("par{i}"));
                time_to_ask(&format!("4 at once #{i}, fresh home"), &d)
            })
        })
        .collect();
    for h in hs {
        r.push(h.join().unwrap());
    }
    panic!(
        "DIAG REPORT os={} (this test always fails by design)\n{}",
        std::env::consts::OS,
        r.join("\n")
    );
}
