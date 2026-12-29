//! The OS boundary wired into the `decision-os` CLI (design/os-boundary.md, "Agent mode and
//! CLI"): `mcp-proxy` turns it on from `--os-boundary <file>` or `<home>/os-boundary.json`,
//! `proxy` from `--os-boundary`, and `confine-agent` launches the agent itself confined. Where
//! the boundary cannot be enforced the command refuses (126) and the server or agent never
//! runs (its marker file is absent); a bad configuration is a usage error (2); without a
//! configuration the same server runs (control). The launcher ships beside `decision-os`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

const BIN: &str = env!("CARGO_BIN_EXE_decision-os");
const LAUNCHER: &str = env!("CARGO_BIN_EXE_decision-os-confine-launch");

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dir(name: &str) -> Dir {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!(
        "dos-cli-ob-{name}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("home")).unwrap();
    std::fs::create_dir_all(d.join("work")).unwrap();
    Dir(d)
}

fn s(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

fn run(args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

/// True where the tool boundary can be enforced by this test process (Linux x86_64 as
/// root): there the refusal tests do not apply.
fn enforceable() -> bool {
    cfg!(all(target_os = "linux", target_arch = "x86_64")) && is_root()
}

fn is_root() -> bool {
    #[cfg(unix)]
    {
        std::env::var("USER").is_ok_and(|u| u == "root")
            || Command::new("id")
                .arg("-u")
                .output()
                .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
    }
    #[cfg(not(unix))]
    {
        false
    }
}

fn tool_cfg(d: &Dir) -> PathBuf {
    let f = d.0.join("os-boundary.json");
    let cfg =
        serde_json::json!({"uids": [61000, 61001], "gid": 61000, "workdir": s(&d.0.join("work"))});
    std::fs::write(&f, cfg.to_string()).unwrap();
    f
}

#[test]
fn the_launcher_ships_beside_decision_os() {
    let a = Path::new(BIN).parent().unwrap();
    let b = Path::new(LAUNCHER).parent().unwrap();
    assert_eq!(a, b, "the launcher is not installed beside decision-os");
    // It is the launcher: with no mode it refuses with 126.
    let o = Command::new(LAUNCHER).output().unwrap();
    assert_eq!(code(&o), 126, "{}", String::from_utf8_lossy(&o.stderr));
}

#[test]
fn mcp_proxy_with_a_home_config_refuses_where_it_cannot_enforce() {
    if enforceable() {
        return;
    }
    let d = dir("home-cfg");
    let home = d.0.join("home");
    std::fs::copy(tool_cfg(&d), home.join("os-boundary.json")).unwrap();
    let marker = d.0.join("marker.key");
    let o = run(&[
        "mcp-proxy",
        "--home",
        &s(&home),
        "--client",
        "c",
        "--server",
        "s",
        "--",
        BIN,
        "keygen",
        &s(&marker),
    ]);
    eprintln!("{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(code(&o), 126);
    assert!(!marker.exists(), "the server ran without the boundary");
    // The refusal is audited.
    let audit = std::fs::read_to_string(home.join("audit.jsonl")).unwrap_or_default();
    assert!(audit.contains("os-boundary"), "no audit record: {audit}");
}

#[test]
fn mcp_proxy_flag_refuses_and_a_bad_file_is_a_usage_error() {
    let d = dir("flag");
    let home = d.0.join("home");
    let marker = d.0.join("marker.key");
    if !enforceable() {
        let o = run(&[
            "mcp-proxy",
            "--home",
            &s(&home),
            "--client",
            "c",
            "--server",
            "s",
            "--os-boundary",
            &s(&tool_cfg(&d)),
            "--",
            BIN,
            "keygen",
            &s(&marker),
        ]);
        assert_eq!(code(&o), 126, "{}", String::from_utf8_lossy(&o.stderr));
        assert!(!marker.exists());
    }
    let bad = d.0.join("bad.json");
    std::fs::write(
        &bad,
        r#"{"uid": 61000, "gid": 61000, "workdir": "/w", "protec": []}"#,
    )
    .unwrap();
    for cfg in [s(&bad), s(&d.0.join("missing.json"))] {
        let o = run(&[
            "mcp-proxy",
            "--home",
            &s(&home),
            "--client",
            "c",
            "--server",
            "s",
            "--os-boundary",
            &cfg,
            "--",
            BIN,
            "keygen",
            &s(&marker),
        ]);
        assert_eq!(code(&o), 2, "{}", String::from_utf8_lossy(&o.stderr));
        assert!(!marker.exists());
    }
    // A bad home config also refuses: once present it is mandatory.
    std::fs::copy(&bad, home.join("os-boundary.json")).unwrap();
    let o = run(&[
        "mcp-proxy",
        "--home",
        &s(&home),
        "--client",
        "c",
        "--server",
        "s",
        "--",
        BIN,
        "keygen",
        &s(&marker),
    ]);
    assert_eq!(code(&o), 2);
    assert!(!marker.exists());
    // Control: without any configuration the same server runs.
    std::fs::remove_file(home.join("os-boundary.json")).unwrap();
    let o = run(&[
        "mcp-proxy",
        "--home",
        &s(&home),
        "--client",
        "c",
        "--server",
        "s",
        "--",
        BIN,
        "keygen",
        &s(&marker),
    ]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(marker.exists(), "control: the server did not run");
}

#[test]
fn proxy_flag_refuses_where_it_cannot_enforce() {
    if enforceable() {
        return;
    }
    let d = dir("proxy");
    let key = d.0.join("home").join("k");
    assert_eq!(code(&run(&["keygen", &s(&key)])), 0);
    let marker = d.0.join("marker.key");
    let o = run(&[
        "proxy",
        "--key-file",
        &s(&key),
        "--audit",
        &s(&d.0.join("home").join("a.jsonl")),
        "--os-boundary",
        &s(&tool_cfg(&d)),
        "--",
        BIN,
        "keygen",
        &s(&marker),
    ]);
    assert_eq!(code(&o), 126, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!marker.exists());
}

#[test]
fn confine_agent_usage_errors_start_nothing() {
    let d = dir("agent-usage");
    let marker = d.0.join("marker.key");
    let work = s(&d.0.join("work"));
    let home = s(&d.0.join("home"));
    for args in [
        vec![
            "confine-agent",
            "--home",
            &home,
            "--",
            BIN,
            "keygen",
            &s(&marker),
        ],
        vec![
            "confine-agent",
            "--workdir",
            &work,
            "--home",
            &home,
            "--egress",
            "x",
            "--",
            BIN,
        ],
        vec![
            "confine-agent",
            "--workdir",
            &work,
            "--home",
            &home,
            "--env",
            "=v",
            "--",
            BIN,
        ],
        vec![
            "confine-agent",
            "--workdir",
            &work,
            "--home",
            &home,
            "--uid",
            "x",
            "--",
            BIN,
        ],
        vec!["confine-agent", "--workdir", &work, "--home", &home],
        vec![
            "confine-agent",
            "--workdir",
            &work,
            "--bogus",
            "1",
            "--",
            BIN,
        ],
    ] {
        let o = run(&args);
        assert_eq!(
            code(&o),
            2,
            "{args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
    assert!(!marker.exists());
}

/// Linux (unprivileged) and macOS: the agent is never started unconfined.
#[cfg(not(windows))]
#[test]
fn confine_agent_refuses_where_it_cannot_enforce() {
    if enforceable() {
        return;
    }
    let d = dir("agent-refuse");
    let marker = d.0.join("work").join("marker.key");
    let o = run(&[
        "confine-agent",
        "--uid",
        "61900",
        "--gid",
        "61900",
        "--workdir",
        &s(&d.0.join("work")),
        "--home",
        &s(&d.0.join("home")),
        "--",
        BIN,
        "keygen",
        &s(&marker),
    ]);
    assert_eq!(code(&o), 126, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!marker.exists(), "the agent ran unconfined");
}

/// Windows: the agent runs at Low integrity. It can write its workdir but not the gate home.
#[cfg(windows)]
#[test]
fn confine_agent_on_windows_runs_low_and_cannot_write_the_gate_home() {
    let d = dir("agent-win");
    let (work, home) = (d.0.join("work"), d.0.join("home"));
    let agent = |target: &Path| {
        run(&[
            "confine-agent",
            "--workdir",
            &s(&work),
            "--home",
            &s(&home),
            "--",
            BIN,
            "keygen",
            &s(target),
        ])
    };
    let o = agent(&home.join("stolen.key"));
    eprintln!("{}", String::from_utf8_lossy(&o.stderr));
    assert_ne!(code(&o), 0);
    assert!(
        !home.join("stolen.key").exists(),
        "the Low agent wrote the gate home"
    );
    let o = agent(&work.join("ok.key"));
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(work.join("ok.key").exists());
    assert!(String::from_utf8_lossy(&o.stderr).contains("Low integrity"));
    // Control: unconfined, the same command writes the gate home.
    assert_eq!(code(&run(&["keygen", &s(&home.join("control.key"))])), 0);
}
