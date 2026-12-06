//! Safety fixes (design/safety.md) through the `decision-os` binary: observe mode prints a
//! banner and marks every audit entry, and observe without an end date is refused at start.
//! Helpers copied from e2e.rs.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_decision-os");

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dos-cli-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The fake MCP server of dos-exec, built on demand next to this test's binaries.
fn fake_server() -> PathBuf {
    let exe = PathBuf::from(BIN);
    let dir = exe.parent().unwrap();
    let name = format!("dos-exec-fake-mcp{}", std::env::consts::EXE_SUFFIX);
    let p = dir.join(&name);
    if !p.exists() {
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
        let st = Command::new(cargo)
            .args([
                "build",
                "-p",
                "dos-exec",
                "--bin",
                "dos-exec-fake-mcp",
                "--offline",
                "-j",
                "2",
            ])
            .status()
            .unwrap();
        assert!(st.success(), "could not build the fake MCP server");
    }
    assert!(p.exists(), "{} missing", p.display());
    p
}

fn keygen(d: &std::path::Path) -> (PathBuf, String) {
    let key = d.join("key.hex");
    let o = Command::new(BIN).arg("keygen").arg(&key).output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let out = String::from_utf8(o.stdout).unwrap();
    let pk = out.trim().strip_prefix("public key: ").unwrap().to_owned();
    assert_eq!(pk.len(), 64);
    (key, pk)
}

/// Clears every variable the installer reads so a test can never touch a real config.
fn throwaway(cmd: &mut Command, root: &std::path::Path) {
    for k in [
        "HOME",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "XDG_CONFIG_HOME",
        "CODEX_HOME",
        "COPILOT_HOME",
        "HOMEDRIVE",
        "HOMEPATH",
    ] {
        cmd.env(k, root);
    }
}

// ------------------------------------------------------------------ safety: observe mode

fn observe_run(name: &str, policy: &str) -> (std::process::Output, String) {
    let d = tmpdir(name);
    let (key, _pk) = keygen(&d);
    let pol = d.join("policy.toml");
    std::fs::write(&pol, policy).unwrap();
    let audit = d.join("audit.jsonl");
    let mut cmd = Command::new(BIN);
    throwaway(&mut cmd, &d);
    let mut child = cmd
        .arg("proxy")
        .arg("--key-file")
        .arg(&key)
        .arg("--policy")
        .arg(&pol)
        .arg("--audit")
        .arg(&audit)
        .arg("--")
        .arg(fake_server())
        .arg(d.join("server.log"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut si = child.stdin.take().unwrap();
        writeln!(si, r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"delete_everything","arguments":{{}}}}}}"#).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    let log = std::fs::read_to_string(&audit).unwrap_or_default();
    (out, log)
}

#[test]
fn observe_mode_prints_a_banner_and_marks_every_audit_entry() {
    let until = dos_gateway::today().to_string();
    let (out, log) = observe_run(
        "obs-banner",
        &format!("mode = \"observe\"\nobserve_until = \"{until}\"\n"),
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("ENFORCEMENT IS OFF") && err.contains(&until),
        "{err}"
    );
    assert!(log.contains("ENFORCEMENT OFF"), "{log}");
    assert!(log.lines().all(|l| l.contains("ENFORCEMENT OFF")), "{log}");
}

#[test]
fn observe_mode_without_a_date_is_refused_at_start() {
    let (out, log) = observe_run("obs-nodate", "mode = \"observe\"\n");
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("observe_until"), "{err}");
    assert!(log.is_empty(), "{log}");
}
