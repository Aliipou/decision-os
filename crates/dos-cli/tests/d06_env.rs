//! D-06 through the binary: (1) the policy engine does not read the process environment, so
//! a gateway variable cannot turn `$D06_DIR/x` into an allowed `/srv/ok/x` while the tool
//! receives the literal `$D06_DIR/x` (the decision must be about the bytes the effect sees);
//! (2) the upstream server starts from an empty environment plus the allow-list and the names
//! given with `--pass-env`. On the base (rust/integrate 6a0bbc4) the engine expanded every
//! variable, the child inherited everything and `--pass-env` was unknown, so this fails.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_decision-os");

const POLICY: &str = "[[rule]]\ntool = \"write_file\"\nargs = { path = \"/srv/ok/*\" }\ndecision = \"allow\"\n\n[[rule]]\ntool = \"env_names\"\ndecision = \"allow\"\n";

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dos-cli-d06-{}-{name}", std::process::id()));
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

/// Runs `decision-os proxy` with `extra` flags and `env`, sends `calls`, and returns the
/// replies, what the server logged, and stderr.
fn session(
    name: &str,
    extra: &[&str],
    env: &[(&str, &str)],
    calls: &[String],
) -> (Vec<serde_json::Value>, String, String) {
    let d = tmpdir(name);
    let key = d.join("key.hex");
    let o = Command::new(BIN).arg("keygen").arg(&key).output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let policy = d.join("policy.toml");
    std::fs::write(&policy, POLICY).unwrap();
    let server_log = d.join("server.log");
    let mut cmd = Command::new(BIN);
    cmd.arg("proxy")
        .arg("--key-file")
        .arg(&key)
        .arg("--policy")
        .arg(&policy)
        .arg("--audit")
        .arg(d.join("audit.jsonl"))
        .args(extra)
        .arg("--")
        .arg(fake_server())
        .arg(&server_log)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
    {
        let mut si = child.stdin.take().unwrap();
        for l in calls {
            writeln!(si, "{l}").unwrap();
        }
    }
    let out = child.wait_with_output().unwrap();
    let replies = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    let served = std::fs::read_to_string(&server_log).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&d);
    (
        replies,
        served,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn call(id: u32, tool: &str, args: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"{tool}","arguments":{args}}}}}"#
    )
}

fn reply(r: &[serde_json::Value], id: u32) -> &serde_json::Value {
    r.iter()
        .find(|v| v["id"] == id)
        .unwrap_or_else(|| panic!("no reply for {id}: {r:?}"))
}

fn blocked(v: &serde_json::Value) -> bool {
    v.get("error").is_some() || v["result"]["isError"] == true
}

#[test]
fn a_gateway_variable_does_not_change_a_policy_decision() {
    let (replies, served, err) = session(
        "policy",
        &[],
        &[("D06_DIR", "/srv/ok")],
        &[
            call(2, "write_file", r#"{"path":"$D06_DIR/x"}"#),
            call(3, "write_file", r#"{"path":"/srv/ok/y"}"#),
        ],
    );
    // `$D06_DIR/x` is not under /srv/ok for the tool (it receives the literal text), so it
    // is not allowed by the /srv/ok rule: unmatched, it needs a human, and there is none.
    assert!(blocked(reply(&replies, 2)), "{replies:?}\n{err}");
    assert!(!served.contains("D06_DIR"), "{served}");
    // Control: the real path is allowed.
    assert!(!blocked(reply(&replies, 3)), "{replies:?}\n{err}");
    assert!(served.contains("/srv/ok/y"), "{served}");
}

#[test]
fn the_upstream_server_gets_only_allow_listed_and_passed_variables() {
    let (replies, _, err) = session(
        "child",
        &["--pass-env", "D06_PASS"],
        &[("D06_PASS", "p"), ("D06_SECRET", "s")],
        &[call(2, "env_names", "{}")],
    );
    let r = reply(&replies, 2);
    assert!(!blocked(r), "{r}\n{err}");
    let text = r["result"]["content"][0]["text"].as_str().unwrap_or("");
    let names: Vec<&str> = text.split(',').collect();
    assert!(names.contains(&"D06_PASS"), "{text}");
    assert!(!names.contains(&"D06_SECRET"), "{text}");
    assert!(!names.iter().any(|n| n.starts_with("CARGO")), "{text}");
}

#[test]
fn a_pass_env_name_that_is_not_a_plain_variable_name_is_refused() {
    let (_, served, err) = session(
        "badname",
        &["--pass-env", "A=B"],
        &[],
        &[call(2, "env_names", "{}")],
    );
    assert!(
        err.contains("not a plain environment variable name"),
        "{err}"
    );
    assert_eq!(served, "");
}
