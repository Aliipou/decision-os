//! `decision-os model-proxy` is in the binary: bad arguments are usage errors (exit 2), an
//! https upstream is refused at start (no TLS client yet), and `--path` takes only
//! `trusted` (D-01 removed `legacy`). Throwaway home only.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_decision-os");

fn home(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("dos-cli-mp-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn run(args: &[&str]) -> (Option<i32>, String) {
    let out = Command::new(BIN).args(args).output().unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn model_proxy_usage_errors_exit_2() {
    let h = home("usage");
    let h = h.to_str().unwrap();
    for args in [
        vec!["model-proxy"],
        vec!["model-proxy", "--home", h],
        vec!["model-proxy", "--home", h, "--upstream"],
        vec![
            "model-proxy",
            "--home",
            h,
            "--upstream",
            "http://127.0.0.1:1",
            "--port",
            "x",
        ],
    ] {
        let (code, err) = run(&args);
        assert_eq!(code, Some(2), "{args:?}: {err}");
    }
    let (_, err) = run(&["model-proxy"]);
    assert!(err.contains("model-proxy --upstream"), "{err}");
}

#[test]
fn model_proxy_refuses_an_https_upstream_at_start() {
    let h = home("https");
    let (code, err) = run(&[
        "model-proxy",
        "--home",
        h.to_str().unwrap(),
        "--upstream",
        "https://api.example.com",
        "--port",
        "0",
    ]);
    assert_eq!(code, Some(2), "{err}");
    assert!(err.contains("only http://"), "{err}");
}

#[test]
fn mcp_proxy_path_takes_only_legacy_or_trusted() {
    let h = home("path");
    let (code, err) = run(&[
        "mcp-proxy",
        "--home",
        h.to_str().unwrap(),
        "--path",
        "fast",
        "--",
        "x",
    ]);
    assert_eq!(code, Some(2), "{err}");
}

/// D-01: the legacy path is removed, not hidden: `--path legacy` is a usage error (exit 2)
/// that says why, on `mcp-proxy` and on `proxy`, and nothing is started.
#[test]
fn path_legacy_is_removed_d01() {
    let h = home("legacy");
    let key = h.join("k");
    std::fs::write(&key, "11".repeat(32)).unwrap();
    for args in [
        vec![
            "mcp-proxy",
            "--home",
            h.to_str().unwrap(),
            "--path",
            "legacy",
            "--",
            "x",
        ],
        vec![
            "proxy",
            "--key-file",
            key.to_str().unwrap(),
            "--audit",
            h.join("a.jsonl").to_str().unwrap(),
            "--path",
            "legacy",
            "--",
            "x",
        ],
    ] {
        let (code, err) = run(&args);
        assert_eq!(code, Some(2), "{args:?}: {err}");
        assert!(err.contains("legacy was removed"), "{args:?}: {err}");
    }
    assert!(!h.join("a.jsonl").exists(), "the proxy started");
}
