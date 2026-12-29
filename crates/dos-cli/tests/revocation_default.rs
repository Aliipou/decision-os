//! D-02 (E-A2): the CLI opens a revocation registry by default. `mcp-proxy` on the trusted
//! path creates `<home>/kernel/revocations.jsonl`, and a registry that does not replay is a
//! start-up error (exit 2), never a silent "nothing is revoked". Throwaway home only. On the
//! base (ws/revocation 6681545) the trusted path used `NoRevocationStore`, so this fails.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_decision-os");

fn home(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("dos-cli-rev-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn mcp_proxy(h: &std::path::Path) -> (Option<i32>, String) {
    let out = Command::new(BIN)
        .args(["mcp-proxy", "--home"])
        .arg(h)
        .args([
            "--client",
            "t",
            "--server",
            "s",
            "--path",
            "trusted",
            "--",
            "definitely-not-a-command-d02",
        ])
        .output()
        .unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn mcp_proxy_opens_the_revocation_registry_and_refuses_a_corrupt_one() {
    let h = home("reg");
    // The upstream command does not exist, but the proxy (and its registry) is built first.
    let (_, err) = mcp_proxy(&h);
    let reg = h.join("kernel").join("revocations.jsonl");
    assert!(reg.is_file(), "no revocation registry was opened: {err}");
    std::fs::write(&reg, b"garbage without a newline").unwrap();
    let (code, err) = mcp_proxy(&h);
    assert_eq!(code, Some(2), "{err}");
    assert!(err.contains("revocation registry"), "{err}");
    let _ = std::fs::remove_dir_all(&h);
}
