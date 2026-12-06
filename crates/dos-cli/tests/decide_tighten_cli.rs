//! task/decide-tighten: `decision-os approve --always` remembers the choice for the agent that
//! asked, never for every agent.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_decision-os");

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("dos-cli-dt-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn approve_always_records_for_the_asking_agent() {
    let home = tmpdir("approve").join("home");
    let dir = home.join("approvals");
    dos_ui::approvals::write_pending_for(&dir, "ask-1", "agent-a", "fake", "write_file", "r")
        .unwrap();
    let throwaway = home.parent().unwrap().join("throwaway");
    std::fs::create_dir_all(&throwaway).unwrap();
    let mut c = Command::new(BIN);
    for k in [
        "HOME",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "XDG_CONFIG_HOME",
    ] {
        c.env(k, &throwaway);
    }
    let o = c
        .args(["approve", "ask-1", "--always", "--home"])
        .arg(&home)
        .output()
        .unwrap();
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let learned: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(home.join("learned.json")).unwrap()).unwrap();
    assert_eq!(
        learned["choices"],
        serde_json::json!({"agent-a|fake|write_file": "allow"}),
        "{learned}"
    );
}
