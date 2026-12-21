//! PR #16 final-review fixes (F6-1, F6-2): the sides `rv16f_probe` does not pin.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use dos_decision::{FixedEnv, Flavor};
use dos_gateway::selfprotect::SelfProtection;
use serde_json::json;

fn posix() -> SelfProtection {
    SelfProtection::new(
        &[PathBuf::from("/srv/dos/state")],
        FixedEnv {
            flavor: Flavor::Posix,
            vars: vec![],
        },
    )
}

/// F6-2: every line is now resolved as a path; ordinary file content of many lines must still
/// be allowed within the work budget, not refused for running out of it.
#[test]
fn f6_2_large_benign_multiline_content_is_allowed() {
    let p = posix();
    let content: String = (0..10_000)
        .map(|i| format!("let v{i} = compute({i}); // see src/lib.rs\n"))
        .collect();
    let args = json!({"path": "/home/u/proj/big.rs", "content": content});
    let r = p.check("write_file", args.as_object().unwrap());
    assert!(r.is_none(), "refused: {r:?}");
}

/// F6-2: a protected path on any line of content is still found, whatever the line break.
#[test]
fn f6_2_protected_line_in_content() {
    let p = posix();
    for c in [
        "fn main() {}\n/srv/dos/state/policy.toml\n",
        "x\u{2029}/srv/dos/state",
    ] {
        let args = json!({ "content": c });
        assert!(
            p.check("write_file", args.as_object().unwrap()).is_some(),
            "{c:?}"
        );
    }
}
