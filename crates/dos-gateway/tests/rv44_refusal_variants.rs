//! RV44-2 variants: the review probe (`rv44_model_refusal_probe.rs`) covers U+2028; these
//! cover U+2029 and U+0085 on the model route, and check that the refusal entry holds the
//! escaped capability text and that the log verifies.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;

use dos_exec::{CoreAudit, DecisionEngine};
use dos_gateway::model::TrustedGate;
use dos_gateway::trusted::{TrustedPath, kernel_dir};
use dos_gateway::{PolicyEngine, open_audit};
use dos_llm::{Gate, Outcome};

const SECRET: [u8; 32] = [5u8; 32];
const POLICY: &str = "profile = \"open\"\n\n[[rule]]\ntool = \"*\"\ndecision = \"deny\"\n";

fn refused_log(name: &str, tool: &str) -> String {
    let root = std::env::temp_dir().join(format!("dos-rv44gwv-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let audit = root.join("audit.jsonl");
    let lock = root.join("audit.lock");
    let engine: Arc<dyn DecisionEngine> = Arc::new(PolicyEngine::from_policy_text(
        POLICY,
        "policy.toml",
        "test",
    ));
    let sink = open_audit(&audit, &SECRET, Some(&lock)).unwrap();
    let path = TrustedPath::open(&kernel_dir(&audit), sink, "test", engine).unwrap();
    let exec_sink = CoreAudit::new(open_audit(&audit, &SECRET, Some(&lock)).unwrap());
    let mut gate = TrustedGate::new(&path, &exec_sink);
    let out = gate.govern(tool, &serde_json::Map::new());
    assert!(matches!(out, Outcome::Deny(_)), "must be refused");
    let text = std::fs::read_to_string(&audit).unwrap();
    drop(gate);
    drop(path);
    let _ = std::fs::remove_dir_all(&root);
    text
}

fn check(name: &str, ch: char, escaped: &str) {
    let text = refused_log(name, &format!("shell{ch}"));
    assert!(!text.is_empty(), "{name}: the refused model call left no entry");
    assert!(text.contains(r#""kind":"refused""#), "{name}: {text}");
    // The JCS of the escaped capability text `...shell\u2029` (one backslash).
    let want = format!(r#"shell\{escaped}""#);
    assert!(text.contains(&want), "{name}: {text}");
    assert!(!text.contains(ch), "{name}: raw separator reached the log");
}

#[test]
fn a_refused_model_call_with_u2029_in_its_name_is_logged_escaped() {
    check("u2029", '\u{2029}', r"\u2029");
}

#[test]
fn a_refused_model_call_with_u0085_in_its_name_is_logged_escaped() {
    check("u0085", '\u{85}', r"\u0085");
}

#[test]
fn a_refused_model_call_with_u2028_in_its_name_is_logged_escaped() {
    check("u2028", '\u{2028}', r"\u2028");
}
