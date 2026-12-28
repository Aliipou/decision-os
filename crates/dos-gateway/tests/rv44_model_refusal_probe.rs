//! Review probe for PR #44: a refusal on the model route must reach the signed log.
//! `TrustedGate` relies on the trusted path to audit its refusals; the trusted path writes
//! the model-chosen tool name raw, and `FileSink` refuses U+2028 / U+2029 / U+0085, so the
//! refusal is only printed to stderr and never logged.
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

fn refused_bytes(name: &str, tool: &str) -> u64 {
    let root = std::env::temp_dir().join(format!("dos-rv44gw-{}-{name}", std::process::id()));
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
    std::fs::metadata(&audit).unwrap().len()
}

#[test]
fn a_plain_refused_model_call_is_logged() {
    assert!(refused_bytes("plain", "shell") > 0);
}

#[test]
fn a_refused_model_call_with_a_line_separator_in_its_name_is_logged() {
    assert!(
        refused_bytes("u2028", "shell\u{2028}") > 0,
        "the model's refused call left no audit entry"
    );
}
