//! Review rv61: tool arguments that the client parses but the gateway reads as opaque text,
//! so a policy `args` rule never sees them.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use dos_gateway::model::TrustedGate;
use dos_gateway::{GatewaySettings, build_model_proxy};
use dos_llm::{Shape, rewrite_body};
use dos_ui::home::Home;
use serde_json::json;

const POLICY: &str = "profile = \"open\"\n\n[[rule]]\ntool = \"run_command\"\n\
decision = \"deny\"\nreason = \"never\"\n[rule.args]\ncommand = \"*drop-prod*\"\n";

/// Returns whether the call survived the gateway.
fn delivered(name: &str, arguments: &str) -> bool {
    let root = std::env::temp_dir().join(format!("dos-rv61-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let h = Home(root.join("home"));
    std::fs::create_dir_all(&h.0).unwrap();
    std::fs::write(h.policy(), POLICY).unwrap();
    let settings = GatewaySettings::from_home(&h, "t", "llm").unwrap();
    let mp = build_model_proxy(settings, "http://127.0.0.1:9").unwrap();
    let mut gate = TrustedGate::new(&mp.path, mp.audit.as_ref());
    let body = json!({"choices": [{"index": 0, "finish_reason": "tool_calls", "message": {
        "role": "assistant", "tool_calls": [{"id": "a", "type": "function",
            "function": {"name": "run_command", "arguments": arguments}}]}}]})
    .to_string();
    let out = rewrite_body(Shape::Chat, body.as_bytes(), &mut gate).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
    v["choices"][0]["message"].get("tool_calls").is_some()
}

#[test]
fn control_the_rule_blocks_plain_arguments() {
    assert!(!delivered("plain", r#"{"command":"drop-prod"}"#));
}

#[test]
fn a_lone_surrogate_does_not_hide_arguments_from_the_policy() {
    // JSON.parse and Python json.loads both accept this; the client runs `drop-prod`.
    assert!(
        !delivered("surrogate", r#"{"command":"drop-prod","x":"\ud800"}"#),
        "RV61-1a: denied command delivered"
    );
}

#[test]
fn deep_nesting_does_not_hide_arguments_from_the_policy() {
    let deep = format!(
        r#"{{"command":"drop-prod","x":{}{}}}"#,
        "[".repeat(200),
        "]".repeat(200)
    );
    assert!(!delivered("deep", &deep), "RV61-1b: denied command delivered");
}

#[test]
fn nan_does_not_hide_arguments_from_the_policy() {
    // Python json.loads (the oracle, and Python clients) accepts NaN.
    assert!(
        !delivered("nan", r#"{"command":"drop-prod","x":NaN}"#),
        "RV61-1c: denied command delivered"
    );
}
