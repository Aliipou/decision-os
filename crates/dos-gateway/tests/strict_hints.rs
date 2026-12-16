//! E36 lead decision (J7-11): a server hint never classifies an unclassified tool. The gateway
//! decides with `evaluate_strict`, so `hint:readonly` on an unknown name is still unknown.
#![allow(clippy::unwrap_used, clippy::panic)]

use dos_exec::{CallRequest, DecisionEngine, StaticVerdict, Verdict};
use dos_gateway::PolicyEngine;

fn req(tool: &str, hints: &[&str]) -> CallRequest {
    CallRequest {
        server: "s".into(),
        tool: tool.into(),
        arguments: serde_json::Map::new(),
        hints: hints.iter().map(|h| (*h).to_string()).collect(),
    }
}

#[test]
fn readonly_hint_does_not_make_an_unknown_tool_a_read() {
    let e = PolicyEngine::from_policy_text("profile = \"balanced\"", "p", "c");
    for h in ["hint:readonly", "HINT:ReadOnly"] {
        match e.decide(&req("frobnicate", &[h]), None).unwrap() {
            Verdict::Ask { reason, .. } => assert!(reason.contains("unclassified"), "{reason}"),
            v => panic!("{h}: {v:?}"),
        }
        assert_eq!(
            e.static_decision("s", "frobnicate", &[h.to_string()])
                .unwrap(),
            StaticVerdict::Ask
        );
    }
    // A read verb in the name is still a read; a destructive hint still restricts.
    assert!(matches!(
        e.decide(&req("read_file", &["hint:readonly"]), None)
            .unwrap(),
        Verdict::Allow { .. }
    ));
    assert!(matches!(
        e.decide(&req("read_file", &["hint:destructive"]), None)
            .unwrap(),
        Verdict::Ask { .. }
    ));
}
