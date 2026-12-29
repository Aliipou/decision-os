//! Review RV58 of PR #58: the shipped engine. A single-line SQL statement under a known-safe
//! key runs without approval, in enforce and in observe mode.
#![allow(clippy::unwrap_used)]

use dos_exec::{CallRequest, DecisionEngine, Verdict};
use dos_gateway::PolicyEngine;

#[test]
fn rv58_gateway_free_text_under_a_safe_key_is_not_allowed() {
    for policy in [
        "profile = \"balanced\"\n",
        "mode = \"observe\"\nprofile = \"balanced\"\n",
    ] {
        let mut arguments = serde_json::Map::new();
        arguments.insert("name".into(), "DROP TABLE users".into());
        let req = CallRequest {
            server: "db".into(),
            tool: "query_database".into(),
            arguments,
            hints: vec![],
        };
        let e = PolicyEngine::from_policy_text(policy, "p", "c");
        let v = e.decide(&req, None).unwrap();
        assert!(!matches!(v, Verdict::Allow { .. }), "{policy:?}: {v:?}");
    }
}
