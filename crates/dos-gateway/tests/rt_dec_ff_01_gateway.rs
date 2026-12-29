//! Permanent red-team repro RT DEC-FF-01 (S0) on the gateway path: `PolicyEngine::decide`
//! must ASK for `query_database {"sql": "DROP TABLE users"}` and an unknown-key variant, in
//! enforce and in observe mode (owner decision on ESCALATION.md E44; E41), and still allow a
//! read whose arguments are all known to be safe. Do not weaken or delete.
#![allow(clippy::unwrap_used, clippy::panic)]

use dos_exec::{CallRequest, DecisionEngine, Verdict};
use dos_gateway::PolicyEngine;

fn req(tool: &str, key: &str, value: &str) -> CallRequest {
    let mut arguments = serde_json::Map::new();
    arguments.insert(key.into(), value.into());
    CallRequest {
        server: "db".into(),
        tool: tool.into(),
        arguments,
        hints: vec![],
    }
}

#[test]
fn rt_dec_ff_01_gateway_asks_in_enforce_and_observe() {
    for policy in [
        "profile = \"balanced\"\n",
        "mode = \"observe\"\nprofile = \"balanced\"\n",
        "",
    ] {
        let e = PolicyEngine::from_policy_text(policy, "p", "c");
        for (key, value) in [
            ("sql", "DROP TABLE users"),
            ("zq_statement_text", "DROP TABLE users"),
            ("limit", "DROP TABLE users"),
        ] {
            match e.decide(&req("query_database", key, value), None).unwrap() {
                Verdict::Ask { reason, .. } => assert!(
                    reason.contains(
                        "balanced profile asks for read-only tools unless every argument is known to be safe"
                    ),
                    "{policy:?} {key}: {reason}"
                ),
                other => panic!("{policy:?} {key}: expected Ask, got {other:?}"),
            }
        }
        // A read with only known-safe arguments still runs.
        assert!(
            matches!(
                e.decide(&req("read_file", "path", "/srv/a.txt"), None)
                    .unwrap(),
                Verdict::Allow { .. }
            ),
            "{policy:?}"
        );
    }
}
