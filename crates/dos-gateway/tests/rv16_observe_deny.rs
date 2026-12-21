//! Review of PR #16: spec item 4 says observe mode cannot lift a deny. A policy `deny` rule is
//! still turned into Allow by `PolicyEngine::decide` while observe is open.
#![allow(clippy::unwrap_used, clippy::panic)]

use dos_exec::{CallRequest, DecisionEngine, Verdict};
use dos_gateway::PolicyEngine;

fn until_soon() -> String {
    // Today (UTC) is always inside "at most 30 days ahead" when it is itself the end date.
    dos_gateway::today().to_string()
}

#[test]
fn rv16_observe_does_not_lift_an_explicit_deny_rule() {
    let policy = format!(
        "mode = \"observe\"\nobserve_until = \"{}\"\n\n[[rule]]\ntool = \"delete_everything\"\ndecision = \"deny\"\n",
        until_soon()
    );
    let e = PolicyEngine::from_policy_text(&policy, "t", "c");
    let req = CallRequest {
        server: "s".into(),
        tool: "delete_everything".into(),
        arguments: serde_json::Map::new(),
        hints: vec![],
    };
    let v = e.decide(&req, None).unwrap();
    assert!(
        matches!(v, Verdict::Deny { .. }),
        "observe lifted a deny: {v:?}"
    );
}
