//! Red-team round 2: observe window at runtime, trust_annotations name matching.
//! Copied from origin/review/rt-safety 24bcc07; only this lint header was added (the gate
//! runs clippy -D warnings on all targets).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cloned_ref_to_slice_refs,
    clippy::cast_possible_wrap
)]
use dos_decision::GatewayPolicy;
use dos_exec::{CallRequest, DecisionEngine, Verdict};
use dos_gateway::PolicyEngine;
use serde_json::Map;

fn on(days: i64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    dos_decision::CivilDate::from_unix_secs(now + days * 86_400).to_string()
}

fn engine(until: &str) -> PolicyEngine {
    let t = format!(
        "mode = \"observe\"\nobserve_until = \"{until}\"\n[[rule]]\ntool = \"danger\"\ndecision = \"ask\"\n"
    );
    PolicyEngine::from_policy_text(&t, "t", "c")
}

fn call(tool: &str) -> CallRequest {
    CallRequest {
        server: "s".into(),
        tool: tool.into(),
        arguments: Map::new(),
        hints: vec![],
    }
}

#[test]
fn window_edges_at_runtime() {
    // today and today+30 observe (ask becomes allow); yesterday and +31 enforce / refuse.
    // The rule was `deny` until PR #16 review F8: observe never lifts a deny (owner rule,
    // ESCALATION.md), so the window edges are now probed with an `ask` rule.
    for (d, observing) in [(0, true), (30, true), (31, false), (-1, false)] {
        let e = engine(&on(d));
        let v = e.decide(&call("danger"), None).unwrap();
        assert_eq!(
            matches!(v, Verdict::Allow { .. }),
            observing,
            "offset {d}: {v:?}"
        );
    }
}

#[test]
fn server_name_matching_is_exact() {
    let p: GatewayPolicy =
        dos_decision::parse_policy("trust_annotations = [\"srv\"]\n", "t").unwrap();
    let h = vec!["hint:readonly".to_string()];
    for s in [
        "SRV",
        "srv ",
        " srv",
        "srv\u{200b}",
        "sr\u{0076}\u{0301}",
        "s\u{0440}v",
        "srv\0",
    ] {
        assert!(p.admitted_hints(s, &h).is_empty(), "{s:?}");
    }
    assert_eq!(p.admitted_hints("srv", &h).len(), 1);
}
