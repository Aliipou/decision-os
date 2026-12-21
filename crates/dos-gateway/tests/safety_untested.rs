//! Coverage for paths of the safety change that no earlier test reached: the readOnlyHint
//! filter on the static (tools/list) path, the explicit-allow rule for server requests in
//! corner cases, and the observe window on the static path and against self-protection.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_wrap
)]
use dos_exec::{CallRequest, DecisionEngine, StaticVerdict, Verdict};
use dos_gateway::PolicyEngine;
use serde_json::{Map, json};

fn date_in(days: i64) -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    dos_decision::CivilDate::from_unix_secs(secs + days * 86_400).to_string()
}

fn engine(p: &str) -> PolicyEngine {
    PolicyEngine::from_policy_text(p, "p", "c")
}

#[test]
fn static_decision_ignores_an_untrusted_read_only_hint() {
    let ro = vec!["hint:readonly".to_string()];
    let up = vec!["HINT:ReadOnly".to_string()];
    for hints in [&ro, &up] {
        assert_eq!(
            engine("")
                .static_decision("fake", "frobnicate", hints)
                .unwrap(),
            StaticVerdict::Ask,
            "{hints:?}"
        );
        assert_eq!(
            engine("trust_annotations = [\"other\"]")
                .static_decision("fake", "frobnicate", hints)
                .unwrap(),
            StaticVerdict::Ask
        );
        assert_eq!(
            engine("trust_annotations = [\"fake\"]")
                .static_decision("fake", "frobnicate", hints)
                .unwrap(),
            StaticVerdict::Allow
        );
    }
}

#[test]
fn an_untrusted_upper_case_read_only_hint_is_not_admitted_live() {
    let req = CallRequest {
        server: "fake".into(),
        tool: "frobnicate".into(),
        arguments: Map::new(),
        hints: vec!["HINT:READONLY".into()],
    };
    let v = engine("").decide(&req, None).unwrap();
    assert!(matches!(v, Verdict::Ask { .. }), "{v:?}");
}

#[test]
fn server_requests_corner_cases_are_not_explicit_allows() {
    let today = date_in(0);
    for (label, policy) in [
        ("observe window, no rule", format!("mode = \"observe\"\nobserve_until = \"{today}\"")),
        (
            "observe window, wildcard allow",
            format!("mode = \"observe\"\nobserve_until = \"{today}\"\n[[rule]]\ntool = \"*\"\ndecision = \"allow\""),
        ),
        (
            "case variant of the method name",
            "[[rule]]\ntool = \"SAMPLING/CREATEMESSAGE\"\ndecision = \"allow\"".into(),
        ),
        (
            "glob that matches only this method",
            "[[rule]]\ntool = \"sampling/createMessag?\"\ndecision = \"allow\"".into(),
        ),
        (
            "allow rule for another client",
            "[[rule]]\nclient = \"other\"\ntool = \"sampling/createMessage\"\ndecision = \"allow\"".into(),
        ),
        (
            "allow rule with an argument condition",
            "[[rule]]\ntool = \"sampling/createMessage\"\ndecision = \"allow\"\n[rule.args]\nx = [\"*\"]".into(),
        ),
        (
            "ask rule naming the method",
            "[[rule]]\ntool = \"sampling/createMessage\"\ndecision = \"ask\"".into(),
        ),
    ] {
        assert!(
            !engine(&policy).allows_server_request("fake", "sampling/createMessage"),
            "{label}"
        );
    }
    // The control: the same file with an exact allow rule for this client does allow.
    assert!(
        engine("[[rule]]\nclient = \"c\"\ntool = \"sampling/createMessage\"\ndecision = \"allow\"")
            .allows_server_request("fake", "sampling/createMessage")
    );
}

#[test]
fn observe_window_on_the_static_path() {
    let deny = "[[rule]]\ntool = \"danger\"\ndecision = \"deny\"";
    let live = engine(&format!(
        "mode = \"observe\"\nobserve_until = \"{}\"\n{deny}",
        date_in(0)
    ));
    assert_eq!(
        live.static_decision("s", "danger", &[]).unwrap(),
        StaticVerdict::Allow
    );
    assert!(!live.hide_denied_tools());
    for d in [-1, 31] {
        let e = engine(&format!(
            "mode = \"observe\"\nobserve_until = \"{}\"\n{deny}",
            date_in(d)
        ));
        assert_eq!(
            e.static_decision("s", "danger", &[]).unwrap(),
            StaticVerdict::Deny,
            "offset {d}"
        );
        assert!(e.enforcement_off().is_none(), "offset {d}");
    }
}

#[test]
fn observe_mode_never_lifts_self_protection() {
    let home = std::env::temp_dir().join(format!("dos-untested-{}", std::process::id()));
    std::fs::create_dir_all(&home).unwrap();
    let text = format!(
        "mode = \"observe\"\nobserve_until = \"{}\"\nprofile = \"open\"",
        date_in(0)
    );
    let e = engine(&text).with_protection(std::slice::from_ref(&home));
    assert!(e.enforcement_off().is_some());
    let p = home.join("policy.toml").to_string_lossy().to_string();
    let req = CallRequest {
        server: "fs".into(),
        tool: "write_file".into(),
        arguments: json!({ "path": p }).as_object().unwrap().clone(),
        hints: vec![],
    };
    let v = e.decide(&req, None).unwrap();
    let _ = std::fs::remove_dir_all(&home);
    match v {
        Verdict::Deny { reason } => assert!(reason.contains("self-protection"), "{reason}"),
        v => panic!("{v:?}"),
    }
}
