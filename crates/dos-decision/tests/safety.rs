//! Safety fixes (design/safety.md): a server's own hints never loosen a decision, and
//! observe mode carries an expiry. Each test fails on the code before the fix.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_decision::{
    Call, CivilDate, Decision, FixedEnv, Flavor, ToolKind, Value, check_observe_window,
    classify_tool, evaluate, parse_policy,
};

fn env() -> FixedEnv {
    FixedEnv {
        flavor: Flavor::Posix,
        vars: vec![("HOME".into(), "/home/u".into())],
    }
}

fn hints(h: &[&str]) -> Vec<String> {
    h.iter().map(|s| (*s).to_owned()).collect()
}

fn decide(policy: &str, server: &str, tool: &str, h: &[&str]) -> (Decision, String) {
    let p = parse_policy(policy, "p").unwrap();
    let hs = hints(h);
    let args = Value::Object(Vec::new());
    let call = Call {
        client: "c",
        server,
        tool,
        model: None,
        args: Some(&args),
        hints: &hs,
    };
    let m = evaluate(&p, &call, &[], &env());
    (m.decision, m.purpose)
}

// ------------------------------------------------------------------ item 1: hints

/// What the gateway does: hints pass through `admitted_hints` before `evaluate`.
fn live(policy: &str, server: &str, tool: &str, h: &[&str]) -> (Decision, String) {
    let p = parse_policy(policy, "p").unwrap();
    let admitted = p.admitted_hints(server, &hints(h));
    let refs: Vec<&str> = admitted.iter().map(String::as_str).collect();
    decide(policy, server, tool, &refs)
}

#[test]
fn an_untrusted_readonly_claim_is_not_admitted() {
    let p = parse_policy("", "p").unwrap();
    for h in ["hint:readonly", "HINT:ReadOnly", "Hint:READONLY"] {
        assert!(p.admitted_hints("server-a", &hints(&[h])).is_empty(), "{h}");
    }
    // Tightening hints are always kept.
    assert_eq!(
        p.admitted_hints(
            "server-a",
            &hints(&["hint:readonly", "hint:destructive", "hint:openworld"])
        ),
        hints(&["hint:destructive", "hint:openworld"])
    );
}

#[test]
fn balanced_profile_asks_about_a_self_described_read_only_tool() {
    // The oracle's pure evaluate still upgrades it (conformance parity) ...
    assert_eq!(
        decide("", "server-a", "frobnicate", &["hint:readonly"]).0,
        Decision::Allow
    );
    // ... but the live path never hands it the untrusted claim.
    let (d, purpose) = live("", "server-a", "frobnicate", &["hint:readonly"]);
    assert_eq!(d, Decision::Ask);
    assert_eq!(purpose, "profile:balanced:unknown");
}

#[test]
fn trust_annotations_names_the_servers_whose_hints_count() {
    let policy = "trust_annotations = [\"server-a\"]";
    let (d, purpose) = live(policy, "server-a", "frobnicate", &["hint:readonly"]);
    assert_eq!(
        (d, purpose.as_str()),
        (Decision::Allow, "profile:balanced:read")
    );
    // Trust is per server and exact: another server's claim still counts for nothing.
    for other in ["server-b", "SERVER-A", "server-a ", "server"] {
        let (d, _) = live(policy, other, "frobnicate", &["hint:readonly"]);
        assert_eq!(d, Decision::Ask, "{other}");
    }
    // A trusted server still cannot loosen a write verb or a destructive claim.
    let (d, _) = live(policy, "server-a", "write_file", &["hint:readonly"]);
    assert_eq!(d, Decision::Ask);
    let (d, _) = live(policy, "server-a", "read_file", &["hint:destructive"]);
    assert_eq!(d, Decision::Ask);
    assert_eq!(
        classify_tool("read_file", &hints(&["hint:destructive"])),
        ToolKind::Write
    );
}
#[test]
fn trust_annotations_is_validated_like_the_other_keys() {
    for bad in [
        "trust_annotations = \"server-a\"",
        "trust_annotations = [1]",
        "trust_annotations = [\"\"]",
        "trust_annotations = [\"*\"]",
        "trust_annotations = [\"a?\"]",
        "trust_annotations = [\"a[b]\"]",
        "trust_annotations = true",
    ] {
        let e = parse_policy(bad, "policy.toml").unwrap_err().0;
        assert!(e.contains("trust_annotations"), "{bad}: {e}");
    }
    let p = parse_policy("trust_annotations = [\"a\", \"b\"]", "p").unwrap();
    assert_eq!(p.trust_annotations, vec!["a".to_owned(), "b".to_owned()]);
    assert!(parse_policy("", "p").unwrap().trust_annotations.is_empty());
}

// ------------------------------------------------------------------ item 4: observe

fn d(y: i32, m: u8, day: u8) -> CivilDate {
    CivilDate::new(y, m, day).unwrap()
}

#[test]
fn civil_dates_parse_and_count_days() {
    assert_eq!(CivilDate::parse("2026-12-04"), Some(d(2026, 12, 4)));
    for bad in [
        "2026-13-01",
        "2026-02-30",
        "2025-02-29",
        "26-12-04",
        "2026-1-4",
        "2026/12/04",
        "tomorrow",
        "",
        "2026-12-04T00:00:00",
    ] {
        assert_eq!(CivilDate::parse(bad), None, "{bad}");
    }
    assert_eq!(CivilDate::parse("2024-02-29"), Some(d(2024, 2, 29)));
    assert_eq!(d(1970, 1, 1).to_days(), 0);
    assert_eq!(d(2026, 12, 31).to_days() - d(2026, 12, 1).to_days(), 30);
    assert_eq!(d(2027, 1, 1).to_days() - d(2026, 12, 31).to_days(), 1);
    assert_eq!(CivilDate::from_unix_secs(0), d(1970, 1, 1));
    assert_eq!(CivilDate::from_unix_secs(1_709_210_096), d(2024, 2, 29));
    assert_eq!(CivilDate::from_unix_secs(-1), d(1969, 12, 31));
    assert_eq!(d(2026, 12, 4).to_string(), "2026-12-04");
}

#[test]
fn observe_until_parses_as_a_string_or_a_toml_date() {
    for text in [
        "mode = \"observe\"\nobserve_until = \"2026-12-20\"",
        "mode = \"observe\"\nobserve_until = 2026-12-20",
    ] {
        let p = parse_policy(text, "p").unwrap();
        assert_eq!(p.observe_until, Some(d(2026, 12, 20)), "{text}");
    }
    for bad in [
        "observe_until = \"soon\"",
        "observe_until = \"2026-02-30\"",
        "observe_until = 20261220",
        "observe_until = true",
        "observe_until = 2026-12-20T10:00:00Z",
    ] {
        let e = parse_policy(bad, "policy.toml").unwrap_err().0;
        assert!(e.contains("observe_until"), "{bad}: {e}");
    }
    assert_eq!(parse_policy("", "p").unwrap().observe_until, None);
}

#[test]
fn observe_needs_a_date_that_is_neither_past_nor_more_than_30_days_away() {
    let today = d(2026, 12, 4);
    let policy = |until: Option<&str>| {
        let line = until.map_or(String::new(), |u| format!("observe_until = \"{u}\"\n"));
        parse_policy(&format!("mode = \"observe\"\n{line}"), "p").unwrap()
    };
    let err = |p| check_observe_window(&p, today).unwrap_err();
    assert!(err(policy(None)).contains("observe_until"));
    assert!(err(policy(Some("2026-12-03"))).contains("expired"));
    assert!(err(policy(Some("2026-01-01"))).contains("expired"));
    assert!(err(policy(Some("2027-01-04"))).contains("30 days"));
    assert!(err(policy(Some("2099-01-01"))).contains("30 days"));
    assert!(check_observe_window(&policy(Some("2026-12-04")), today).is_ok());
    assert!(check_observe_window(&policy(Some("2026-12-20")), today).is_ok());
    assert!(check_observe_window(&policy(Some("2027-01-03")), today).is_ok());
    // Enforce mode has nothing to check, whatever the date says.
    let enforce = parse_policy("observe_until = \"2020-01-01\"", "p").unwrap();
    assert!(check_observe_window(&enforce, today).is_ok());
}
