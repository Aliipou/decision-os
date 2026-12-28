//! task/decide-tighten (design/decide-tighten.md, design/theory-gap.md F1, F8, F9, E2, E3):
//! per-agent learned choices, unknown means ask, and no path-pattern ALLOW through `..`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use dos_decision::{
    Call, Decision, FixedEnv, Flavor, GatewayPolicy, Match, Source, Value, evaluate, learned_key,
    parse_policy,
};
use proptest::prelude::*;

fn env() -> FixedEnv {
    FixedEnv {
        flavor: Flavor::Posix,
        vars: vec![("HOME".into(), "/home/u".into())],
    }
}

fn obj(pairs: &[(&str, &str)]) -> Value {
    Value::Object(
        pairs
            .iter()
            .map(|(k, v)| ((*k).into(), Value::Str((*v).into())))
            .collect(),
    )
}

fn eval(
    p: &GatewayPolicy,
    client: &str,
    tool: &str,
    args: &Value,
    hints: &[String],
    learned: &[(String, String)],
) -> Match {
    let call = Call {
        client,
        server: "fs",
        tool,
        model: None,
        args: Some(args),
        hints,
    };
    evaluate(p, &call, learned, &env())
}

fn empty() -> Value {
    Value::Object(Vec::new())
}

// ------------------------------------------------------------ 1. per-agent learned choices

#[test]
fn a_legacy_all_agents_allow_asks_again() {
    let p = parse_policy("profile = \"strict\"", "p").unwrap();
    let learned = [(learned_key("*", "fs", "move_file"), "allow".to_owned())];
    let m = eval(&p, "claude-code", "move_file", &empty(), &[], &learned);
    assert_eq!(m.decision, Decision::Ask, "{m:?}");
    assert_eq!(m.source, Source::Learned);
    assert!(m.reason.contains("every agent"), "{}", m.reason);
}

#[test]
fn a_legacy_all_agents_allow_does_not_lift_an_explicit_allow_rule_to_ask_for_others() {
    // The legacy entry asks; a client-specific choice still decides for its own client.
    let p = parse_policy("profile = \"strict\"", "p").unwrap();
    let learned = [
        (learned_key("*", "fs", "move_file"), "allow".to_owned()),
        (learned_key("cursor", "fs", "move_file"), "allow".to_owned()),
    ];
    assert_eq!(
        eval(&p, "cursor", "move_file", &empty(), &[], &learned).decision,
        Decision::Allow
    );
    assert_eq!(
        eval(&p, "codex", "move_file", &empty(), &[], &learned).decision,
        Decision::Ask
    );
}

#[test]
fn a_legacy_all_agents_deny_still_denies() {
    let p = parse_policy("profile = \"open\"", "p").unwrap();
    let learned = [(learned_key("*", "fs", "write_file"), "deny".to_owned())];
    assert_eq!(
        eval(&p, "c", "write_file", &empty(), &[], &learned).decision,
        Decision::Deny
    );
}

#[test]
fn a_client_named_star_gets_no_learned_allow() {
    let p = parse_policy("profile = \"strict\"", "p").unwrap();
    let learned = [(learned_key("*", "fs", "move_file"), "allow".to_owned())];
    assert_eq!(
        eval(&p, "*", "move_file", &empty(), &[], &learned).decision,
        Decision::Ask
    );
}

proptest! {
    /// One agent's "always allow" never allows anything for another agent.
    #[test]
    fn learned_allow_is_per_agent(
        a in "[a-z*|%-]{1,8}",
        b in "[a-z*|%-]{1,8}",
        tool in "[a-z_]{1,10}",
        profile in prop::sample::select(vec!["strict", "balanced", ""]),
    ) {
        prop_assume!(a != b);
        let text = if profile.is_empty() { String::new() } else { format!("profile = \"{profile}\"") };
        let p = parse_policy(&text, "p").unwrap();
        let learned = [(learned_key(&a, "fs", &tool), "allow".to_owned())];
        let without = eval(&p, &b, &tool, &empty(), &[], &[]);
        let with = eval(&p, &b, &tool, &empty(), &[], &learned);
        if a == "*" {
            // a legacy all-agents allow is never a grant: it asks every agent to re-confirm
            prop_assert_eq!(with.decision, Decision::Ask);
        } else {
            prop_assert_eq!(with.decision, without.decision);
            prop_assert_ne!(with.source, Source::Learned);
        }
        // and it does apply to its own agent, unless that agent is the legacy wildcard
        let own = eval(&p, &a, &tool, &empty(), &[], &learned);
        if a == "*" {
            prop_assert_ne!(own.decision, Decision::Allow);
        } else {
            prop_assert_eq!(own.decision, Decision::Allow);
        }
    }
}

// --------------------------------------------------------------- 2. unknown means ask

#[test]
fn the_default_profile_asks_for_everything_not_granted() {
    let p = parse_policy("", "p").unwrap();
    for tool in ["read_file", "list_directory", "write_file", "frobnicate"] {
        let m = eval(&p, "c", tool, &empty(), &[], &[]);
        assert_eq!(m.decision, Decision::Ask, "{tool}: {m:?}");
        assert_eq!(m.source, Source::Profile);
    }
    assert_eq!(GatewayPolicy::default().profile.as_str(), "strict");
    // an explicit rule is a positive grant
    let p = parse_policy(
        "[[rule]]\ntool = \"read_file\"\ndecision = \"allow\"\n",
        "p",
    )
    .unwrap();
    assert_eq!(
        eval(&p, "c", "read_file", &empty(), &[], &[]).decision,
        Decision::Allow
    );
}

#[test]
fn balanced_is_opt_in_and_never_allows_on_a_server_hint_alone() {
    let p = parse_policy("profile = \"balanced\"", "p").unwrap();
    assert_eq!(
        eval(&p, "c", "read_file", &empty(), &[], &[]).decision,
        Decision::Allow
    );
    let ro = [String::from("hint:readonly")];
    let m = eval(&p, "c", "frobnicate", &empty(), &ro, &[]);
    assert_eq!(m.decision, Decision::Ask, "{m:?}");
    assert_eq!(m.purpose, "profile:balanced:read");
}

#[test]
fn open_never_allows_an_unclassified_tool() {
    let p = parse_policy("profile = \"open\"", "p").unwrap();
    assert_eq!(
        eval(&p, "c", "write_file", &empty(), &[], &[]).decision,
        Decision::Allow
    );
    for hints in [vec![], vec![String::from("hint:readonly")]] {
        let m = eval(&p, "c", "frobnicate", &empty(), &hints, &[]);
        assert_eq!(m.decision, Decision::Ask, "{hints:?}: {m:?}");
    }
}

// ------------------------------------------------------------ 4. `..` and path patterns

#[test]
fn dotdot_through_a_possible_symlink_is_not_allowed_by_a_path_rule() {
    let p = parse_policy(
        "[[rule]]\ntool = \"write_file\"\nargs = { path = [\"./projects/*\", \"~/projects/*\"] }\ndecision = \"allow\"\n",
        "p",
    )
    .unwrap();
    for path in [
        "projects/link/../x",
        "./projects/link/../x",
        "~/projects/link/../x",
        "/home/u/projects/a/../b",
        "~/projects/a/b/../../c",
    ] {
        let m = eval(&p, "c", "write_file", &obj(&[("path", path)]), &[], &[]);
        assert_eq!(m.decision, Decision::Ask, "{path}: {m:?}");
        assert!(m.reason.contains(".."), "{path}: {}", m.reason);
    }
    // without `..` the rule still allows
    for path in ["projects/x", "~/projects/x", "/home/u/projects/a/b"] {
        assert_eq!(
            eval(&p, "c", "write_file", &obj(&[("path", path)]), &[], &[]).decision,
            Decision::Allow,
            "{path}"
        );
    }
}

#[test]
fn dotdot_can_still_be_denied() {
    let p = parse_policy(
        "[[rule]]\ntool = \"write_file\"\nargs = { path = \"./projects/*\" }\ndecision = \"allow\"\n\n[[rule]]\ntool = \"write_file\"\nargs = { path = \"*link*\" }\ndecision = \"deny\"\n\n[[rule]]\ntool = \"write_file\"\nargs = { path = \"projects/x\" }\ndecision = \"deny\"\n",
        "p",
    )
    .unwrap();
    let m = eval(
        &p,
        "c",
        "write_file",
        &obj(&[("path", "projects/link/../x")]),
        &[],
        &[],
    );
    assert_eq!(m.decision, Decision::Deny, "{m:?}");
    // a first-matching deny rule on a `..` path is unchanged
    let p = parse_policy(
        "[[rule]]\ntool = \"write_file\"\nargs = { path = \"~/.ssh/*\" }\ndecision = \"deny\"\n",
        "p",
    )
    .unwrap();
    assert_eq!(
        eval(
            &p,
            "c",
            "write_file",
            &obj(&[("path", "~/projects/../.ssh/id")]),
            &[],
            &[]
        )
        .decision,
        Decision::Deny
    );
}

#[test]
fn a_non_path_allow_rule_is_not_affected_by_dotdot() {
    let p = parse_policy(
        "[[rule]]\ntool = \"write_file\"\nargs = { path = \"*\" }\ndecision = \"allow\"\n",
        "p",
    )
    .unwrap();
    assert_eq!(
        eval(
            &p,
            "c",
            "write_file",
            &obj(&[("path", "projects/link/../x")]),
            &[],
            &[]
        )
        .decision,
        Decision::Allow
    );
}
