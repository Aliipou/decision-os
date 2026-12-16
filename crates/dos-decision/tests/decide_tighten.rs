//! task/decide-tighten (design/decide-tighten.md): the closed-world wrapper the live gateway
//! uses. `evaluate` stays the oracle-parity reference; `evaluate_closed` only ever moves a
//! verdict toward Ask.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_decision::{
    Call, Decision, FixedEnv, Flavor, GatewayPolicy, PathConfig, Value, evaluate, evaluate_closed,
    has_parent_segment, learned_key, parse_policy, undefined_path_vars,
};
use proptest::prelude::*;

fn posix(vars: &[(&str, &str)]) -> FixedEnv {
    FixedEnv {
        flavor: Flavor::Posix,
        vars: vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
    }
}

fn args(pairs: &[(&str, &str)]) -> Value {
    Value::Object(
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), Value::Str((*v).to_owned())))
            .collect(),
    )
}

fn decide(
    policy: &str,
    client: &str,
    tool: &str,
    a: Option<&Value>,
    hints: &[&str],
    learned: &[(String, String)],
    env: &FixedEnv,
) -> Decision {
    let p = parse_policy(policy, "policy.toml").unwrap();
    let hints: Vec<String> = hints.iter().map(|h| (*h).to_owned()).collect();
    let call = Call {
        client,
        server: "srv",
        tool,
        model: None,
        args: a,
        hints: &hints,
    };
    evaluate_closed(&p, &call, learned, env).decision
}

// ------------------------------------------------------------------ item 2: unknown -> ask

#[test]
fn a_readonly_hint_never_upgrades_an_unclassified_tool() {
    let env = posix(&[]);
    for hint in ["hint:readonly", "HINT:READONLY"] {
        assert_eq!(
            decide(
                "profile = \"balanced\"",
                "a",
                "frobnicate",
                None,
                &[hint],
                &[],
                &env
            ),
            Decision::Ask,
            "{hint}"
        );
    }
    // the parity function still follows the oracle (the hint upgrades); the live path does not
    let p = parse_policy("profile = \"balanced\"", "p").unwrap();
    let hints = vec!["hint:readonly".to_owned()];
    let call = Call {
        client: "a",
        server: "srv",
        tool: "frobnicate",
        model: None,
        args: None,
        hints: &hints,
    };
    assert_eq!(evaluate(&p, &call, &[], &env).decision, Decision::Allow);
}

#[test]
fn no_profile_allows_an_unclassified_tool() {
    let env = posix(&[]);
    for profile in ["open", "balanced", "strict"] {
        let pol = format!("profile = \"{profile}\"");
        assert_eq!(
            decide(&pol, "a", "frobnicate", None, &[], &[], &env),
            Decision::Ask,
            "{profile}"
        );
    }
    // a name that says what it does keeps the profile behaviour
    assert_eq!(
        decide(
            "profile = \"open\"",
            "a",
            "write_file",
            None,
            &[],
            &[],
            &env
        ),
        Decision::Allow
    );
    assert_eq!(
        decide(
            "profile = \"balanced\"",
            "a",
            "read_file",
            None,
            &[],
            &[],
            &env
        ),
        Decision::Allow
    );
    // a destructive hint still counts (it only moves toward ask)
    assert_eq!(
        decide(
            "profile = \"balanced\"",
            "a",
            "read_file",
            None,
            &["hint:destructive"],
            &[],
            &env
        ),
        Decision::Ask
    );
}

#[test]
fn an_explicit_rule_still_allows_an_unclassified_tool() {
    let env = posix(&[]);
    let pol = "[[rule]]\ntool = \"frobnicate\"\ndecision = \"allow\"\n";
    assert_eq!(
        decide(pol, "a", "frobnicate", None, &[], &[], &env),
        Decision::Allow
    );
}

// ------------------------------------------------------------------ item 4: `..`

const TMP_ALLOW: &str =
    "[[rule]]\ntool = \"write_file\"\nargs = { path = \"/tmp/*\" }\ndecision = \"allow\"\n";

#[test]
fn a_dotdot_path_is_never_auto_allowed() {
    let env = posix(&[("UP", "../..")]);
    for p in [
        "/tmp/link/../x",
        "/tmp/a/../../etc/passwd",
        "/tmp/..",
        "/tmp/$UP/etc",
        "/tmp/${UP}/etc",
    ] {
        let a = args(&[("path", p)]);
        assert_eq!(
            decide(TMP_ALLOW, "a", "write_file", Some(&a), &[], &[], &env),
            Decision::Ask,
            "{p}"
        );
    }
    // no `..`: the rule allows
    let a = args(&[("path", "/tmp/x")]);
    assert_eq!(
        decide(TMP_ALLOW, "a", "write_file", Some(&a), &[], &[], &env),
        Decision::Allow
    );
    // a dot segment that is not `..`, or `..` inside a name, is not a parent segment
    for p in ["/tmp/./x", "/tmp/x..y", "/tmp/...", "/tmp/a..b/c"] {
        let a = args(&[("path", p)]);
        assert_eq!(
            decide(TMP_ALLOW, "a", "write_file", Some(&a), &[], &[], &env),
            Decision::Allow,
            "{p}"
        );
    }
}

#[test]
fn a_dotdot_path_is_not_allowed_by_a_profile_or_a_learned_choice() {
    let env = posix(&[]);
    let a = args(&[("path", "/home/u/proj/link/../../.ssh/id_rsa")]);
    assert_eq!(
        decide(
            "profile = \"balanced\"",
            "a",
            "read_file",
            Some(&a),
            &[],
            &[],
            &env
        ),
        Decision::Ask
    );
    let learned = vec![(learned_key("a", "srv", "write_file"), "allow".to_owned())];
    assert_eq!(
        decide("", "a", "write_file", Some(&a), &[], &learned, &env),
        Decision::Ask
    );
    // nested and Windows-separated values count too
    let nested = Value::Object(vec![(
        "files".to_owned(),
        Value::Array(vec![Value::Str(r"C:\tmp\a\..\..\Windows".to_owned())]),
    )]);
    assert_eq!(
        decide(
            "profile = \"balanced\"",
            "a",
            "read_file",
            Some(&nested),
            &[],
            &[],
            &env
        ),
        Decision::Ask
    );
}

#[test]
fn a_deny_on_a_dotdot_path_stays_a_deny() {
    let env = posix(&[]);
    let pol =
        "[[rule]]\ntool = \"write_file\"\nargs = { path = \"/etc/*\" }\ndecision = \"deny\"\n";
    let a = args(&[("path", "/tmp/../etc/passwd")]);
    assert_eq!(
        decide(pol, "a", "write_file", Some(&a), &[], &[], &env),
        Decision::Deny
    );
}

#[test]
fn has_parent_segment_cases() {
    let env = posix(&[("UP", ".."), ("OK", "fine")]);
    assert!(has_parent_segment("..", &env));
    assert!(has_parent_segment("a/../b", &env));
    assert!(has_parent_segment(r"a\..\b", &env));
    assert!(has_parent_segment("file:///tmp/../x", &env));
    assert!(has_parent_segment("/x/$UP/y", &env));
    assert!(!has_parent_segment("/x/$OK/y", &env));
    assert!(!has_parent_segment("a..b", &env));
    assert!(!has_parent_segment("", &env));
}

// ------------------------------------------------------------------ item 3: [paths]

#[test]
fn paths_table_parses_and_builds_the_environment() {
    let p = parse_policy(
        "[paths]\nhome = \"/home/alice\"\nuser_profile = 'C:\\Users\\alice'\nvars = { PROJ = \"/src\" }\n",
        "policy.toml",
    )
    .unwrap();
    assert_eq!(
        p.paths,
        PathConfig {
            home: Some("/home/alice".into()),
            user_profile: Some(r"C:\Users\alice".into()),
            vars: vec![("PROJ".into(), "/src".into())],
        }
    );
    // the lookup is never consulted for what [paths] sets, and only for HOME and USERPROFILE
    let asked = std::cell::RefCell::new(Vec::new());
    let env = p.paths.env(Flavor::Posix, &|k| {
        asked.borrow_mut().push(k.to_owned());
        Some("/elsewhere".into())
    });
    assert!(asked.borrow().is_empty(), "{:?}", asked.borrow());
    assert!(env.vars.contains(&("HOME".into(), "/home/alice".into())));
    assert!(env.vars.contains(&("PROJ".into(), "/src".into())));
    let env = PathConfig::default().env(Flavor::Posix, &|k| {
        asked.borrow_mut().push(k.to_owned());
        None
    });
    assert!(env.vars.is_empty());
    let mut seen = asked.borrow().clone();
    seen.sort();
    assert_eq!(seen, vec!["HOME".to_owned(), "USERPROFILE".to_owned()]);
    // the default policy has no [paths]
    assert_eq!(GatewayPolicy::default().paths, PathConfig::default());
}

#[test]
fn bad_paths_tables_are_policy_errors() {
    for text in [
        "paths = 1",
        "[paths]\nhome = 1",
        "[paths]\nuser_profile = []",
        "[paths]\nvars = 1",
        "[paths]\nvars = { X = 1 }",
        "[paths]\nvars = { \"A-B\" = \"x\" }",
        "[paths]\nvars = { \"1A\" = \"x\" }",
        "[paths]\nvars = { HOME = \"/x\" }",
        "[paths]\nvars = { userprofile = \"/x\" }",
        "[paths]\nvars = { HOMEPATH = \"/x\" }",
        "[paths]\nother = \"x\"",
    ] {
        assert!(parse_policy(text, "p").is_err(), "{text}");
    }
}

#[test]
fn a_pattern_with_an_unlisted_variable_is_reported() {
    let p = parse_policy(
        "[[rule]]\ntool = \"*\"\nargs = { path = \"/data/$SECRET_DIR/*\" }\ndecision = \"deny\"\n\n[[rule]]\ntool = \"*\"\nargs = { path = \"~/x/*\" }\ndecision = \"deny\"\n",
        "p",
    )
    .unwrap();
    let env = posix(&[]);
    let bad = undefined_path_vars(&p, &env);
    assert_eq!(bad.len(), 2, "{bad:?}");
    assert!(bad[0].contains("/data/$SECRET_DIR/*"), "{bad:?}");
    let env = posix(&[("SECRET_DIR", "/s"), ("HOME", "/h")]);
    assert!(undefined_path_vars(&p, &env).is_empty());
    // a non-path pattern is plain text, never expanded: no variables in it
    let p = parse_policy(
        "[[rule]]\ntool = \"*\"\nargs = { q = \"$HOME/x*\" }\ndecision = \"allow\"\n",
        "p",
    )
    .unwrap();
    assert!(undefined_path_vars(&p, &posix(&[])).is_empty());
    // Windows: %NAME% counts as well
    let p = parse_policy(
        "[[rule]]\ntool = \"*\"\nargs = { path = 'C:\\%APPDATA%\\*' }\ndecision = \"deny\"\n",
        "p",
    )
    .unwrap();
    let nt = FixedEnv {
        flavor: Flavor::Nt,
        vars: Vec::new(),
    };
    assert_eq!(undefined_path_vars(&p, &nt).len(), 1);
}

// ------------------------------------------------------------------ item 1: per agent

#[test]
fn a_choice_learned_for_one_agent_is_not_used_for_another() {
    let env = posix(&[]);
    let learned = vec![(learned_key("a", "srv", "frobnicate"), "allow".to_owned())];
    assert_eq!(
        decide("", "a", "frobnicate", None, &[], &learned, &env),
        Decision::Allow
    );
    assert_eq!(
        decide("", "b", "frobnicate", None, &[], &learned, &env),
        Decision::Ask
    );
}

fn name() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("a".to_owned()),
        Just("b".to_owned()),
        Just("*".to_owned()),
        "[a-z|%]{1,4}"
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Agent A's choices never change agent B's decision.
    #[test]
    fn prop_other_agents_choices_never_change_a_decision(
        a in name(), b in name(), tool in prop_oneof![Just("frobnicate"), Just("read_file"), Just("write_file")],
        choice in prop_oneof![Just("allow"), Just("deny")],
        profile in prop_oneof![Just("open"), Just("balanced"), Just("strict")],
    ) {
        prop_assume!(a != b && a != "*" && b != "*");
        let env = posix(&[]);
        let pol = format!("profile = \"{profile}\"");
        let learned = vec![(learned_key(&a, "srv", tool), choice.to_owned())];
        prop_assert_eq!(
            decide(&pol, &b, tool, None, &[], &learned, &env),
            decide(&pol, &b, tool, None, &[], &[], &env)
        );
    }

    /// The closed wrapper is never more permissive than the parity function.
    #[test]
    fn prop_closed_never_more_permissive(
        tool in prop_oneof![Just("frobnicate"), Just("read_file"), Just("write_file"), Just("list_x")],
        path in "(/tmp|/etc|~|\\.\\.|\\$UP|[a-z]{1,3})(/(\\.\\.|[a-z]{1,3}|\\.)){0,3}",
        hint in prop_oneof![Just(""), Just("hint:readonly"), Just("hint:destructive")],
        profile in prop_oneof![Just("open"), Just("balanced"), Just("strict")],
        learned_choice in prop_oneof![Just(""), Just("allow"), Just("deny")],
    ) {
        let env = posix(&[("UP", ".."), ("HOME", "/home/u")]);
        let pol = format!("profile = \"{profile}\"\n\n{TMP_ALLOW}");
        let p = parse_policy(&pol, "p").unwrap();
        let hints: Vec<String> = if hint.is_empty() { vec![] } else { vec![hint.to_owned()] };
        let learned = if learned_choice.is_empty() {
            vec![]
        } else {
            vec![(learned_key("a", "srv", tool), learned_choice.to_owned())]
        };
        let a = args(&[("path", &path)]);
        let call = Call { client: "a", server: "srv", tool, model: None, args: Some(&a), hints: &hints };
        let parity = evaluate(&p, &call, &learned, &env).decision;
        let closed = evaluate_closed(&p, &call, &learned, &env).decision;
        let rank = |d: Decision| match d { Decision::Deny => 0, Decision::Ask => 1, Decision::Allow => 2 };
        prop_assert!(rank(closed) <= rank(parity), "{:?} vs {:?}", closed, parity);
        if parity == Decision::Deny {
            prop_assert_eq!(closed, Decision::Deny);
        }
        if has_parent_segment(&path, &env) {
            prop_assert_ne!(closed, Decision::Allow);
        }
    }
}
