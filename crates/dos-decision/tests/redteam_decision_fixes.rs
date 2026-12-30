//! Extra coverage for the RT-DEC-01/03/04 fixes (valid TOML 1.0 stays accepted, more 1.1
//! syntax rejected, deny leaf matching, learned key format).
#![allow(clippy::unwrap_used)]
use dos_decision::*;

fn posix() -> FixedEnv {
    FixedEnv {
        flavor: Flavor::Posix,
        vars: vec![],
    }
}

#[test]
fn valid_toml_1_0_still_accepted() {
    for doc in [
        "profile = \"strict\" # caf\u{e9} comment\n",
        "[[rule]]\ntool = \"*\"\nargs = { path = \"/etc/*\", x = [\"a\",\n \"b\"] }\ndecision = \"deny\"\n",
        "[[rule]]\ntool = \"a\\tb\\u0041\\\"\"\ndecision = \"deny\"\n",
        "[[rule]]\ntool = 'C:\\x\\e'\nreason = 'a # b {'\ndecision = \"allow\"\n",
        "[[rule]]\nreason = \"\"\"multi\n\\\n  line \\\\x\"\"\"\ndecision = \"deny\"\n",
        "[[rule]]\ntool = \"caf\u{e9}\"\ndecision = \"allow\"\n",
    ] {
        let r = parse_policy(doc, "p");
        assert!(r.is_ok(), "valid TOML 1.0 rejected: {doc:?}: {r:?}");
    }
}

#[test]
fn more_toml_1_1_syntax_rejected() {
    for doc in [
        "profile = \"\\e[1mstrict\"",
        "[[rule]]\ndecision = \"deny\"\nargs = { path = \"/etc/*\", }\n",
        "[[rule]]\ndecision = \"deny\"\nargs = { path = \"/etc/*\" # c\n}\n",
        "[[rule]]\nreason = \"\"\"a \\x41\"\"\"\ndecision = \"deny\"\n",
        "x = 07:32\n",
        "caf\u{e9} = 1\n",
    ] {
        assert!(parse_policy(doc, "p").is_err(), "accepted: {doc:?}");
    }
}

#[test]
fn deny_matches_nested_string_leaves_allow_unchanged() {
    let args = Value::Object(vec![(
        "path".into(),
        Value::Object(vec![(
            "a".into(),
            Value::Array(vec![Value::Int(1), Value::Str("/etc/shadow".into())]),
        )]),
    )]);
    let call = Call {
        client: "c",
        server: "fs",
        tool: "t",
        model: None,
        args: Some(&args),
        hints: &[],
    };
    let rule = |d: &str| {
        parse_policy(
            &format!(
                "[[rule]]\ntool = \"*\"\nargs = {{ path = \"/etc/*\" }}\ndecision = \"{d}\"\n"
            ),
            "p",
        )
        .unwrap()
    };
    let env = posix();
    assert_eq!(
        evaluate(&rule("deny"), &call, &[], &env).decision,
        Decision::Deny
    );
    // An allow rule does not gain leaf matching.
    assert_ne!(
        evaluate(&rule("allow"), &call, &[], &env).source,
        Source::Policy
    );
}

#[test]
fn learned_key_injective_and_old_format_kept() {
    assert_eq!(
        learned_key("*", "github", "create_issue"),
        "*|github|create_issue"
    );
    assert_ne!(learned_key("a|b", "c", "d"), learned_key("a", "b|c", "d"));
    assert_ne!(learned_key("a%7Cb", "c", "d"), learned_key("a|b", "c", "d"));
}
