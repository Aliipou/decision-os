//! task/decide-tighten red-team fixes (RT-TIGHTEN-01, percent-encoded dot segments).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_decision::{
    Call, Decision, FixedEnv, Flavor, PathConfig, Value, evaluate_closed, has_parent_segment,
    parse_policy, undefined_path_vars,
};

fn posix(vars: &[(&str, &str)]) -> FixedEnv {
    FixedEnv {
        flavor: Flavor::Posix,
        vars: vars
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
    }
}

/// RT-TIGHTEN-01: an empty, blank or relative home, user profile or variable is a policy error.
#[test]
fn empty_blank_or_relative_paths_values_are_refused() {
    for text in [
        "[paths]\nhome = \"\"",
        "[paths]\nhome = \"   \"",
        "[paths]\nhome = \"home/u\"",
        "[paths]\nhome = \"~\"",
        "[paths]\nuser_profile = \"\"",
        "[paths]\nuser_profile = \" \\t\"",
        "[paths]\nuser_profile = \"Users\\\\u\"",
        "[paths]\nvars = { P = \"\" }",
        "[paths]\nvars = { P = \"  \" }",
        "[paths]\nvars = { P = \"src\" }",
        "[paths]\nvars = { P = \"../x\" }",
    ] {
        assert!(parse_policy(text, "p").is_err(), "{text}");
    }
    for text in [
        "[paths]\nhome = \"/home/u\"",
        "[paths]\nuser_profile = 'C:\\Users\\u'",
        "[paths]\nuser_profile = \"C:/Users/u\"",
        "[paths]\nuser_profile = '\\\\server\\share\\u'",
        "[paths]\nvars = { P = \"/srv/p\" }",
    ] {
        assert!(parse_policy(text, "p").is_ok(), "{text}");
    }
}

/// An empty, blank or relative HOME or USERPROFILE from the process counts as not set.
#[test]
fn an_unusable_process_home_is_not_set() {
    for bad in ["", "  ", "relative/home", "~"] {
        let env = PathConfig::default().env(Flavor::Posix, &|_| Some(bad.to_owned()));
        assert!(env.vars.is_empty(), "{bad:?} -> {:?}", env.vars);
    }
    let env = PathConfig::default().env(Flavor::Posix, &|_| Some("/home/u".to_owned()));
    assert_eq!(env.vars.len(), 2);
}

/// An empty value in the environment is undefined for the policy check: a `~` deny rule then
/// fails the policy instead of matching the root.
#[test]
fn an_empty_home_in_the_environment_is_undefined() {
    let p = parse_policy(
        "[[rule]]\ntool = \"*\"\nargs = { path = \"~/secret/*\" }\ndecision = \"deny\"\n\n[[rule]]\ntool = \"*\"\nargs = { path = \"/d/$P/*\" }\ndecision = \"deny\"\n",
        "p",
    )
    .unwrap();
    let bad = undefined_path_vars(&p, &posix(&[("HOME", ""), ("P", " ")]));
    assert_eq!(bad.len(), 2, "{bad:?}");
    assert!(undefined_path_vars(&p, &posix(&[("HOME", "/h"), ("P", "/p")])).is_empty());
}

/// Percent-encoded dot segments in a file URI are `..` (Ask).
#[test]
fn percent_encoded_dot_segments_in_file_uris_ask() {
    let env = posix(&[]);
    for s in [
        "file:///tmp/%2e%2e/etc/passwd",
        "file:///tmp/%2E%2E/etc/passwd",
        "file:///tmp/%2e%2E/x",
        "file:///tmp/.%2e/x",
        "file:///tmp/%2e./x",
        "FILE:///tmp/%2e%2e/x",
        "file:///tmp/a%2f%2e%2e%2fb",
        "file:///tmp/a%5c..%5cb",
    ] {
        assert!(has_parent_segment(s, &env), "{s}");
        let pol = parse_policy("[[rule]]\ntool = \"*\"\ndecision = \"allow\"\n", "p").unwrap();
        let a = Value::Object(vec![("uri".into(), Value::Str(s.into()))]);
        let call = Call {
            client: "c",
            server: "s",
            tool: "read_file",
            model: None,
            args: Some(&a),
            hints: &[],
        };
        assert_eq!(
            evaluate_closed(&pol, &call, &[], &env).decision,
            Decision::Ask,
            "{s}"
        );
    }
    for s in [
        "file:///tmp/%2e/x",
        "file:///tmp/a%2eb",
        "file:///tmp/%2e%2e%2e/x",
    ] {
        assert!(!has_parent_segment(s, &env), "{s}");
    }
}
