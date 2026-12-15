//! Red team for task/decide-tighten: attempts on `evaluate_closed` (expected to hold).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use dos_decision::{
    Call, Decision, FixedEnv, Flavor, Value, evaluate, evaluate_closed, parse_policy,
};
use proptest::prelude::*;

fn env(flavor: Flavor) -> FixedEnv {
    FixedEnv {
        flavor,
        vars: vec![
            ("HOME".into(), "/home/u".into()),
            ("USERPROFILE".into(), "C:\\Users\\u".into()),
            ("UP".into(), "..".into()),
            ("PARTS".into(), "a/../b".into()),
        ],
    }
}

fn verdict(policy: &str, tool: &str, a: &Value, flavor: Flavor) -> Decision {
    let p = parse_policy(policy, "p").unwrap();
    let h: Vec<String> = vec![];
    let call = Call {
        client: "c",
        server: "s",
        tool,
        model: None,
        args: Some(a),
        hints: &h,
    };
    evaluate_closed(&p, &call, &[], &env(flavor)).decision
}

const ALLOW_ALL: &str = "[[rule]]\ntool = \"*\"\ndecision = \"allow\"\n";

fn wrap(s: &str, shape: usize) -> Value {
    let leaf = Value::Str(s.to_owned());
    match shape {
        0 => Value::Object(vec![("p".into(), leaf)]),
        1 => Value::Object(vec![("p".into(), Value::Array(vec![Value::Int(1), leaf]))]),
        2 => Value::Object(vec![(
            "p".into(),
            Value::Object(vec![("k".into(), Value::Array(vec![leaf]))]),
        )]),
        _ => {
            let mut v = leaf;
            for _ in 0..500 {
                v = Value::Array(vec![v]);
            }
            Value::Object(vec![("p".into(), v)])
        }
    }
}

#[test]
fn dotdot_forms_are_asked_in_every_shape_and_flavor() {
    for flavor in [Flavor::Posix, Flavor::Nt] {
        for s in [
            "..",
            "a/..",
            "a/../b",
            "a\\..\\b",
            "a/..\\b",
            "file:///a/../b",
            "http://h/a/../b",
            "$UP/x",
            "${UP}/x",
            "%UP%/x",
            "~/../x",
            "/x/$PARTS",
            "x//..//y",
        ] {
            for shape in 0..4 {
                let d = verdict(ALLOW_ALL, "read_file", &wrap(s, shape), flavor);
                // `$UP` / `%UP%` only expand in their own flavour; the other is a plain name.
                let plain = matches!(
                    (flavor, s),
                    (Flavor::Posix, "%UP%/x") | (Flavor::Nt, "${UP}/x") | (Flavor::Nt, "$UP/x")
                );
                if plain {
                    continue;
                }
                assert_eq!(d, Decision::Ask, "{flavor:?} {s:?} shape {shape}");
            }
        }
    }
}

fn dec(i: u8) -> &'static str {
    ["allow", "ask", "deny"][usize::from(i % 3)]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]
    #[test]
    fn closed_never_loosens(
        d1 in 0u8..3, d2 in 0u8..3, profile in 0u8..3,
        tool in "[a-zA-Z_]{1,12}",
        hint in prop::sample::select(vec!["", "hint:readonly", "HINT:ReadOnly", "hint:destructive"]),
        arg in "[a-z./\\\\$~%]{0,10}",
        learned_choice in prop::sample::select(vec!["", "allow", "deny", "junk"]),
        learned_client in prop::sample::select(vec!["c", "*", "C", "d"]),
    ) {
        let pol = format!(
            "profile = \"{}\"\n[[rule]]\ntool = \"{}*\"\ndecision = \"{}\"\n[[rule]]\ntool = \"*\"\nargs = {{ p = \"/x/*\" }}\ndecision = \"{}\"\n",
            ["open", "balanced", "strict"][usize::from(profile)],
            tool.chars().next().unwrap(),
            dec(d1),
            dec(d2)
        );
        let p = parse_policy(&pol, "p").unwrap();
        let hints: Vec<String> = if hint.is_empty() { vec![] } else { vec![hint.to_owned()] };
        let a = Value::Object(vec![("p".into(), Value::Str(arg))]);
        let call = Call { client: "c", server: "s", tool: &tool, model: None, args: Some(&a), hints: &hints };
        let learned: Vec<(String, String)> = if learned_choice.is_empty() { vec![] } else {
            vec![(dos_decision::learned_key(learned_client, "s", &tool), learned_choice.to_owned())]
        };
        let e = env(Flavor::Posix);
        let base = evaluate(&p, &call, &learned, &e).decision;
        let closed = evaluate_closed(&p, &call, &learned, &e).decision;
        // against the oracle with hints as given: Deny stays Deny, Ask never becomes Allow
        let ok = closed == base || (base == Decision::Allow && closed == Decision::Ask);
        prop_assert!(ok, "base {base:?} closed {closed:?}");
    }
}
