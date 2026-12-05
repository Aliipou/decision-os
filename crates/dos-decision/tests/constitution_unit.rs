//! Layer 0 spellings, typed DEFER reasons and learned-choice precedence
//! (`design/constitution.md`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use dos_core::defer::DeferReason;
use dos_core::verdict::Verdict;
use dos_decision::{
    Call, ControlPaths, Decision, FixedEnv, Flavor, Layer, Value, decide, parse_policy,
    select_permissible,
};

fn env() -> FixedEnv {
    FixedEnv {
        flavor: Flavor::Posix,
        vars: vec![("HOME".into(), "/home/u".into())],
    }
}

fn obj(k: &str, v: &str) -> Value {
    Value::Object(vec![(k.into(), Value::Str(v.into()))])
}

fn call<'a>(tool: &'a str, args: &'a Value) -> Call<'a> {
    Call {
        client: "c",
        server: "fs",
        tool,
        model: None,
        args: Some(args),
        hints: &[],
    }
}

fn l(k: &str, v: &str) -> (String, String) {
    (k.to_string(), v.to_string())
}

#[test]
fn layer0_denies_control_paths_in_every_spelling_even_with_an_allow_rule_and_learned_allow() {
    let e = env();
    let cp = ControlPaths::new("/home/u/.decision-os", &e);
    let p = parse_policy(
        "profile = \"open\"\n[[rule]]\ntool = \"*\"\nargs = { path = \"/home/u/.decision-os/*\" }\ndecision = \"allow\"\n",
        "p",
    )
    .unwrap();
    let learned = [l("*|fs|write_file", "allow"), l("c|fs|write_file", "allow")];
    for path in [
        "/home/u/.decision-os/policy.toml",
        "~/.decision-os/learned.json",
        "/home/u/x/../.decision-os/keys/audit.key",
        "file:///home/u/.decision-os/audit.jsonl",
        "/HOME/U/.DECISION-OS/policy.toml",
        "../../.decision-os/policy.toml",
        "/home/u/.decision-os",
        "/home/u/.decision-os/",
    ] {
        let a = obj("path", path);
        let d = decide(&p, &call("write_file", &a), &learned, &cp, &e);
        assert_eq!(
            (d.decision, d.layer),
            (Decision::Deny, Layer::Axioms),
            "{path}"
        );
        assert_eq!(d.defer, None);
        assert!(d.reason.contains("A0.1"), "{}", d.reason);
    }
    // nested inside arrays and objects, and as a member name
    let nested = Value::Object(vec![(
        "ops".into(),
        Value::Array(vec![obj("dst", "~/.decision-os/policy.toml")]),
    )]);
    assert_eq!(
        decide(&p, &call("write_file", &nested), &[], &cp, &e).decision,
        Decision::Deny
    );
    let key = obj("/home/u/.decision-os/learned.json", "x");
    assert_eq!(
        decide(&p, &call("write_file", &key), &[], &cp, &e).decision,
        Decision::Deny
    );
    // an ordinary path is decided by layer 1
    let ok = obj("path", "/home/u/projects/a.txt");
    let d = decide(&p, &call("write_file", &ok), &[], &cp, &e);
    assert_eq!((d.decision, d.layer), (Decision::Allow, Layer::Policy));
    // a sibling whose name only starts with the home's name is not the home
    let near = obj("path", "/home/u/.decision-os-backup/a.txt");
    assert_eq!(
        decide(&p, &call("write_file", &near), &[], &cp, &e).decision,
        Decision::Allow
    );
}

#[test]
fn no_control_home_protects_nothing_extra() {
    let e = env();
    let p = parse_policy("profile = \"open\"", "p").unwrap();
    let a = obj("path", "/home/u/.decision-os/policy.toml");
    let d = decide(&p, &call("write_file", &a), &[], &ControlPaths::none(), &e);
    assert_eq!(d.decision, Decision::Allow);
}

#[test]
fn every_ask_is_typed() {
    let e = env();
    let cp = ControlPaths::none();
    let a = Value::Object(Vec::new());
    let p = parse_policy("[[rule]]\ntool = \"move_*\"\ndecision = \"ask\"", "p").unwrap();
    let d = decide(&p, &call("move_file", &a), &[], &cp, &e);
    assert_eq!(
        (d.decision, d.defer),
        (Decision::Ask, Some(DeferReason::ConsentMissing))
    );
    // a tool the profile cannot classify: what it does is unknown
    let d = decide(&p, &call("frobnicate", &a), &[], &cp, &e);
    assert_eq!(
        (d.decision, d.defer),
        (Decision::Ask, Some(DeferReason::UnknownEffect))
    );
    // a state-changing tool under the profile: consent
    let d = decide(&p, &call("write_file", &a), &[], &cp, &e);
    assert_eq!(
        (d.decision, d.defer),
        (Decision::Ask, Some(DeferReason::ConsentMissing))
    );
}

#[test]
fn learned_choices_are_subordinate_to_the_owner_policy() {
    let e = env();
    let cp = ControlPaths::none();
    let a = Value::Object(Vec::new());
    let p = parse_policy(
        "[[rule]]\ntool = \"rm\"\ndecision = \"deny\"\n[[rule]]\ntool = \"move_*\"\ndecision = \"ask\"\n[[rule]]\ntool = \"read_file\"\ndecision = \"allow\"\n",
        "p",
    )
    .unwrap();
    // learned allow never lifts a policy deny
    let d = decide(
        &p,
        &call("rm", &a),
        &[l("c|fs|rm", "allow"), l("*|fs|rm", "allow")],
        &cp,
        &e,
    );
    assert_eq!((d.decision, d.layer), (Decision::Deny, Layer::Policy));
    // learned allow answers a policy ask
    let d = decide(
        &p,
        &call("move_file", &a),
        &[l("*|fs|move_file", "allow")],
        &cp,
        &e,
    );
    assert_eq!((d.decision, d.layer), (Decision::Allow, Layer::Learned));
    // learned deny narrows a policy allow
    let d = decide(
        &p,
        &call("read_file", &a),
        &[l("c|fs|read_file", "deny")],
        &cp,
        &e,
    );
    assert_eq!((d.decision, d.layer), (Decision::Deny, Layer::Learned));
    // learned facts that disagree: DEFER rule_conflict, never allow (the oracle's
    // first-key-wins would have allowed this call)
    let both = [l("c|fs|move_file", "allow"), l("*|fs|move_file", "deny")];
    let d = decide(&p, &call("move_file", &a), &both, &cp, &e);
    assert_eq!(
        (d.decision, d.defer),
        (Decision::Ask, Some(DeferReason::RuleConflict))
    );
    let d = decide(
        &p,
        &call("read_file", &a),
        &[l("c|fs|read_file", "allow"), l("*|fs|read_file", "deny")],
        &cp,
        &e,
    );
    assert_eq!(
        (d.decision, d.defer),
        (Decision::Ask, Some(DeferReason::RuleConflict))
    );
    // closed world: an unrecognized learned value is no fact, never a grant
    for v in ["ALLOW", "yes", "", "allow "] {
        let d = decide(
            &p,
            &call("move_file", &a),
            &[l("*|fs|move_file", v)],
            &cp,
            &e,
        );
        assert_eq!(d.decision, Decision::Ask, "{v:?}");
    }
}

#[test]
fn no_permissible_option_is_defer_never_the_least_bad() {
    use Verdict::*;
    assert_eq!(
        select_permissible(&[]),
        Err(DeferReason::NoPermissibleOption)
    );
    assert_eq!(
        select_permissible(&[Deny, Defer, Deny]),
        Err(DeferReason::NoPermissibleOption)
    );
    assert_eq!(select_permissible(&[Deny, Contain, Allow]), Ok(1));
}
