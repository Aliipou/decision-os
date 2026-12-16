//! Workstream F: the registry's title verdict lowers the gateway authority verdict, in
//! every mode (observe, approval, learned), and never raises it.
#![allow(clippy::unwrap_used)]

use dos_core::verdict::{Verdict, meet};
use dos_decision::{
    Action, AuthorityResult, FixedEnv, Flavor, authority_verdict, parse_policy, with_title,
};

fn env() -> FixedEnv {
    FixedEnv {
        flavor: Flavor::Posix,
        vars: vec![("HOME".into(), "/home/u".into())],
    }
}

fn act(purpose: &str) -> Action {
    Action {
        actor: "agent:c".into(),
        tool: "fs/write_file".into(),
        action_purpose: Some(purpose.into()),
        data_labels: Vec::new(),
        payload: None,
    }
}

#[test]
fn title_meets_every_pair() {
    for a in Verdict::ALL {
        for t in Verdict::ALL {
            let r = AuthorityResult {
                verdict: a,
                reason: "r".into(),
            };
            let out = with_title(r, Ok((t, "why")));
            assert_eq!(out.verdict, meet(a, t), "{a:?} {t:?}");
            if out.verdict == a {
                assert_eq!(out.reason, "r");
            } else {
                assert!(out.reason.starts_with("ownership: "), "{}", out.reason);
            }
        }
    }
}

#[test]
fn unavailable_registry_is_deny() {
    for a in Verdict::ALL {
        let r = AuthorityResult {
            verdict: a,
            reason: "r".into(),
        };
        let out = with_title(r, Err("registry_unverifiable"));
        assert_eq!(out.verdict, Verdict::Deny);
    }
}

#[test]
fn observe_mode_does_not_lift_a_title_defer() {
    let p = parse_policy(
        "mode = \"observe\"\n[[rule]]\ntool = \"write_file\"\ndecision = \"deny\"\n",
        "p",
    )
    .unwrap();
    let r = authority_verdict(Ok(&p), &act("rule:1"), &[], &env(), || false);
    assert_eq!(r.verdict, Verdict::Allow);
    let out = with_title(r, Ok((Verdict::Defer, "disputed")));
    assert_eq!(out.verdict, Verdict::Defer);
    assert_eq!(out.reason, "ownership: defer (disputed)");
}

#[test]
fn approval_does_not_lift_a_title_deny() {
    let p = parse_policy("[[rule]]\ntool = \"write_file\"\ndecision = \"ask\"\n", "p").unwrap();
    let r = authority_verdict(Ok(&p), &act("rule:1"), &[], &env(), || true);
    assert_eq!(r.verdict, Verdict::Allow);
    let out = with_title(r, Ok((Verdict::Deny, "commons_non_exclusive")));
    assert_eq!(out.verdict, Verdict::Deny);
}
